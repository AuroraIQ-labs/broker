#
# Copyright (c) 2014-2023 Virtual Cable S.L.
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification,
# are permitted provided that the following conditions are met:
#
#    * Redistributions of source code must retain the above copyright notice,
#      this list of conditions and the following disclaimer.
#    * Redistributions in binary form must reproduce the above copyright notice,
#      this list of conditions and the following disclaimer in the documentation
#      and/or other materials provided with the distribution.
#    * Neither the name of Virtual Cable S.L. nor the names of its contributors
#      may be used to endorse or promote products derived from this software
#      without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

"""
Author: Adolfo Gómez, dkmaster at dkmon dot com
"""
# pylint: disable=too-many-public-methods

import abc
import collections.abc
import logging
import typing

from django.db import IntegrityError
from django.db import models
from django.db.models import QuerySet

from uds.core import consts
from uds.core import exceptions
from uds.core import types
from uds.core.module import Module
from uds.core.util import api as api_utils
from uds.core.util import log
from uds.core.util import model as model_utils
from uds.core.util import permissions
from uds.models import ManagedObjectModel
from uds.models import Tag
from uds.models import TaggingMixin
from uds.REST.model.base import BaseModelHandler
from uds.REST.utils import camel_and_snake_case_from
from uds.REST.utils import is_camel_case
from uds.REST.utils import sanitize_params

# Not imported at runtime, just for type checking
if typing.TYPE_CHECKING:
    from uds.REST.model.detail import DetailHandler

logger: logging.Logger = logging.getLogger(__name__)

T = typing.TypeVar("T", bound=models.Model)
T_Item = typing.TypeVar("T_Item", bound=types.rest.BaseRestItem)


def _is_get_on_post(cm: types.rest.ModelCustomMethod, http_method: types.rest.CustomMethodMethod) -> bool:
    """True when a GET request hits a POST-declared custom method.

    This is the pre-v5 legacy bridge: clients issued GET for nearly every
    verb (create, modify, delete, ...). v5 introduced the proper verb
    split; this bridge exists so those pre-v5 clients keep working while
    we keep the deprecation hint active. The bridge is intentionally
    limited to ``GET → POST``: no other verb pair took that historical
    shortcut and a PUT/QUERY/etc. must not be silently dispatched as POST.
    The bridge will be removed in v7.
    """
    return cm.method == types.rest.CustomMethodMethod.POST and http_method == types.rest.CustomMethodMethod.GET


def _preferred_verb(cm: types.rest.ModelCustomMethod) -> str:
    """Return the canonical verb for ``cm`` as a string for deprecation hints."""
    return cm.method.value


def _handle_camel_case_url(
    handler: "ModelHandler[typing.Any]",
    path_segment: str,
    snake_case_name: str,
) -> None:
    """Emit deprecation headers or raise GoneError for camelCase URL segments.

    Called when the URL contains a camelCase form of a custom method name
    that is now declared in snake_case. In COMPAT mode we add deprecation
    headers pointing to the snake_case successor; in NO_COMPAT we raise
    GoneError, which the dispatcher turns into HTTP 410.
    """
    if not is_camel_case(path_segment) or path_segment == snake_case_name:
        return  # Already snake_case — nothing to deprecate

    if handler.api_compat() == types.rest.ApiCompat.COMPAT:
        # Note: camelCase is not actually wrong on the wire — the server
        # accepts both forms today. We only warn about it so clients can
        # migrate before v7 removes the legacy form.
        handler.add_deprecation_headers(
            successor_hint=f"use snake_case form: {snake_case_name} (instead of {path_segment})"
        )
    else:
        raise exceptions.rest.GoneError(
            f'camelCase form "{path_segment}" is removed; use snake_case "{snake_case_name}"'
        )


class ModelHandler(BaseModelHandler[T_Item], abc.ABC):
    """
    Basic Handler for a model
    Basically we will need same operations for all models, so we can
    take advantage of this fact to not repeat same code again and again...

    Urls treated are:
    [path] --> Returns all elements for this path (including INSTANCE variables if it has it). (example: .../providers)
    [path]/overview --> Returns all elements for this path, not including INSTANCE variables. (example: .../providers/overview)
    [path]/ID --> Returns an exact element for this path. (example: .../providers/4)
    [path/ID/DETAIL --> Delegates to Detail, if it has details. (example: .../providers/4/services/overview, .../providers/5/services/9/gui, ....

    Note: Instance variables are the variables declared and serialized by modules.
          The only detail that has types within is "Service", child of "Provider"
    """

    # Authentication related
    ROLE = consts.Role.STAFF

    # Which model does this manage, must be a django model ofc
    MODEL: "typing.ClassVar[type[models.Model]]"
    # If the model is filtered (for overviews)
    FILTER: "typing.ClassVar[dict[str, typing.Any]|None]" = None
    # Same, but for exclude
    EXCLUDE: "typing.ClassVar[dict[str, typing.Any]|None]" = None

    # If this model respond to "custom" methods, we will declare them here
    # This is an array of tuples of two items, where first is method and second inticates if method needs parent id (normal behavior is it needs it)
    # For example ('services', True) -- > .../id_parent/services
    #             ('services', False) --> ..../services
    CUSTOM_METHODS: typing.ClassVar[list[types.rest.ModelCustomMethod]] = []

    # If this model has details, which ones
    # Dictionary containing detail routing
    DETAIL: typing.ClassVar[dict[str, type["DetailHandler[typing.Any]"]] | None] = None
    # FIELDS_TO_SAVE lives in BaseModelHandler (shared with DetailHandler);
    # master handlers populate it with the params the create/update paths
    # save straight into the model.
    # Put removable fields before updating
    EXCLUDED_FIELDS: typing.ClassVar[list[str]] = []
    # Table info needed fields and title

    TABLE: typing.ClassVar[types.rest.TableInfo] = types.rest.TableInfo.null()

    @typing.override
    def odata_allowed_fields(self) -> collections.abc.Set[str] | None:
        """Restricts ``$filter`` to the fields the table declares as filterable."""
        allowed = self.TABLE.filter_fields
        return frozenset(allowed) if allowed else None

    @typing.override
    def odata_orderby_allowed_fields(self) -> collections.abc.Set[str] | None:
        """Restricts ``$orderby`` to filterable plus rendered table fields.

        The GUI sorts by any displayed column (mapped through
        ``field_mappings``), so sorting keeps working; fields that are
        neither filterable nor rendered (``password`` being the target case)
        become unreachable through OData.
        """
        allowed = set(self.TABLE.filter_fields) | {field.name for field in self.TABLE.fields}
        return frozenset(allowed) if allowed else None

    # This methods must be override, depending on what is provided

    # types related
    # def possible_types(cls: type[typing.Self]) -> collections.abc.Iterable[type[module.Module]]:
    @classmethod
    def possible_types(cls: type[typing.Self]) -> collections.abc.Iterable[type["Module"]]:  # override this
        """
        Must be overriden by desdencents if they support types
        Excpetcs the list of types that the handler supports
        """
        return []

    def enum_types(self) -> collections.abc.Generator[types.rest.TypeInfo, None, None]:
        for type_ in self.possible_types():
            yield type(self).as_typeinfo(type_)

    def get_type(self, type_: str) -> types.rest.TypeInfo:
        for v in self.enum_types():
            if v.type == type_:
                return v

        raise exceptions.rest.NotFound("type not found")

    # log related
    def get_logs(self, item: models.Model) -> list[dict[typing.Any, typing.Any]]:
        self.check_access(item, types.permissions.PermissionType.READ)
        try:
            return log.get_logs(item)
        except Exception as e:
            logger.warning("Exception getting logs for %s: %s", item, e)
            return []

    # gui related
    def get_gui(self, for_type: str) -> list[types.ui.GuiElement]:
        return []
        # raise self.invalidRequestException()

    def get_processed_gui(self, for_type: str) -> list[types.ui.GuiElement]:
        return sorted(self.get_gui(for_type), key=lambda f: f.gui.order)

    # Delete related, checks if the item can be deleted
    # If it can't be so, raises an exception
    def validate_delete(self, item: models.Model) -> None:
        pass

    # Save related, checks if the item can be saved
    # If it can't be saved, raises an exception
    def validate_save(self, item: models.Model) -> None:
        pass

    # Invoked to possibily fix fields (or add new one, or check
    def pre_save(self, fields: dict[str, typing.Any]) -> None:
        pass

    # Invoked right after saved an item (no matter if new or edition)
    def post_save(self, item: models.Model) -> None:
        pass

    # End overridable

    # Helper to process detail
    # Details can be managed (writen) by any user that has MANAGEMENT permission over parent
    def process_detail(self) -> typing.Any:
        logger.debug("Processing detail %s for with params %s", self._path, sanitize_params(self._params))
        try:
            item: models.Model = self.MODEL.objects.get(uuid__iexact=self._args[0])

            if self._operation in ("put", "post", "delete"):
                required_permission = types.permissions.PermissionType.MANAGEMENT
            else:
                required_permission = types.permissions.PermissionType.READ

            # Via check_access (not has_access directly), so subclasses
            # can customize the access rule (e.g. ownership-based).
            self.check_access(item, required_permission)

            if not self.DETAIL:
                raise exceptions.rest.NotFound("Detail not found")

            # pylint: disable=unsubscriptable-object
            handler_type = self.DETAIL[self._args[1]]
            args = list(self._args[2:])
            path = self._path + "/" + "/".join(args[:2])
            detail_handler = handler_type(
                self,
                path,
                self._params,
                *args,
                user=self._user,
                parent_item=item,
            )
            # DetailHandler does not invoke Handler.__init__, so ``_operation``
            # is not propagated from the parent. Custom methods that need to
            # branch on the HTTP verb (POST vs DELETE, etc.) read it back here.
            detail_handler._operation = self._operation
            method = getattr(detail_handler, self._operation)

            return method()
        except (KeyError, AttributeError) as e:
            raise exceptions.rest.InvalidMethodError(f"Invalid method {self._operation}") from e
        except exceptions.rest.HandlerError:
            raise

    # Data related
    def get_item(self, item: models.Model) -> T_Item:
        """
        Must be overriden by descendants.
        Expects the return of an item as a dictionary
        """
        raise NotImplementedError()

    def get_item_summary(self, item: models.Model) -> T_Item:
        """
        Invoked when request is an "overview"
        default behavior is return item_as_dict
        """
        return self.get_item(item)

    def filter_model_queryset(self, qs: QuerySet[T] | None = None) -> QuerySet[T]:
        qs = typing.cast("QuerySet[T]", self.MODEL.objects.all()) if qs is None else qs

        if self.FILTER is not None:
            qs = qs.filter(**self.FILTER)
        if self.EXCLUDE is not None:
            qs = qs.exclude(**self.EXCLUDE)

        return qs

    def get_item_position(self, item_uuid: str, query: QuerySet[T] | None = None) -> int:
        qs = permissions.filter_readable(self._user, self.filter_model_queryset(query))

        # Ensure some order to have stable positions on reusing query
        # At least on postgres, second query
        if not self.MODEL._meta.ordering:
            qs = qs.order_by("pk")

        # Find item in qs, may be none, then return -1
        obj = qs.filter(uuid__iexact=model_utils.process_uuid(item_uuid)).first()
        if obj:
            return model_utils.get_position_in_queryset(obj, qs)
        return -1

    def get_items(
        self, *, sumarize: bool = False, query: QuerySet[T] | None = None
    ) -> collections.abc.Generator[T_Item, None, None]:
        """
        Get items from the model.
        Args:
            sumarize: If True, return a summary of the items.
            query: Optional queryset to filter the items. Used to optimize the process for some models
                   (such as ServicePools)

        """

        # Basic model filter +  Custom filtering from params (odata, etc)
        qs = self.odata_filter(permissions.filter_readable(self._user, self.filter_model_queryset(query)))

        for item in qs:
            try:
                # Note: Due to this, the response may not have the required elements, but a subset will be returned
                if (
                    permissions.has_access(
                        self._user,
                        item,
                        types.permissions.PermissionType.READ,
                    )
                    is False
                ):
                    continue
                yield self.get_item_summary(item) if sumarize else self.get_item(item)
            except Exception as e:  # maybe an exception is thrown to skip an item
                logger.debug("Got exception processing item from model: %s", e)
                # logger.exception('Exception getting item from {0}'.format(self.model))

    def _check_is_custom_method(
        self,
        *,
        http_method: types.rest.CustomMethodMethod,
    ) -> typing.Any:
        """Look up and invoke a custom method matching the current request.

        Shared dispatch logic used by ``get()`` and ``post()`` to avoid
        duplicating the CUSTOM_METHODS iteration, name matching, HTTP-method
        discrimination, COMPAT-mode fallback, and deprecation-header logic.

        Returns the operation's result on match, or ``consts.rest.NOT_FOUND``
        when no custom method matches.
        """
        is_compat = self.api_compat() == types.rest.ApiCompat.COMPAT
        number_of_args = len(self._args)

        for cm in self.CUSTOM_METHODS:
            camel_case_name, snake_case_name = camel_and_snake_case_from(cm.name)

            # ---- name matching ----
            if number_of_args > 1 and cm.needs_parent:
                if self._args[1] not in (camel_case_name, snake_case_name):
                    continue
                _handle_camel_case_url(self, self._args[1], snake_case_name)
                # ---- HTTP-method check (needs_parent) ----
                if cm.method != http_method:
                    if _is_get_on_post(cm, http_method):
                        if is_compat:
                            self.add_deprecation_headers(
                                f"use {_preferred_verb(cm)} {self._path}/<id>/{camel_case_name}"
                            )
                        else:
                            raise exceptions.rest.GoneError(
                                f"This endpoint is deprecated. Use {_preferred_verb(cm)} {self._path}/<id>/{camel_case_name}"
                            )
                    else:
                        continue

                operation = getattr(self, snake_case_name, None) or getattr(self, camel_case_name, None)
                try:
                    if not operation:
                        raise Exception()  # Operation not found
                    item = self.MODEL.objects.get(uuid__iexact=self._args[0])
                except self.MODEL.DoesNotExist:
                    raise exceptions.rest.NotFound("Item not found") from None
                except Exception as e:
                    logger.error(
                        "Invalid custom method exception %s/%s/%s: %s",
                        self.__class__.__name__,
                        self._args,
                        sanitize_params(self._params),
                        e,
                    )
                    raise exceptions.rest.ResponseError(
                        f"Error processing custom method: {self.__class__.__name__}/{self._args}"
                    ) from e
                self.check_access(item, cm.required_permission)
                return operation(item)

            if number_of_args >= 1 and self._args[0] in (camel_case_name, snake_case_name):
                _handle_camel_case_url(self, self._args[0], snake_case_name)
                # ---- HTTP-method check (collection-scoped) ----
                if cm.method != http_method:
                    if _is_get_on_post(cm, http_method):
                        if is_compat:
                            self.add_deprecation_headers(
                                f"use {_preferred_verb(cm)} {self._path}/{camel_case_name}"
                            )
                        else:
                            raise exceptions.rest.GoneError(
                                f"This endpoint is deprecated. Use {_preferred_verb(cm)} {self._path}/{camel_case_name}"
                            )
                    else:
                        continue

                operation = getattr(self, snake_case_name, None) or getattr(self, camel_case_name, None)
                if not operation:
                    raise exceptions.rest.InvalidMethodError(f"Invalid method {self._operation}") from None
                self.check_access(self.MODEL(), cm.required_permission, root=True)
                return operation()

        return consts.rest.NOT_FOUND

    def _get_fields_from_gui(self, for_type: str) -> list[str]:
        gui = self.get_gui(for_type)
        return [i.name for i in gui]

    def _item_with_etag(self, item: models.Model) -> tuple[T_Item, str]:
        response = self.get_item(item)
        # Save-field names only (not their markers): the etag must track
        # the values the PUT can change, and inmutables() looks the names
        # up in the serialized item.
        fields: list[str] = [name for name, _modifier in self.parse_save_fields(self.FIELDS_TO_SAVE)]

        # Append etag header
        if isinstance(response, types.rest.ManagedObjectItem):
            fields = fields + self._get_fields_from_gui(
                typing.cast(types.rest.ManagedObjectItem[typing.Any], response).item.data_type,
            )

        return response, response.etag(*fields)  # pyright: ignore[reportUnknownVariableType]

    def _mark_redacted(self, items: types.rest.ItemsResult[T_Item]) -> types.rest.ItemsResult[T_Item]:
        """Flags managed items for redaction when the caller must not see secrets.

        Redaction applies when ``$redacted`` was requested, and always for
        callers without MANAGEMENT on the item (read-only delegations never
        receive stored credentials, see ``_must_redact``).

        The flag is applied after the etag computation, so concurrency
        tokens keep being computed over the real values. ``items`` may be a
        lazy iterator, so it is materialized before being iterated here.
        """
        result = list(items)
        for item in result:
            if isinstance(item, types.rest.ManagedObjectItem):
                self._flag_redaction(item, item.item)  # pyright: ignore[reportUnknownArgumentType, reportUnknownMemberType]
        return result

    def get(self) -> typing.Any:
        logger.debug("method GET for %s, %s", self.__class__.__name__, self._args)

        # if has custom methods, look for if this request matches any of them
        r = self._check_is_custom_method(http_method=types.rest.CustomMethodMethod.GET)
        if r is not consts.rest.NOT_FOUND:
            return r

        number_of_args = len(self._args)
        match self._args:
            case []:  # Same as overview, but with all data
                return [i.as_dict() for i in self._mark_redacted(self.get_items(sumarize=False))]
            case [consts.rest.OVERVIEW]:
                return [i.as_dict() for i in self._mark_redacted(self.get_items())]
            case [consts.rest.OVERVIEW, *_fails]:
                raise exceptions.rest.RequestError("Invalid overview request") from None
            case [consts.rest.TABLEINFO]:
                return self.TABLE.as_dict()
            case [consts.rest.TABLEINFO, *_fails]:
                raise exceptions.rest.RequestError("Invalid table info request") from None
            case [consts.rest.TYPES]:
                return [i.as_dict() for i in self.enum_types()]
            case [consts.rest.TYPES, for_type]:
                return self.get_type(for_type).as_dict()
            case [consts.rest.TYPES, for_type, *_fails]:
                raise exceptions.rest.RequestError("Invalid type request") from None
            case [consts.rest.GUI]:
                return self.get_processed_gui("")
            case [consts.rest.GUI, for_type]:
                return self.get_processed_gui(for_type)
            case [consts.rest.GUI, for_type, *_fails]:
                raise exceptions.rest.RequestError("Invalid GUI request") from None
            case [consts.rest.POSITION, item_uuid]:
                return self.get_item_position(item_uuid)
            case _:  # Maybe an item or a detail
                if number_of_args == 1:
                    try:
                        item = self.MODEL.objects.get(uuid__iexact=self._args[0].lower())
                        self.check_access(item, types.permissions.PermissionType.READ)
                        response, etag = self._item_with_etag(item)
                        # After the etag computation, so it keeps being
                        # computed over the real values
                        self._flag_redaction(response, item)
                        # Append etag header
                        self.add_header("ETag", etag)
                        return response
                    except Exception as e:
                        logger.exception("Got Exception looking for item")
                        raise exceptions.rest.NotFound("Item not found") from e
                elif number_of_args == 2 and self._args[1] == consts.rest.LOG:
                    try:
                        item = self.MODEL.objects.get(uuid__iexact=self._args[0].lower())
                        return self.get_logs(item)
                    except Exception as e:
                        raise exceptions.rest.NotFound("Item not found") from e

                if self.DETAIL is not None:
                    return self.process_detail()

        raise exceptions.rest.RequestError("Invalid request") from None

    def post(self) -> typing.Any:
        """
        Processes a POST request.

        When the path has no arguments (is_new), this creates a new item
        (Change G — POST /collection is the preferred way to create items).

        Dispatches to POST custom methods when the path matches.
        The existing 'test' special case is preserved.
        """
        logger.debug("method POST for %s, %s", self.__class__.__name__, self._args)
        self._refuse_redacted_write()

        # Special case: /test/type>
        if len(self._args) == 2 and self._args[0] == "test":
            return self.test(self._args[1])

        # POST on collection (no args) → create new item (Change G)
        if self.is_new():
            return self._perform_create()

        # Dispatch POST custom methods
        r = self._check_is_custom_method(http_method=types.rest.CustomMethodMethod.POST)
        if r is not consts.rest.NOT_FOUND:
            return r

        # If we have multiple args, this might be a detail path
        # (e.g. POST /services-pools/{id}/publications/publish).
        # Delegate to process_detail() which routes to the detail handler.
        if len(self._args) > 1:
            return self.process_detail()

        raise exceptions.rest.InvalidMethodError(f"Invalid method {self._operation}") from None

    def is_new(self) -> bool:
        """
        Helper to check if the request is for a new item (no args) or for an existing one (has args)
        """
        return len(self._args) == 0

    def _add_request_to_params(self) -> None:
        """
        Makes the request available to subclasses through the params, as some of
        them need it on initialization (e.g. to get the user IP or the server name)
        """
        self._params["_request"] = self._request

    def _perform_create(self) -> dict[str, typing.Any]:
        """
        Common create logic used by both POST (Change G) and PUT (legacy).
        Extracted so that POST /collection and PUT /collection share the same
        field extraction, pre_save, tag handling, ManagedObjectModel, and
        post_save pipeline.
        """
        self._add_request_to_params()

        self.check_access(self.MODEL(), types.permissions.PermissionType.ALL, root=True)
        # On create paths, only "If-Match: *" must trigger 412 (HTTP 428 was removed from
        # requirements: per RFC 7232 preconditions stay optional).
        self.check_if_match_header(None)

        try:
            args = self.fields_from_params(self.FIELDS_TO_SAVE)
            logger.debug("Args: %s", sanitize_params(args))
            self.pre_save(fields=args)

            # If tags is in save fields, treat it "specially". The key is
            # already the parsed field name (fields_from_params strips any
            # marker), so pop it out instead of matching the raw entry.
            tags = args.pop("tags", None)

            item: models.Model = self.MODEL.objects.create(**args)

            # Handle tags
            if isinstance(item, TaggingMixin):
                if tags:
                    logger.debug("Updating tags: %s", tags)
                    item.tags.set([Tag.objects.get_or_create(tag=val)[0] for val in tags if val != ""])
                elif isinstance(tags, list):
                    item.tags.clear()

            # Store associated object if requested (ManagedObjectModel)
            try:
                if isinstance(item, ManagedObjectModel):
                    data_type: str | None = self._params.get("data_type", self._params.get("type"))
                    if data_type:
                        item.data_type = data_type
                        item.data = item.get_instance(self._params.get("instance", self._params)).serialize()

                item.save()

                res = self.get_item(item)
            except Exception:
                logger.exception("Exception on create")
                item.delete()
                raise

            self.post_save(item)
            return res.as_dict()

        except IntegrityError:
            raise exceptions.rest.RequestError("Element already exists (duplicate key error)") from None
        except (exceptions.rest.SaveException, exceptions.ui.ValidationError) as e:
            raise exceptions.rest.RequestError(str(e)) from e
        except exceptions.rest.HandlerError:
            # Re-raise UDS REST exceptions. HandlerError is the parent of
            # RequestError/ResponseError/AccessDenied, so handlers refusing
            # operations on pre_save get a clean status (e.g. 403)
            raise
        except Exception as e:
            logger.exception("Exception on create")
            raise exceptions.rest.RequestError("incorrect invocation to create") from e

    def _check_readonly_params(self, item: models.Model) -> None:
        """Enforce gui ``readonly`` on update, not just promise it to the UI.

        A parameter whose gui field is flagged readonly and whose value
        differs from the stored one is rejected; sending the stored value
        or omitting the field keeps working. Fields that cannot be
        verified against the item (neither a model column nor an
        instance value) are not applied by the update path anyway and
        stay contract-only.
        """
        for_type = str(
            self._params.get("data_type") or self._params.get("type") or getattr(item, "data_type", "")
        )
        if not for_type:
            return
        try:
            readonly_names = {element.name for element in self.get_gui(for_type) if element.gui.readonly}
        except Exception:
            return  # no gui can be built for this type: nothing to enforce
        if not readonly_names:
            return
        instance_values: dict[str, typing.Any] = (
            item.get_instance(None).get_fields_as_dict() if isinstance(item, ManagedObjectModel) else {}
        )
        for name in readonly_names & self._params.keys():
            stored: typing.Any
            if hasattr(item, name):
                stored = getattr(item, name)
            elif name in instance_values:
                stored = instance_values[name]
            else:
                continue  # unverifiable (and unapplied) on update
            value = self._params[name]
            if stored != value and str(stored) != str(value):
                raise exceptions.rest.RequestError(f"'{name}' is read only and cannot be changed")

    def put(self) -> typing.Any:
        """
        Processes a PUT request.

        * PUT /collection (no args) — create a new item (legacy; deprecated in
          favour of POST /collection).
        * PUT /collection/{uuid} (1 arg) — update an existing item.
        * PUT /collection/{uuid}/detail... (>1 arg) — delegate to detail handler.
        """
        logger.debug("method PUT for %s, %s", self.__class__.__name__, self._args)
        self._refuse_redacted_write()

        # if /our_url/ID/DETAIL..., delegate to detail handler
        if len(self._args) > 1:
            return self.process_detail()

        # PUT on collection → create (legacy path, Change G redirects POST here too)
        if self.is_new():
            self.add_deprecation_headers(successor_hint=f"use POST /{self._path} to create items")
            return self._perform_create()

        # Here, self.model() indicates an "django model object with default params"
        self._add_request_to_params()

        self.check_access(self.MODEL(), types.permissions.PermissionType.ALL, root=True)

        try:
            # Extract fields
            args = self.fields_from_params(self.FIELDS_TO_SAVE)
            logger.debug("Args: %s", sanitize_params(args))
            self.pre_save(fields=args)
            # If tags is in save fields, treat it "specially". The key is
            # already the parsed field name (fields_from_params strips any
            # marker), so pop it out instead of matching the raw entry.
            tags = args.pop("tags", None)

            # Must have 1 arg → update
            item = self.MODEL.objects.get(uuid__iexact=self._args[0].lower())
            # Read-only gui fields cannot be changed (same value is fine)
            self._check_readonly_params(item)
            # Calculate etag
            _, etag = self._item_with_etag(item)
            self.check_if_match_header(etag)

            for v in self.EXCLUDED_FIELDS:
                if v in args:
                    del args[v]
            # Update fields from args
            for k, v in args.items():
                setattr(item, k, v)

            # Now if tags, update them
            if isinstance(item, TaggingMixin):
                if tags:
                    logger.debug("Updating tags: %s", tags)
                    item.tags.set([Tag.objects.get_or_create(tag=val)[0] for val in tags if val != ""])
                elif isinstance(tags, list):  # Present, but list is empty
                    item.tags.clear()

            self.validate_save(item)

            # Store associated object if requested (data_type)
            if isinstance(item, ManagedObjectModel):
                data_type: str | None = self._params.get("data_type", self._params.get("type"))
                if data_type:
                    item.data_type = data_type
                    item.data = item.get_instance(self._params.get("instance", self._params)).serialize()

            item.save()
            res = self.get_item(item)

            self.post_save(item)
            return res.as_dict()

        except self.MODEL.DoesNotExist:
            raise exceptions.rest.NotFound("Item not found") from None
        except IntegrityError:  # Duplicate key probably
            raise exceptions.rest.RequestError("Element already exists (duplicate key error)") from None
        except (exceptions.rest.SaveException, exceptions.ui.ValidationError) as e:
            raise exceptions.rest.RequestError(str(e)) from e
        except (exceptions.rest.RequestError, exceptions.rest.ResponseError):
            raise
        except exceptions.rest.HandlerError:
            # Re-raise UDS REST exceptions (e.g. PreconditionFailed -> 412)
            # without rewriting them as a generic 400 RequestError below.
            raise
        except Exception as e:
            logger.exception("Exception on put")
            raise exceptions.rest.RequestError("incorrect invocation to PUT") from e

    def delete(self) -> typing.Any:
        """
        Processes a DELETE request
        """
        logger.debug("method DELETE for %s, %s", self.__class__.__name__, self._args)
        if len(self._args) > 1:
            return self.process_detail()

        if len(self._args) != 1:
            raise exceptions.rest.RequestError("Delete need one and only one argument")

        self.check_access(
            self.MODEL(), types.permissions.PermissionType.ALL, root=True
        )  # Must have write permissions to delete

        try:
            item = self.MODEL.objects.get(uuid__iexact=self._args[0].lower())
            self.validate_delete(item)
            self.delete_item(item)
        except self.MODEL.DoesNotExist:
            raise exceptions.rest.NotFound("Element do not exists") from None

        return consts.OK

    def delete_item(self, item: models.Model) -> None:
        """
        Basic, overridable method for deleting an item
        """
        item.delete()

    @classmethod
    @typing.override
    def api_components(cls: type[typing.Self]) -> types.rest.api.Components:
        return api_utils.get_component_from_type(cls)

    @classmethod
    @typing.override
    def api_paths(
        cls: type[typing.Self], path: str, tags: list[str], security: str
    ) -> dict[str, types.rest.api.PathItem]:
        """
        Returns the API operations that should be registered
        """
        from .api_helpers import api_paths

        return api_paths(cls, path, tags=tags, security=security)
