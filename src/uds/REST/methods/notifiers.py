#
# Copyright (c) 2014-2021 Virtual Cable S.L.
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
@Author: Adolfo Gómez, dkmaster at dkmon dot com
"""

import collections.abc
import dataclasses
import logging
import typing

from django.db.models import Model
from django.utils.translation import gettext
from django.utils.translation import gettext_lazy as _

from uds.core import exceptions
from uds.core import messaging
from uds.core import types
from uds.core.environment import Environment
from uds.core.ui import gui
from uds.core.util import ensure
from uds.core.util import permissions
from uds.core.util import ui as ui_utils
from uds.models import LogLevel
from uds.models import Notifier
from uds.REST.model import ModelHandler

if typing.TYPE_CHECKING:
    from django.db.models.query import QuerySet

logger: logging.Logger = logging.getLogger(__name__)

# Enclosed methods under /item path


@dataclasses.dataclass
class NotifierItem(types.rest.ManagedObjectItem[Notifier]):
    id: str
    name: str
    level: str
    enabled: bool
    tags: list[str]
    comments: str
    type: str
    type_name: str
    permission: types.permissions.PermissionType


class Notifiers(ModelHandler[NotifierItem]):
    PATH = "messaging"
    MODEL = Notifier
    FIELDS_TO_SAVE: typing.ClassVar[list[str]] = [
        "name",
        "comments",
        "level:_",  # Not sent by event-only notifiers, the model default applies
        "tags",
        "enabled",
    ]

    TABLE = (
        ui_utils.TableBuilder(_("Notifiers"))
        .icon(name="name", title=_("Name"))
        .text_column(name="type_name", title=_("Type"))
        .dict_column(name="level", title=_("Level"), dct={str(level.value): level.name for level in LogLevel})
        .boolean(name="enabled", title=_("Enabled"))
        .text_column(name="comments", title=_("Comments"))
        .text_column(name="tags", title=_("Tags"), visible=False)
        .with_field_mappings(type_name="data_type")
        .with_filter_fields("name", "data_type", "comments")
    ).build()

    # Rest api related information to complete the auto-generated API
    REST_API_INFO = types.rest.api.RestApiInfo(
        typed=types.rest.api.RestApiInfoGuiType.MULTIPLE_TYPES,
    )

    @classmethod
    @typing.override
    def possible_types(cls: type[typing.Self]) -> collections.abc.Iterable[type[messaging.Notifier]]:
        return messaging.factory().providers().values()

    @typing.override
    def get_gui(self, for_type: str) -> list[types.ui.GuiElement]:
        notifier_type = messaging.factory().lookup(for_type)

        if not notifier_type:
            raise exceptions.rest.NotFound(_("Notifier type not found: {}").format(for_type))

        with Environment.temporary_environment() as env:
            notifier = notifier_type(env, None)

            gui_builder = (
                ui_utils.GuiBuilder(100)
                .add_stock_field(types.rest.stock.StockField.NAME)
                .add_stock_field(types.rest.stock.StockField.COMMENTS)
                .add_stock_field(types.rest.stock.StockField.TAGS)
            ).add_fields(notifier.gui_description())

            # The level only filters the LOG group, so it is meaningless for event-only notifiers
            if messaging.NotificationGroup.LOG in notifier_type.accepts:
                gui_builder.add_choice(
                    name="level",
                    choices=[gui.choice_item(i[0], i[1]) for i in LogLevel.interesting()],
                    label=gettext("Level"),
                    tooltip=gettext("Level of notifications"),
                    default=str(LogLevel.ERROR.value),
                )

            return gui_builder.add_checkbox(
                name="enabled",
                label=gettext("Enabled"),
                tooltip=gettext("If checked, this notifier will be used"),
                default=True,
            ).build()

    @typing.override
    def apply_sort(self, qs: "QuerySet[typing.Any]") -> "list[typing.Any] | QuerySet[typing.Any]":
        if field_info := self.get_sort_field_info("type_name"):
            _, is_descending = field_info
            order_by_field = "-data_type" if is_descending else "data_type"
            return qs.order_by(order_by_field)
        return super().apply_sort(qs)

    @typing.override
    def get_item(self, item: "Model") -> NotifierItem:
        item = ensure.is_instance(item, Notifier)
        type_ = item.get_type()
        return NotifierItem(
            id=item.uuid,
            name=item.name,
            level=str(item.level),
            enabled=item.enabled,
            tags=[tag.tag for tag in item.tags.all()],
            comments=item.comments,
            type=type_.mod_type(),
            type_name=type_.mod_name(),
            permission=permissions.effective_permissions(self._user, item),
            item=item,
        )
