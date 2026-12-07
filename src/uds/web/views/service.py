#
# Copyright (c) 2012-2023 Virtual Cable S.L.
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
Author: Andres Schumann, aschumann at virtualcable dot es
"""

import json
import logging
import typing
import collections.abc

from django.utils.translation import gettext, gettext_noop
from django.http import HttpResponse, HttpResponseBadRequest, JsonResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from uds import models
from uds.core import types
from uds.core.auths import auth
from uds.core.auths.auth import weblogin_required, get_webpassword
from uds.core.managers.crypto import CryptoManager
from uds.core.managers.userservice import UserServiceManager
from uds.core.types.requests import ExtendedHttpRequest
from uds.core.util import log
from uds.core.util.config import GlobalConfig
from uds.core.exceptions.services import (
    ServiceNotReadyError,
    MaxServicesReachedError,
    ServiceAccessDeniedByCalendar,
)

from uds.web.util import services
from uds.web.util.services import get_services_info_dict

# Not imported at runtime, just for type checking
if typing.TYPE_CHECKING:
    from uds.core.types.requests import ExtendedHttpRequestWithUser
    from uds.models import UserService

logger: logging.Logger = logging.getLogger(__name__)

# Translated per request in _service_not_ready_percent: gettext() at import
# time would pin the strings to the server default language
_LAUNCH_PROGRESS: typing.Final[dict[types.services.ReadyStatus, str]] = {
    types.services.ReadyStatus.USERSERVICE_NOT_READY: gettext_noop(
        "Your service is being created, please, wait for a few seconds while we complete it."
    ),
    types.services.ReadyStatus.USERSERVICE_NO_IP: gettext_noop(
        "The assigned machine is ready, waiting for it to get its network address."
    ),
    types.services.ReadyStatus.TRANSPORT_NOT_READY: gettext_noop(
        "The machine is ready, establishing connection."
    ),
}


def _service_not_ready_percent(code: types.services.ReadyStatus) -> tuple[int, str]:
    """Percent and message of a launch still being prepared for a ReadyStatus code"""
    # 25/50/75 come from the readiness stage; 0 covers any not-covered-yet stage
    param = code.as_percent()
    message = gettext(
        _LAUNCH_PROGRESS.get(code) or _LAUNCH_PROGRESS[types.services.ReadyStatus.USERSERVICE_NOT_READY]
    )
    return (0 if param == 100 else param, message)


@weblogin_required()
@require_POST
def transport_own_link(
    request: "ExtendedHttpRequestWithUser", service_id: str, transport_id: str
) -> HttpResponse:
    def _response(
        url: str = "", percent: int = 100, error: typing.Any = "", message: str = ""
    ) -> dict[str, typing.Any]:
        return {"running": percent, "url": url, "error": str(error), "message": message}

    response: dict[str, typing.Any] = {}

    try:
        info = UserServiceManager.manager().get_user_service_info(
            request.user, request.os, request.ip, service_id, transport_id
        )
        # ip, userService, _iads, trans, itrans = res
        # This returns a response object in fact
        if info.ip:
            response = _response(
                url=info.transport.get_instance().get_link(
                    info.userservice,
                    info.transport,
                    info.ip,
                    request.os,
                    request.user,
                    get_webpassword(request),
                    request,
                ),
            )
    except ServiceNotReadyError as e:
        logger.debug("Service not ready")
        # Not ready, show message and return to this page in a while
        # error += ' (code {0:04X})'.format(e.code)
        percent, message = _service_not_ready_percent(e.code)
        response = _response(percent=percent, message=message)
    except MaxServicesReachedError:
        logger.info('Number of service reached MAX for service pool "%s"', service_id)
        response = _response(error=types.errors.Error.MAX_SERVICES_REACHED.message)
    except ServiceAccessDeniedByCalendar:
        logger.info('Access tried to a calendar limited access pool "%s"', service_id)
        response = _response(error=types.errors.Error.SERVICE_CALENDAR_DENIED.message)
    except Exception:
        logger.exception("Error")
        response = _response(error=gettext("Internal error"))

    return HttpResponse(content=json.dumps(response), content_type="application/json")


@weblogin_required()
@never_cache
@require_POST
def user_service_enabler(
    request: "ExtendedHttpRequestWithUser", service_id: str, transport_id: str
) -> HttpResponse:
    return HttpResponse(
        json.dumps(services.enable_service(request, service_id=service_id, transport_id=transport_id)),
        content_type="application/json",
    )


def closer(request: "ExtendedHttpRequest") -> HttpResponse:
    """Returns a page that closes itself (used by transports)"""
    return HttpResponse(
        "<html><head><script>window.close();</script></head><body></body></html>",
        content_type="text/html",
    )
    # return HttpResponse('<html><body onload="window.close()"></body></html>')


@weblogin_required()
@never_cache
def user_service_status(
    request: "ExtendedHttpRequestWithUser", service_id: str, transport_id: str
) -> HttpResponse:
    """
    Returns;
     'running' if not ready
     'ready' if is ready but not accesed by client
     'accessed' if ready and accesed by UDS client
     'error' if error is found (for example, intancing user service)
    Note:
    """
    ip: str | None | bool
    userservice: UserService | None = None
    status = "running"
    percent = 0
    message = ""
    # If service exists (meta or not)
    if UserServiceManager.manager().is_meta_service(service_id):
        userservice = UserServiceManager.manager().locate_meta_service(
            user=request.user, id_metapool=service_id
        )
    else:
        userservice = UserServiceManager.manager().locate_user_service(
            user=request.user, userservice_id=service_id, create=False
        )
    if userservice:
        # Service exists...
        try:
            userservice_instance = userservice.get_instance()
            userservice_ip = userservice_instance.get_ip()
            userservice.log_ip(userservice_ip)
            ip = userservice_ip
            # logger.debug('Res: %s %s %s %s %s', ip, userService, userServiceInstance, transport, transportInstance)
        except ServiceNotReadyError as e:
            ip = None
            percent, message = _service_not_ready_percent(e.code)
        except Exception:
            ip = False

        ready = "ready"
        if userservice.properties.get("accessed_by_client", False) is True:
            ready = "accessed"

        status = "running" if ip is None else "error" if ip is False else ready

    if status == "ready" or status == "accessed":
        percent = 100
    elif status == "running" and not message:
        # No stage reported yet (machine being assigned or not even created):
        percent, message = _service_not_ready_percent(types.services.ReadyStatus.ZERO)

    return HttpResponse(
        json.dumps({"status": status, "percent": percent, "message": message}),
        content_type="application/json",
    )


@weblogin_required()
@never_cache
@require_POST
def favorite_transport(
    request: "ExtendedHttpRequestWithUser", service_id: str, transport_id: str
) -> HttpResponse:
    if not GlobalConfig.ENABLE_FAVORITE_TRANSPORTS.as_bool():
        return HttpResponseBadRequest()

    # Only a transport offered in the user's «Connections» menu can be the favorite
    for v in services.get_services_info_dict(request)["services"]:
        if (
            v["id"] == service_id
            and v["show_transports"]
            and any(t["id"] == transport_id for t in v["transports"])
        ):
            # service_id is 'F<pool_uuid>' or 'M<meta_uuid>' — strip the prefix, as favorite services do.
            request.user.set_favorite_transport(service_id[1:], transport_id)
            return HttpResponse(json.dumps(None), content_type="application/json")

    return HttpResponseBadRequest()


@weblogin_required()
@never_cache
@require_POST
def action(request: "ExtendedHttpRequestWithUser", service_id: str, action_string: str) -> HttpResponse:
    # favorite/unfavorite do not require an existing UserService,
    # so handle them before the userservice lookup.
    # service_id is 'F<pool_uuid>' or 'M<meta_uuid>' — strip the prefix.
    if action_string in ("favorite", "unfavorite"):
        pool_uuid = service_id[1:]
        if action_string == "favorite":
            request.user.add_favorite(pool_uuid)
        else:
            request.user.remove_favorite(pool_uuid)
        return HttpResponse(json.dumps(None), content_type="application/json")

    if action_string == "unfavorite-transport":
        request.user.remove_favorite_transport(service_id[1:])
        return HttpResponse(json.dumps(None), content_type="application/json")

    userservice = UserServiceManager.manager().locate_meta_service(request.user, service_id)
    if not userservice:
        userservice = UserServiceManager.manager().locate_user_service(request.user, service_id, create=False)

    response: typing.Any = None
    rebuild: bool = False
    if userservice:
        match action_string:
            case "release":
                if userservice.service_pool.allow_users_remove:
                    rebuild = True
                    log.log(
                        userservice.service_pool,
                        types.log.LogLevel.INFO,
                        f"Removing User Service {userservice.friendly_name} as requested by {request.user.pretty_name} from {request.ip}",
                        types.log.LogSource.WEB,
                    )
                    UserServiceManager.manager().request_logoff(userservice)
                    userservice.release()
            case "reset":
                if (
                    userservice.service_pool.allow_users_reset
                    and userservice.service_pool.service.get_type().can_reset
                ):
                    logger.info("Resetting service")
                    rebuild = True
                    log.log(
                        userservice.service_pool,
                        types.log.LogLevel.INFO,
                        f"Reseting User Service {userservice.friendly_name} as requested by {request.user.pretty_name} from {request.ip}",
                        types.log.LogSource.WEB,
                    )
                    UserServiceManager.manager().reset(userservice)
            case _:
                log.log(
                    userservice.service_pool,
                    types.log.LogLevel.ERROR,
                    f"Unknown action '{action_string}' requested by {request.user.pretty_name} from {request.ip}",
                    types.log.LogSource.WEB,
                )

    if rebuild:
        for v in services.get_services_info_dict(request)["services"]:
            if v["id"] == service_id:
                response = v
                break

    return HttpResponse(json.dumps(response), content_type="application/json")


@never_cache
@auth.deny_non_authenticated  # web_login_required not used here because this is not a web page, but js
def services_data_json(request: types.requests.ExtendedHttpRequestWithUser) -> HttpResponse:
    return JsonResponse(get_services_info_dict(request))


@csrf_exempt
@auth.deny_non_authenticated
def update_transport_ticket(
    request: types.requests.ExtendedHttpRequestWithUser, ticket_id: str, scrambler: str
) -> HttpResponse:
    try:
        if request.method == "POST":
            # Get request body as json
            data: dict[str, str] = json.loads(request.body)

            # Update username andd password in ticket
            username = data.get("username", None) or None  # None if not present
            password: str | bytes | None = (
                data.get("password", None) or None
            )  # If password is empty, set it to None
            domain = data.get("domain", None) or None  # If empty string, set to None
            if domain and "." in domain:
                username = f"{username}@{domain}"
                domain = None

            if password:
                password = CryptoManager.manager().symmetric_encrypt(password, scrambler)

            def _is_ticket_valid(data: collections.abc.Mapping[str, typing.Any], row_owner: str | None) -> bool:

                if "ticket-info" in data:
                    try:
                        user = models.User.objects.get(
                            uuid=typing.cast(dict[str, str], data["ticket-info"]).get("user", None)
                        )
                        if request.user != user:
                            return False
                    except models.User.DoesNotExist:
                        return False

                    if username:
                        try:
                            userservice = models.UserService.objects.get(
                                uuid=data["ticket-info"].get("userService", None)
                            )
                            UserServiceManager.manager().notify_preconnect(
                                userservice,
                                types.connections.ConnectionData(
                                    username=username,
                                    protocol=data.get("protocol", ""),
                                    service_type=data["ticket-info"].get("service_type", ""),
                                ),
                            )
                        except models.UserService.DoesNotExist:
                            pass

                    return True

                # Standard transport tickets (created by enable_service) carry
                # the owner uuid in ``user``. SSO credential tokens
                # (convert_to_credential_token) carry NO ``user`` key but their
                # row owner is the userservice uuid: they may only be updated
                # by the user that user service is assigned to. Tickets that
                # declare a different user are refused. (No "not owned" case:
                # every ticket updatable here has an owner, in data or in row.)
                data_user = data.get("user")
                if data_user:
                    return data_user == request.user.uuid
                if row_owner:
                    userservice = models.UserService.objects.filter(uuid=row_owner).first()
                    if userservice is not None and userservice.user is not None:
                        return userservice.user.uuid == request.user.uuid
                    # Unknown row owner: refuse, do not fall back to "anyone"
                    return False
                return False

            models.TicketStore.update(
                uuid=ticket_id,
                checking_fnc=_is_ticket_valid,
                username=username,
                password=password,
                domain=domain,
            )
            return HttpResponse('{"status": "OK"}', status=200, content_type="application/json")
    except Exception as e:
        # fallback to error
        logger.warning("Error updating ticket: %s", e)

    # Invalid request
    return HttpResponse('{"status": "Invalid Request"}', status=400, content_type="application/json")
