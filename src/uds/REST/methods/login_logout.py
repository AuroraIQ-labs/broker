#
# Copyright (c) 2014-2019 Virtual Cable S.L.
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

import collections.abc
import logging
import time
import typing

from uds.core import consts
from uds.core import exceptions
from uds.core import types
from uds.core.auths.auth import authenticate, is_trusted_source, log_login, log_logout
from uds.core.managers.crypto import CryptoManager
from uds.core.util.cache import Cache
from uds.core.util.config import GlobalConfig
from uds.core.util.model import process_uuid
from uds.models import Authenticator
from uds.REST import Handler
from uds.REST.utils import rest_result

logger: logging.Logger = logging.getLogger(__name__)


def _sanitize_login_params(params: collections.abc.Mapping[str, typing.Any] | None) -> dict[str, typing.Any]:
    """Return a copy of the login parameters without credential fields, safe for logging."""
    if not params:
        return {}
    return {k: v for k, v in params.items() if k not in ("password", "passwd", "token", "secret")}


# Enclosed methods under /auth path


class Login(Handler):
    """
    Responsible of user authentication
    """

    PATH = "auth"
    ROLE = consts.Role.ANONYMOUS

    API_OPERATIONS: typing.ClassVar[dict[str, types.rest.api.Operation]] = {
        "post": types.rest.api.Operation(
            summary="Authenticate a user",
            description="Authenticates a user against the specified authenticator and returns an auth token",
            requestBody=types.rest.api.RequestBody(
                required=True,
                description="Authentication credentials",
                content=types.rest.api.Content(
                    media_type="application/json",
                    schema=types.rest.api.SchemaProperty(
                        type="object",
                        properties={
                            "username": types.rest.api.SchemaProperty(type="string"),
                            "password": types.rest.api.SchemaProperty(type="string"),
                            "auth_id": types.rest.api.SchemaProperty(
                                type="string", description="Authenticator UUID"
                            ),
                            "auth": types.rest.api.SchemaProperty(
                                type="string", description="Authenticator name"
                            ),
                            "label": types.rest.api.SchemaProperty(
                                type="string", description="Authenticator label"
                            ),
                            "platform": types.rest.api.SchemaProperty(
                                type="string", description="Platform identifier"
                            ),
                            "locale": types.rest.api.SchemaProperty(type="string", description="Locale code"),
                        },
                    ),
                ),
            ),
            responses={
                "200": types.rest.api.Response(
                    description="Authentication result",
                    content=types.rest.api.Content(
                        media_type="application/json",
                        schema=types.rest.api.SchemaProperty(
                            type="object",
                            properties={
                                "result": types.rest.api.SchemaProperty(type="string"),
                                "token": types.rest.api.SchemaProperty(type="string"),
                                "scrambler": types.rest.api.SchemaProperty(type="string"),
                            },
                        ),
                    ),
                ),
            },
        ),
    }

    @staticmethod
    def result(
        result: str = "error",
        token: str | None = None,
        **kwargs: typing.Any,
    ) -> collections.abc.MutableMapping[str, typing.Any]:
        # Valid kwargs are: error, scrambler
        return rest_result(result, token=token, **kwargs)

    def post(self) -> typing.Any:
        """
        This login uses parameters to generate auth token
        The alternative is to use the template tag inside "REST" that is called auth_token, that extracts an auth token from an user session
        We can use any of this forms due to the fact that the auth token is in fact a session key
        Parameters:
            mandatory:
                username:
                password:
                auth_id or auth or label (old kept for backwards compat, tbr): (must include at least one. If multiple are used, precedence is the list order)
            optional:
                platform: From what platform are we connecting. If not specified, will try to deduct it from user agent.
                Valid values:
                    Linux = 'Linux'
                    WindowsPhone = 'Windows Phone'
                    Windows = 'Windows'
                    Macintosh = 'MacOsX'
                    Android = 'Android'
                    iPad = 'iPad'
                    iPhone = 'iPhone'
                Defaults to:
                    Unknown = 'Unknown'

        Result:
            on success: { 'result': 'ok', 'auth': [auth_code] }
            on error: { 'result: 'error', 'error': [error string] }

        Locale comes on "Header", as any HTTP Request (Accept-Language header)
        Calls to any method of REST that must be authenticated needs to be called with "X-Auth-Token" Header added
        """
        # Checks if client is "blocked"
        fail_cache = Cache("RESTapi")
        fails = fail_cache.get(self._request.ip) or 0
        if fails > consts.system.ALLOWED_FAILS:
            logger.info(
                "Access to REST API %s is blocked for %s seconds since last fail",
                self._request.ip,
                GlobalConfig.LOGIN_BLOCK.as_int(),
            )
            raise exceptions.rest.AccessDenied("Too many fails")

        try:
            # Check if we have a valid auth
            if not any(
                i in self._params
                for i in ("auth_id", "authId", "authSmallName", "authLabel", "auth_label", "auth", "label")
            ):
                raise exceptions.rest.RequestError("Invalid parameters (no auth)")

            auth_id: str | None = self._params.get(
                "auth_id",
                self._params.get("authId", None),  # Old compat, alias
            )
            auth_label: str | None = self._params.get(
                "label",
                self._params.get(
                    "auth_label",
                    self._params.get(
                        "authSmallName",  # Old compat name
                        self._params.get("authLabel", None),  # Old compat name
                    ),
                ),
            )
            auth_name: str | None = self._params.get("auth", None)
            platform: str = self._params.get("platform", self._request.os.os.value[0])

            username: str = self._params["username"]
            password: str = self._params["password"]
            locale: str = self._params.get("locale", "en")

            # Generate a random scrambler
            scrambler: str = CryptoManager.manager().random_string(32)
            if (
                auth_name == "admin"
                or auth_label == "admin"
                or auth_id == "00000000-0000-0000-0000-000000000000"
                or (not auth_id and not auth_name and not auth_label)
            ):
                # Superuser login must honor the same controls as the web path
                # (see uds.core.auths.auth.authenticate): the root account is
                # only reachable when web access is enabled and the request
                # comes from a trusted source.
                if (
                    GlobalConfig.SUPER_USER_ALLOW_WEBACCESS.as_bool(True)
                    and is_trusted_source(self._request.ip)
                    and GlobalConfig.SUPER_USER_LOGIN.get(True) == username
                    and CryptoManager.manager().check_hash(password, GlobalConfig.SUPER_USER_PASS.get(True))
                ):
                    self.gen_auth_token(-1, username, password, locale, platform, scrambler)
                    # Return the token prefixed with ``ses-`` so a future
                    # ``Authorization: Bearer`` migration can recognise the
                    # kind without deserialising.  ``Handler.__init__``
                    # strips the prefix before lookup, so legacy clients
                    # that still send ``X-Auth-Token: ses-XXX`` keep
                    # working.
                    return Login.result(
                        result="ok",
                        token=f"{consts.auth.SESSION_KEY_PREFIX}{self.get_auth_token()}",
                    )
                # Throttle online guessing of superuser credentials, same as
                # for regular users (sleep + fail counter).
                time.sleep(3)  # Wait 3 seconds if credentials fails for "protection"
                # And store in cache for blocking for a while if fails
                fail_cache.atomic(
                    self._request.ip,
                    lambda current: (current or 0) + 1,
                    validity=GlobalConfig.LOGIN_BLOCK.as_int(),
                )
                return Login.result(error="Invalid credentials")

            # Will raise an exception if no auth found
            if auth_id:
                auth = Authenticator.objects.get(uuid=process_uuid(auth_id))
            elif auth_name:
                auth = Authenticator.objects.get(name__iexact=auth_name)
            else:
                auth = Authenticator.objects.get(small_name__iexact=auth_label)

            # No matter in fact the password, just not empty (so it can be encrypted, but will be invalid anyway)
            password = password or CryptoManager.manager().random_string(32)

            # Per-user temporary lock, same control as the web login path
            # (web/util/authentication.check_login): shared cache keys
            # ("auth" cache, "<authenticator.id><username>"), so failures on
            # either path count toward the same block.
            user_tries_cache = Cache("auth")
            user_tries_key = str(auth.id) + username
            user_tries = user_tries_cache.get(user_tries_key) or 0
            if (
                auth.get_instance().block_user_on_failures is True
                and user_tries >= GlobalConfig.MAX_LOGIN_TRIES.as_int()
            ):
                logger.info(
                    "REST login for user %s@%s is blocked for %s seconds (too many fails)",
                    username,
                    auth.name,
                    GlobalConfig.LOGIN_BLOCK.as_int(),
                )
                return Login.result(error="Too many authentication errors. User temporarily blocked")

            logger.debug("Auth obj: %s", auth)
            auth_result = authenticate(username, password, auth, self._request)
            if auth_result.user is None:  # invalid credentials
                # Sleep a while here to "prottect"
                time.sleep(3)  # Wait 3 seconds if credentials fails for "protection"
                # And store in cache for blocking for a while if fails
                fail_cache.atomic(
                    self._request.ip,
                    lambda current: (current or 0) + 1,
                    validity=GlobalConfig.LOGIN_BLOCK.as_int(),
                )
                # And count toward the per-user block (shared with web path)
                if auth.get_instance().block_user_on_failures is True:
                    user_tries_cache.atomic(
                        user_tries_key,
                        lambda current: (current or 0) + 1,
                        validity=GlobalConfig.LOGIN_BLOCK.as_int(),
                    )

                return Login.result(error=auth_result.errstr or "Invalid credentials")

            # If the user requires MFA, deny the login: this direct login does
            # not support the MFA challenge (it is a web-only flow), so no
            # session token must be issued without the second factor.
            if (
                auth_result.user.manager.get_type().provides_mfa_identifier()
                and auth_result.user.manager.mfa
                and auth_result.user.groups.filter(skip_mfa=types.states.State.ACTIVE).count() == 0
            ):
                logger.info(
                    "Denied REST login for MFA-protected user %s (from %s)",
                    auth_result.user.name,
                    self._request.ip,
                )
                return Login.result(
                    error="MFA required for this user. This login method does not support MFA, use the web login"
                )

            # Register the login on the common login log (audit + events)
            log_login(self._request, auth, auth_result.user.name)

            return Login.result(
                result="ok",
                # Return the session token prefixed with ``ses-`` so a future
                # ``Authorization: Bearer`` migration can recognise the kind
                # without deserialising.  ``Handler.__init__`` strips the
                # prefix before lookup, so legacy clients that still send
                # ``X-Auth-Token: ses-XXX`` keep working.
                token=(
                    f"{consts.auth.SESSION_KEY_PREFIX}"
                    f"{self.gen_auth_token(auth.id, auth_result.user.name, password, locale, platform, scrambler)}"
                ),
                scrambler=scrambler,
            )

        except Exception as e:
            # Log a sanitized copy of the parameters: the original dict contains
            # the plaintext password and must never be written to the logs.
            logger.error("Invalid credentials: %s: %s", _sanitize_login_params(self._params), e)

        return Login.result(error="Invalid credentials")


class Logout(Handler):
    """
    Responsible of user de-authentication
    """

    PATH = "auth"
    ROLE = consts.Role.USER  # Must be logged in to logout :)

    API_OPERATIONS: typing.ClassVar[dict[str, types.rest.api.Operation]] = {
        "get": types.rest.api.Operation(
            summary="Logout current user",
            description="Invalidates the current authentication token ending the session",
            responses={
                "200": types.rest.api.Response(
                    description="Logout result",
                    content=types.rest.api.Content(
                        media_type="application/json",
                        schema=types.rest.api.SchemaProperty(
                            type="object",
                            properties={
                                "result": types.rest.api.SchemaProperty(type="string"),
                            },
                        ),
                    ),
                ),
            },
        ),
        "post": types.rest.api.Operation(
            summary="Logout current user",
            description="Invalidates the current authentication token ending the session (POST version)",
            responses={
                "200": types.rest.api.Response(
                    description="Logout result",
                    content=types.rest.api.Content(
                        media_type="application/json",
                        schema=types.rest.api.SchemaProperty(
                            type="object",
                            properties={
                                "result": types.rest.api.SchemaProperty(type="string"),
                            },
                        ),
                    ),
                ),
            },
        ),
    }

    def get(self) -> typing.Any:
        # Register the logout on the common logout log (audit + events)
        log_logout(self.request)
        # Remove auth token
        self.clear_auth_token()
        return {"result": "ok"}

    def post(self) -> typing.Any:
        return self.get()


class Auths(Handler):
    PATH = "auth"
    ROLE = consts.Role.ANONYMOUS

    API_OPERATIONS: typing.ClassVar[dict[str, types.rest.api.Operation]] = {
        "get": types.rest.api.Operation(
            summary="List authenticators",
            description="Returns a list of available authenticators",
            parameters=[
                types.rest.api.Parameter(
                    name="all",
                    in_="query",
                    required=False,
                    description="Include custom and IP authenticators",
                    schema=types.rest.api.Schema(type="string"),
                ),
            ],
            responses={
                "200": types.rest.api.Response(
                    description="List of authenticators",
                    content=types.rest.api.Content(
                        media_type="application/json",
                        schema=types.rest.api.SchemaProperty(
                            type="array",
                            items=types.rest.api.SchemaProperty(type="object"),
                        ),
                    ),
                ),
            },
        ),
    }

    def auths(self) -> collections.abc.Iterable[dict[str, typing.Any]]:
        all_param: bool = self._params.get("all", "false").lower() == "true"
        auth: Authenticator
        for auth in Authenticator.objects.all():
            auth_type = auth.get_type()
            if all_param or (auth_type.is_custom() is False and auth_type.type_type not in ("IP",)):
                yield {
                    "authId": auth.uuid,  # Deprecated, use 'auth_id'
                    "auth_id": auth.uuid,  # Deprecated, use 'id'
                    "id": auth.uuid,
                    "authSmallName": auth.small_name,  # Deprecated
                    "authLabel": auth.small_name,  # Deprecated, use 'auth_label'
                    "auth_label": auth.small_name,  # Deprecated, use 'label'
                    "label": auth.small_name,
                    "auth": auth.name,  # Deprecated, use 'name'
                    "name": auth.name,
                    "type": auth_type.type_type,
                    "priority": auth.priority,
                    "isCustom": auth_type.is_custom(),  # Deprecated, use 'custom'
                    "custom": auth_type.is_custom(),
                }

    def get(self) -> list[dict[str, typing.Any]]:
        return list(self.auths())
