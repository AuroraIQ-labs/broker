#
# Copyright (c) 2023 Virtual Cable S.L.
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
import contextlib
import datetime
import logging
import os
import tempfile
import typing

from uds.core import consts
from uds.core import types
from uds.core.util import cache
from uds.core.util import security
from uds.core.util.model import sql_now

if typing.TYPE_CHECKING:
    import requests

    from uds import models

logger: logging.Logger = logging.getLogger(__name__)

AUTH_TOKEN = "X-TOKEN-AUTH"


# Restrainer decorator
# If server is restrained, it will return False
# If server is not restrained, it will execute the function and return it's result
# If exception is raised, it will restrain the server and return False
def restrain_server(func: collections.abc.Callable[..., bool]) -> collections.abc.Callable[..., bool]:
    def inner(self: "ServerApiRequester", *args: typing.Any, **kwargs: typing.Any) -> bool:
        if self.server.is_restrained():
            return False

        try:
            return func(self, *args, **kwargs)
        except Exception as e:
            restrained_until = sql_now() + datetime.timedelta(seconds=consts.system.FAILURE_TIMEOUT)
            logger.error(
                "Error executing %s: %s. Server restrained until %s", func.__name__, e, restrained_until
            )
            self.server.set_restrained_until(restrained_until)  # Block server for a while
            return False

    return inner


def _remove_certificate_file(verify: str | bool) -> None:
    if isinstance(verify, str):
        try:
            os.unlink(verify)
        except Exception:
            logger.error("Error removing temp file %s", verify)


class ServerApiRequester:
    server: "models.Server"
    cache: "cache.Cache"
    hash: str

    def __init__(self, server: "models.Server") -> None:
        self.hash = server.token_hash
        self.server = server
        self.cache = cache.Cache("serverapi:" + server.uuid)

    @contextlib.contextmanager
    def setup_session(
        self, *, min_server_version: str | None = None
    ) -> collections.abc.Generator["requests.Session", None, None]:
        """
        Sets up the request for the server
        """
        min_server_version = min_server_version or consts.system.MIN_SERVER_VERSION
        if self.server.version < min_server_version:
            raise Exception(
                f"Server version {self.server.version} is lower than minimum required {min_server_version}"
            )
        # Fail closed: no registered certificate, no request. The channel
        # carries the auth-hash header and its responses drive assignment
        # decisions, so an unverified TLS endpoint is not acceptable (same
        # policy as the actor-direction comms client). Legacy 4.x servers
        # that registered without a certificate cannot be managed remotely
        # until they re-register with one (request_certificate or their own).
        verify: str | bool = False
        try:
            if not self.server.certificate:
                raise Exception(
                    f"Server {self.server.hostname} has no registered certificate; refusing unverified connection"
                )
            # Generate temp file, and delete it after
            with tempfile.NamedTemporaryFile("w", delete=False) as f:
                f.write(self.server.certificate)  # Save cert
                verify = f.name
            session = security.secure_requests_session(verify=verify)
            # Setup headers
            session.headers.update(
                {
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": consts.system.USER_AGENT,
                    "X-UDS-VERSION": consts.system.VERSION,
                    AUTH_TOKEN: self.hash,
                }
            )
            # And timeout
        except Exception as e:
            logger.error("Error setting up request for server %s: %s", self.server.hostname, e)
            _remove_certificate_file(verify)
            raise

        try:
            yield session
        finally:
            session.close()
            _remove_certificate_file(verify)

    def get_comms_endpoint(self, method: str, min_version: str | None) -> str | None:
        """
        Returns the url for a method on the server
        """
        if self.server.type == types.servers.ServerType.UNMANAGED or (
            self.server.version < (min_version or consts.system.MIN_SERVER_VERSION)
        ):
            return None

        return self.server.get_comms_endpoint(path=method)

    def get(self, method: str, *, min_server_version: str | None = None) -> typing.Any:
        url = self.get_comms_endpoint(method, min_server_version)
        if not url:
            return None

        with self.setup_session(min_server_version=min_server_version) as session:
            response = session.get(
                url, timeout=(consts.net.DEFAULT_CONNECT_TIMEOUT, consts.net.DEFAULT_REQUEST_TIMEOUT)
            )
            if not response.ok:
                logger.error(
                    "Error requesting %s from server %s: %s", method, self.server.hostname, response.text
                )
                return None

            return response.json()

    def post(self, method: str, data: typing.Any, *, min_server_version: str | None = None) -> typing.Any:
        url = self.get_comms_endpoint(method, min_server_version)
        if not url:
            return None

        with self.setup_session(min_server_version=min_server_version) as session:
            response = session.post(
                url, json=data, timeout=(consts.net.DEFAULT_CONNECT_TIMEOUT, consts.net.DEFAULT_REQUEST_TIMEOUT)
            )
            if not response.ok:
                logger.error(
                    "Error requesting %s from server %s: %s", method, self.server.hostname, response.text
                )
                return None

            return response.json()

    @restrain_server
    def notify_assign(
        self, userservice: "models.UserService", service_type: "types.services.ServiceType", count: int
    ) -> bool:
        """
        Notifies assign of user service to server

        Args:
            userservice: User service to notify
            service_type: Type of service to notify
            count: Number of "logins" to notify

        Returns:
            True if notification was sent, False otherwise
        """
        logger.debug("Notifying assign of service %s to server %s", userservice.uuid, self.server.host)
        self.post(
            "assign",
            types.connections.AssignRequest(
                udsuser=userservice.user.name + "@" + userservice.user.manager.name if userservice.user else "",
                udsuser_uuid=userservice.user.uuid if userservice.user else "",
                userservice_uuid=userservice.uuid,
                service_type=service_type,
                assignations=count,
            ).as_dict(),
        )
        return True

    @restrain_server
    def notify_preconnect(
        self, userservice: "models.UserService", info: "types.connections.ConnectionData"
    ) -> bool:
        """
        Notifies preconnect to server, if this allows it

        Args:
            userservice: User service to notify
            info: Connection data to notify

        Returns:
            True if notification was sent, False otherwise
        """
        src = userservice.get_connection_source()

        logger.debug("Notifying preconnect of service %s to server %s", userservice.uuid, self.server.host)

        # Fix username to contain the domain if needed
        username = info.username
        if info.domain:
            if "@" in username:
                username = username.split("@")[0]
            if "." in info.domain:  # FQDN domain
                username = f"{username}@{info.domain}"
            else:  # NetBIOS domain
                username = f"{info.domain}\\{username}"

        connect_data = types.connections.PreconnectRequest(
            user=username,  # The username that will be used to login
            protocol=info.protocol,
            ip=src.ip,
            hostname=src.hostname,
            udsuser=userservice.user.name + "@" + userservice.user.manager.name if userservice.user else "",
            udsuser_uuid=userservice.user.uuid if userservice.user else "",
            userservice_uuid=userservice.uuid,
            service_type=info.service_type,
        )

        logger.debug("Preconnect data to send: %s", connect_data)

        self.post(
            "preconnect",
            connect_data.as_dict(),
        )
        return True

    @restrain_server
    def notify_release(self, userservice: "models.UserService") -> bool:
        """
        Notifies removal of user service to server
        """
        logger.debug("Notifying release of service %s to server %s", userservice.uuid, self.server.host)
        self.post("release", types.connections.ReleaseRequest(userservice_uuid=userservice.uuid).as_dict())

        return True

    def get_stats(self, enable_refresh: bool = False) -> "types.servers.ServerStats | None":
        """
        Returns the stats of a server
        """
        # If stored stats are still valid, return them
        stats = self.server.stats
        if stats and (stats.is_valid or not enable_refresh):
            return stats

        logger.debug("Getting stats from server %s", self.server.host)
        try:
            data = self.get("stats")  # Unmanaged servers will return None
            if data is None:
                return None
        except Exception as e:
            logger.error("Error getting stats from server %s: %s", self.server.host, e)
            if stats:
                return stats  # Better return old stats than nothing
            return None

        # Will store stats on property, so no save is needed
        self.server.stats = types.servers.ServerStats.from_dict(data)
        return self.server.stats
