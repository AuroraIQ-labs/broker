#
# Copyright (c) 2026 AuroraIQ Cloud Solutions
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
#    * Neither the name of the copyright holder nor the names of its contributors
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
Author: Aymen Frikha, aymen.frikha at auroraiq dot cloud
"""

import logging
import re
import typing

from django.utils.translation import gettext
from django.utils.translation import gettext_noop as _

from uds.core import consts
from uds.core import exceptions
from uds.core import types
from uds.core.services import ServiceProvider
from uds.core.ui import gui
from uds.core.util import fields
from uds.core.util.decorators import cached

from .lxd import client
from .lxd import exceptions as lxd_exceptions
from .service import LXDService
from .service_fixed import LXDServiceFixed

# Not imported at runtime, just for type checking
if typing.TYPE_CHECKING:
    from uds.core import environment
    from uds.core.services import Service

logger: logging.Logger = logging.getLogger(__name__)

# Project and cluster member names put in LXD URLs: letters, digits, "-", "_" and "." only (no "/",
# "?", "#" or white space, which would change the request)
_LXD_NAME_RE: typing.Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")


def cache_key_helper(self: "LXDProvider") -> str:
    """
    Cache key of the "reachable" check: one entry per endpoint, project and identity.
    """
    return self.api.cache_key()


class LXDProvider(ServiceProvider):
    """
    LXD / MicroCloud provider: one LXD project, reached over HTTPS with a (restricted) client
    certificate.
    """

    offers: typing.ClassVar[list[type["Service"]]] = [LXDService, LXDServiceFixed]
    type_name = _("LXD / MicroCloud")
    type_type = "LXDPlatform"
    type_description = _(
        "LXD containers and virtual machines (single server, cluster or MicroCloud)",
    )
    icon_file = "provider.png"
    group = types.services.ProviderGrouping.HYPERVISORS

    # The client key is a multi-line PEM, so a TextField (PasswordField is single-line); redact it
    # in REST/MCP
    sensitive_fields = ("client_key",)

    endpoint = gui.TextField(
        order=1,
        length=256,
        label=_("LXD API URL"),
        tooltip=_("HTTPS URL of the LXD API, e.g. https://lxd.example.com:8443"),
        required=True,
    )
    lxd_project = gui.TextField(
        order=2,
        length=64,
        label=_("Project"),
        tooltip=_(
            "LXD project of the templates and desktops; every operation is confined to it",
        ),
        required=True,
        default="default",
    )
    client_cert = gui.TextField(
        order=10,
        length=8192,
        lines=5,
        label=_("Client certificate"),
        tooltip=_(
            "PEM certificate trusted by LXD, restricted to the project",
        ),
        required=True,
        tab=types.ui.Tab.CREDENTIALS,
    )
    client_key = gui.TextField(
        order=11,
        length=8192,
        lines=5,
        label=_("Client key"),
        tooltip=_("PEM private key of the client certificate (unencrypted)"),
        required=True,
        tab=types.ui.Tab.CREDENTIALS,
    )
    verify_ssl = fields.verify_ssl_field(order=20, tab=types.ui.Tab.ADVANCED)
    ca_certificate = gui.TextField(
        order=21,
        length=16384,
        lines=4,
        label=_("CA certificate"),
        tooltip=_(
            "Optional PEM certificate(s) used, instead of the system trust store, "
            "to verify the server. "
            "The server name in the URL must match the server certificate."
        ),
        required=False,
        tab=types.ui.Tab.ADVANCED,
    )
    server_fingerprint = gui.TextField(
        order=22,
        length=128,
        label=_("Server certificate fingerprint"),
        tooltip=_(
            "Optional SHA-256 fingerprint of the LXD server certificate "
            "(lxc info | grep fingerprint). "
            "If set, only that exact certificate is accepted, whatever the other TLS settings."
        ),
        required=False,
        tab=types.ui.Tab.ADVANCED,
    )
    target_member = gui.TextField(
        order=30,
        length=64,
        label=_("Cluster member"),
        tooltip=_("Optional cluster member to create instances on. Empty lets LXD place them."),
        required=False,
        tab=types.ui.Tab.ADVANCED,
    )
    concurrent_creation_limit = fields.concurrent_creation_limit_field()
    concurrent_removal_limit = fields.concurrent_removal_limit_field()
    timeout = fields.timeout_field()

    _cached_api: "client.LXDClient | None" = None

    @typing.override
    def initialize(self, values: "types.core.ValuesType") -> None:
        if self._cached_api is not None:  # Config may have changed, do not reuse the client
            self._cached_api.close()
            self._cached_api = None
        if not values:
            return
        if not _LXD_NAME_RE.fullmatch(self.lxd_project.value.strip()):
            raise exceptions.ui.ValidationError(
                gettext("The LXD project name may only contain letters, digits, '-', '_' and '.'"),
            )
        target = self.target_member.value.strip()
        if target and not _LXD_NAME_RE.fullmatch(target):
            raise exceptions.ui.ValidationError(
                gettext("The cluster member name may only contain letters, digits, '-', '_', '.'"),
            )
        if not self.endpoint.value.strip().lower().startswith("https://"):
            raise exceptions.ui.ValidationError(gettext("The LXD API URL must start with https://"))
        if self.server_fingerprint.value.strip():
            try:
                client.normalize_fingerprint(self.server_fingerprint.value)
            except ValueError:
                raise exceptions.ui.ValidationError(
                    gettext("The server fingerprint must be a SHA-256 hash (64 hexadecimal digits)")
                ) from None
        try:
            fields.get_certificates_from_field(self.ca_certificate)
        except Exception:
            raise exceptions.ui.ValidationError(
                gettext("The CA certificate is not a valid PEM certificate")
            ) from None
        if not client.certificate_matches_key(
            self.client_cert.value.strip(),
            self.client_key.value.strip(),
        ):
            raise exceptions.ui.ValidationError(
                gettext("The client certificate and key are not valid PEM, or do not match")
            )

    @property
    def api(self) -> "client.LXDClient":
        """
        The LXD client for this configuration (rebuilt after initialize()).
        """
        if self._cached_api is None:
            self._cached_api = client.LXDClient(
                endpoint=self.endpoint.value.strip().rstrip("/"),
                project=self.lxd_project.value.strip(),
                client_cert=self.client_cert.value,
                client_key=self.client_key.value,
                verify_ssl=self.verify_ssl.as_bool(),
                ca_certificate=self.ca_certificate.value,
                server_fingerprint=self.server_fingerprint.value,
                target=self.target_member.value.strip(),
                timeout=self.timeout.as_int(),
            )
        return self._cached_api

    def tls_warning(self) -> str:
        """
        Text to show when the server certificate is not verified, "" otherwise.
        """
        if self.api.tls_mode is client.TLSMode.INSECURE:
            return gettext(
                "WARNING: the LXD server certificate is NOT verified "
                "(Verify SSL is off and no fingerprint is set)"
            )
        return ""

    def test_connection(self) -> types.core.TestResult:
        """
        Connects, checks trust and project; warns (log and result text) if TLS is not verified.
        """
        try:
            description = self.api.test()
        except lxd_exceptions.LXDError as e:
            return types.core.TestResult(False, gettext("Connection failed: {}").format(e))
        warning = self.tls_warning()
        if warning and self.get_uuid():  # A "test" of an unsaved form has no log object
            self.do_log(types.log.LogLevel.WARNING, warning)
        return types.core.TestResult(
            True, " ".join(filter(None, [gettext("Connected to {}.").format(description), warning]))
        )

    @cached("reachable", consts.cache.SHORT_CACHE_TIMEOUT, key_helper=cache_key_helper)
    def is_available(self) -> bool:
        """
        True if the server answers and trusts us (cached for a short time).
        """
        try:
            self.api.test()
            return True
        except lxd_exceptions.LXDError:
            return False

    @staticmethod
    @typing.override
    def test(
        env: "environment.Environment",
        data: "types.core.ValuesType",
    ) -> "types.core.TestResult":
        """
        "Test" button of the administration: validates the values, then tests the connection.
        """
        try:
            return LXDProvider(env, data).test_connection()
        except exceptions.ui.ValidationError as e:
            return types.core.TestResult(False, str(e))
