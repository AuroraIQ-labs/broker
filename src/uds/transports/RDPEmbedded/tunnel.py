#
# Copyright (c) 2026 Virtual Cable S.L.
# All rights reservem.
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

import logging
import typing

from django.utils.translation import gettext_noop as _

from uds.core import types
from uds.core.util import fields
from uds.models import TicketStore

from .common import BaseRDPEmbeddedTransport
from .common import RDPTunnelParams

# Not imported at runtime, just for type checking
if typing.TYPE_CHECKING:
    from uds import models
    from uds.core.types.requests import ExtendedHttpRequestWithUser

logger: logging.Logger = logging.getLogger(__name__)


class TRDPEmbeddedTransport(BaseRDPEmbeddedTransport):
    """
    Provides access via RDP to service.
    This transport can use an domain. If username processed by authenticator contains '@', it will split it and left-@-part will be username, and right password
    """

    is_base = False

    type_name = _("Embedded RDP Client")
    type_type = "TRDPEmbeddedTransport"
    type_description = _("RDP Embedded Client. Tunneled connection.")
    icon_file = "rdp-tunnel.png"
    group = types.transports.Grouping.TUNNELED

    tunnel = fields.tunnel_field()
    startup_time = fields.tunnel_startup_time_secs()

    force_empty_creds = BaseRDPEmbeddedTransport.force_empty_creds
    forced_username = BaseRDPEmbeddedTransport.forced_username
    forced_password = BaseRDPEmbeddedTransport.forced_password
    force_no_domain = BaseRDPEmbeddedTransport.force_no_domain
    forced_domain = BaseRDPEmbeddedTransport.forced_domain

    allow_drives = BaseRDPEmbeddedTransport.allow_drives
    enforce_drives = BaseRDPEmbeddedTransport.enforce_drives
    use_nla = BaseRDPEmbeddedTransport.use_nla
    use_sso = BaseRDPEmbeddedTransport.use_sso
    best_experience = BaseRDPEmbeddedTransport.best_experience
    rdp_port = BaseRDPEmbeddedTransport.rdp_port

    enable_audio = BaseRDPEmbeddedTransport.enable_audio
    enable_microphone = BaseRDPEmbeddedTransport.enable_microphone
    enable_webcam = BaseRDPEmbeddedTransport.enable_webcam
    webcam_quality = BaseRDPEmbeddedTransport.webcam_quality
    webcam_fps = BaseRDPEmbeddedTransport.webcam_fps
    webcam_max_width = BaseRDPEmbeddedTransport.webcam_max_width
    webcam_max_height = BaseRDPEmbeddedTransport.webcam_max_height
    enable_smartcard = BaseRDPEmbeddedTransport.enable_smartcard
    enable_clipboard = BaseRDPEmbeddedTransport.enable_clipboard
    enable_printers = BaseRDPEmbeddedTransport.enable_printers
    sound_latency_threshold = BaseRDPEmbeddedTransport.sound_latency_threshold
    use_local_scaler = BaseRDPEmbeddedTransport.use_local_scaler

    screen_size = BaseRDPEmbeddedTransport.screen_size

    degraded_mode = BaseRDPEmbeddedTransport.degraded_mode

    @typing.override
    def get_transport_script(  # pylint: disable=too-many-locals
        self,
        userservice: "models.UserService",
        transport: "models.Transport",
        ip: str,
        os: "types.os.DetectedOsInfo",
        user: "models.User",
        password: str,
        request: "ExtendedHttpRequestWithUser",
    ) -> "types.transports.TransportScript":
        # We use helper to keep this clean

        ci = self.get_connection_info(userservice, user, password)

        ticket = TicketStore.create_for_tunnel(
            userservice=userservice,
            port=self.rdp_port.as_int(),
            validity=self.startup_time.as_int() + 60,  # Ticket overtime
        )

        tunnel_fields = fields.get_tunnel_from_field(self.tunnel)
        tunnel_host, tunnel_port = tunnel_fields.host, tunnel_fields.port

        data = self.build_connection_params(
            ip,
            ci,
            tunnel=RDPTunnelParams(
                host=tunnel_host,
                port=tunnel_port,
                ticket=ticket,
                startup_time=self.startup_time.as_int() * 1000,  # In milliseconds
            ),
        )
        if os.os not in (types.os.KnownOS.WINDOWS, types.os.KnownOS.LINUX, types.os.KnownOS.MAC_OS):
            logger.error(
                "Os not valid for RDP Transport: %s",
                request.META.get("HTTP_USER_AGENT", "Unknown"),
            )
            return super().get_transport_script(
                userservice,
                transport,
                ip,
                os,
                user,
                password,
                request,
            )

        return self.get_script(os.os.os_name(), "tunnel", data.as_dict(), associated_ticket=ticket)
