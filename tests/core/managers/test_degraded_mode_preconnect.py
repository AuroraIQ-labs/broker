#
# Copyright (c) 2026 Virtual Cable S.L.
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
Author: Andres Schumann, aschumann at virtualcable dot es

Degraded mode skips the reachability check and the pre-connect in the ready path
of UserServiceManager.get_user_service_info.
"""

import typing
from unittest import mock

from tests.fixtures import services as services_fixtures
from tests.utils.test import UDSTransactionTestCase
from uds import models
from uds.core import types as core_types
from uds.core.managers.userservice import UserServiceManager
from uds.core.ui import gui
from uds.transports.RDP.rdp import RDPTransport

IP = "10.0.0.1"
OS_INFO = core_types.os.DetectedOsInfo(core_types.os.KnownOS.LINUX, core_types.os.KnownBrowser.CHROME, "1.0.0")
SKIPPED_LOG_MESSAGE = "Degraded mode: pre-connect skipped"


class TestDegradedModePreconnect(UDSTransactionTestCase):
    def _assigned_userservice_with_rdp(self, degraded: bool) -> tuple[models.UserService, models.Transport]:
        userservice = services_fixtures.create_db_assigned_userservices()[0]
        transport = models.Transport(name=f"RDP degraded={degraded}", data_type=RDPTransport.type_type)
        transport.save()
        instance = transport.get_instance()
        typing.cast(gui.CheckBoxField, instance.degraded_mode).value = degraded
        transport.data = instance.serialize()
        transport.save()
        userservice.deployed_service.transports.add(transport)
        return userservice, transport

    def _run_ready_path(self, degraded: bool) -> tuple[mock.MagicMock, mock.MagicMock, list[str]]:
        userservice, transport = self._assigned_userservice_with_rdp(degraded)
        user = userservice.user
        assert user is not None
        with (
            mock.patch.object(models.UserService, "is_ready", return_value=True),
            mock.patch.object(type(userservice.get_instance()), "get_ip", return_value=IP),
            mock.patch.object(UserServiceManager, "check_user_service_uuid", return_value=True),
            mock.patch.object(RDPTransport, "get_connection_info", return_value=mock.MagicMock()),
            mock.patch.object(UserServiceManager, "notify_preconnect") as notify_preconnect,
            mock.patch("uds.core.util.net.test_connectivity", return_value=True) as test_conn,
            mock.patch("uds.core.managers.userservice.log") as log_mock,
        ):
            UserServiceManager.manager().get_user_service_info(
                user, OS_INFO, IP, f"A{userservice.uuid}", transport.uuid, test_userservice_status=True
            )
        logged_messages = [call.args[2] for call in log_mock.log.call_args_list if len(call.args) > 2]
        return notify_preconnect, test_conn, logged_messages

    def test_degraded_mode_skips_reachability_and_preconnect_and_logs_it(self) -> None:
        notify_preconnect, test_conn, logged_messages = self._run_ready_path(degraded=True)
        test_conn.assert_not_called()
        notify_preconnect.assert_not_called()
        self.assertIn(SKIPPED_LOG_MESSAGE, logged_messages)

    def test_normal_mode_checks_reachability_and_sends_preconnect(self) -> None:
        notify_preconnect, test_conn, logged_messages = self._run_ready_path(degraded=False)
        test_conn.assert_called_once()
        notify_preconnect.assert_called_once()
        self.assertNotIn(SKIPPED_LOG_MESSAGE, logged_messages)
