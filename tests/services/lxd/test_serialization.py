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

# Tests read private state on purpose; test names say what they check
# pylint: disable=protected-access,missing-function-docstring

from tests.utils.test import UDSTransactionTestCase
from uds.core import environment
from uds.core import types
from uds.core.util import autoserializable
from uds.services.LXD import provider
from uds.services.LXD import service

from . import fixtures


class TestLXDSerialization(UDSTransactionTestCase):
    """
    Provider, service, publication and user service round trips (as stored in the database).
    """

    def _env(self) -> environment.Environment:
        return environment.Environment.private_environment("lxd-serialization")

    def test_provider_roundtrip(self) -> None:
        prov = fixtures.create_provider()
        restored = provider.LXDProvider(environment=self._env())
        restored.deserialize(prov.serialize())
        for field in fixtures.PROVIDER_VALUES_DICT:
            self.assertEqual(getattr(restored, field).value, getattr(prov, field).value, field)
        self.assertIs(restored.api.tls_mode, prov.api.tls_mode)

    def test_service_roundtrip(self) -> None:
        prov = fixtures.create_provider()
        srv = fixtures.create_service(prov)
        restored = service.LXDService(environment=self._env(), provider=prov)
        restored.deserialize(srv.serialize())
        for field in fixtures.SERVICE_VALUES_DICT:
            self.assertEqual(getattr(restored, field).value, getattr(srv, field).value, field)

    def test_publication_roundtrip(self) -> None:
        pub = fixtures.create_publication()
        pub._vmid = "e" * 64
        pub._operation = "op-2"
        restored = fixtures.create_publication(pub.service())
        restored._name = ""
        restored.unmarshal(pub.marshal())
        self.assertEqual(
            (restored._name, restored._vmid, restored._operation),
            ("UDS-Pub-pool-v1", "e" * 64, "op-2"),
        )

    def test_userservice_roundtrip(self) -> None:
        userservice = fixtures.create_userservice()
        userservice._name = "vdi001"
        userservice._mac = "02:16:3e:10:00:01"
        userservice._vmid = "uds-vdi001"
        userservice._operation = "op-1"
        userservice._queue = [types.services.Operation.CREATE, types.services.Operation.FINISH]
        data = userservice.marshal()
        self.assertTrue(data.startswith(autoserializable.HEADER_BASE))
        restored = fixtures.create_userservice(userservice.service())
        restored.unmarshal(data)
        for attr in ("_name", "_mac", "_vmid", "_operation", "_queue"):
            self.assertEqual(getattr(restored, attr), getattr(userservice, attr), attr)

    def test_core_fields_round_trip_with_pending(self) -> None:
        """
        A25: _pending (submission.py) is declared on each class; the core fields still round
        trip with it. A base order that hid the core's AutoSerializable fields (AutoSerializable
        follows the first AutoSerializable base only) would drop _queue, _vmid and _mac here.
        """
        queue = [types.services.Operation.STOP, types.services.Operation.FINISH]
        dynamic = fixtures.create_userservice()
        fixed = fixtures.create_userservice_fixed(fixtures.create_service_fixed())
        for original, restored in (
            (dynamic, fixtures.create_userservice(dynamic.service())),
            (fixed, fixtures.create_userservice_fixed(fixed.service())),
        ):
            with self.subTest(type(original).__name__):
                original._queue, original._vmid, original._mac = queue, "uds-x", "02:16:3e:10:00:09"
                original._pending = "STOP"
                restored.unmarshal(original.marshal())
                self.assertEqual(
                    (restored._queue, restored._vmid, restored._mac, restored._pending),
                    (queue, "uds-x", "02:16:3e:10:00:09", "STOP"),
                )
        pub = fixtures.create_publication()
        pub._vmid, pub._pending = "f" * 64, "DELETE"
        restored_pub = fixtures.create_publication(pub.service())
        restored_pub.unmarshal(pub.marshal())
        self.assertEqual((restored_pub._vmid, restored_pub._pending), ("f" * 64, "DELETE"))
