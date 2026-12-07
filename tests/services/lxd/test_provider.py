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

import typing
from unittest import mock

from tests.utils.test import UDSTestCase
from uds.core import environment
from uds.core import exceptions
from uds.core import services
from uds.core import types
from uds.services.LXD import provider
from uds.services.LXD import service
from uds.services.LXD import service_fixed
from uds.services.LXD.lxd import client
from uds.services.LXD.lxd import exceptions as lxd_exceptions

from . import fixtures


class TestLXDProvider(UDSTestCase):
    """
    Provider registration, validation, connection test and availability.
    """

    def test_registration(self) -> None:
        self.assertEqual(provider.LXDProvider.type_type, "LXDPlatform")
        self.assertEqual(
            provider.LXDProvider.offers,
            [service.LXDService, service_fixed.LXDServiceFixed],
        )
        self.assertEqual(service.LXDService.type_type, "LXDLinkedService")
        self.assertIn("client_key", provider.LXDProvider.sensitive_fields)
        self.assertTrue(issubclass(provider.LXDProvider, services.ServiceProvider))

    def test_defaults_verify_tls(self) -> None:
        prov = provider.LXDProvider(
            environment=environment.Environment.private_environment("lxd-defaults"),
        )
        self.assertTrue(prov.verify_ssl.as_bool())
        self.assertEqual(prov.server_fingerprint.value, "")
        self.assertEqual(prov.lxd_project.value, "default")

    def test_values_reach_the_client(self) -> None:
        prov = fixtures.create_provider(
            endpoint=" https://lxd.example.com:8443/ ",
            target_member="m2",
        )
        api = prov.api
        self.assertEqual(api.endpoint, "https://lxd.example.com:8443")
        self.assertEqual(api.project, "uds-test")
        self.assertEqual(api.target, "m2")
        self.assertEqual(api.timeout, 10)
        self.assertIs(api.tls_mode, client.TLSMode.PINNED)
        self.assertIs(prov.api, api)
        with mock.patch.object(api, "close") as close:
            prov.initialize({})
        close.assert_called_once_with()  # Its connections are not left open
        self.assertIsNot(prov.api, api)

    def test_tls_fields_are_together_in_the_advanced_tab(self) -> None:
        prov = fixtures.create_provider()
        for field in ("verify_ssl", "ca_certificate", "server_fingerprint"):
            with self.subTest(field=field):
                self.assertEqual(getattr(prov, field)._field_info.tab, types.ui.Tab.ADVANCED)
        self.assertNotIn("admin guide", prov.client_cert._field_info.tooltip)

    def test_validation(self) -> None:
        rsa_key, rsa_cert = fixtures.make_cert("uds.example.com", rsa_key=True)
        other_key, _ = fixtures.make_cert("other.example.com")
        for values, message in (
            ({"endpoint": "http://lxd.example.com:8443"}, "https://"),
            ({"server_fingerprint": "ab:cd"}, "SHA-256"),
            (
                {"ca_certificate": "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----"},
                "CA certificate",
            ),
            ({"client_key": other_key}, "do not match"),
            ({"client_cert": "not a certificate"}, "do not match"),
            (
                {"client_key": "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----"},
                "do not match",
            ),
            # Names that would change the LXD URL
            ({"lxd_project": "uds/../default"}, "project name"),
            ({"lxd_project": "uds?project=default"}, "project name"),
            ({"lxd_project": "uds#x"}, "project name"),
            ({"lxd_project": "uds test"}, "project name"),
            ({"lxd_project": ""}, "project name"),
            ({"target_member": "m1/../m2"}, "cluster member name"),
            ({"target_member": "m 1"}, "cluster member name"),
        ):
            with self.subTest(values=list(values)):
                with self.assertRaises(exceptions.ui.ValidationError) as ctx:
                    fixtures.create_provider(**values)
                self.assertIn(message, str(ctx.exception))
        # ECDSA (lxc's own client certificates) and RSA pairs are both accepted
        fixtures.create_provider()
        fixtures.create_provider(client_cert=rsa_cert, client_key=rsa_key)
        fixtures.create_provider(
            server_fingerprint="",
            ca_certificate=fixtures.make_cert("CA", ca=True)[1],
        )
        fixtures.create_provider(lxd_project="uds_test-2.b", target_member="micro-1.lan")

    def test_certificate_matches_key(self) -> None:
        self.assertTrue(client.certificate_matches_key(fixtures.CLIENT_CERT, fixtures.CLIENT_KEY))
        self.assertFalse(
            client.certificate_matches_key(fixtures.CLIENT_CERT, fixtures.make_cert("x")[0]),
        )
        self.assertFalse(client.certificate_matches_key("", ""))

    def test_connection_results(self) -> None:
        with fixtures.patched_provider() as prov:
            result = prov.test_connection()
            self.assertTrue(result.success)
            self.assertIn("6.10.2", result.error)
            fixtures.fake_of(prov).down = True
            result = prov.test_connection()
            self.assertFalse(result.success)
            self.assertIn("Cannot reach", result.error)

    def test_insecure_connection_is_reported(self) -> None:
        with fixtures.patched_provider(verify_ssl=False, server_fingerprint="") as prov:
            api = typing.cast(mock.MagicMock, prov.api)
            api.tls_mode = client.TLSMode.INSECURE
            with mock.patch.object(prov, "do_log") as do_log:
                result = prov.test_connection()
                do_log.assert_called_once()
                do_log.reset_mock()
                with mock.patch.object(prov, "get_uuid", return_value=""):
                    prov.test_connection()  # Unsaved (admin "test" of a form): no log object
                do_log.assert_not_called()
            self.assertTrue(result.success)
            self.assertIn("NOT verified", result.error)
        with fixtures.patched_provider() as prov:
            self.assertEqual(prov.tls_warning(), "")

    def test_is_available(self) -> None:
        with fixtures.patched_provider() as prov:
            self.assertTrue(prov.is_available())
        with fixtures.patched_provider() as prov:
            fixtures.fake_of(prov).down = True
            self.assertFalse(prov.is_available())

    def test_static_test(self) -> None:
        env = environment.Environment.private_environment("lxd-static-test")
        result = provider.LXDProvider.test(
            env,
            fixtures.PROVIDER_VALUES_DICT | {"endpoint": "http://x"},
        )
        self.assertFalse(result.success)
        self.assertIn("https://", result.error)
        with mock.patch.object(
            client.LXDClient, "test", side_effect=lxd_exceptions.LXDAuthError("not trusted", 403)
        ):
            result = provider.LXDProvider.test(env, fixtures.PROVIDER_VALUES_DICT)
        self.assertFalse(result.success)
        self.assertIn("not trusted", result.error)
