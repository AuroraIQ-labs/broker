#
# Copyright (c) 2022 Virtual Cable S.L.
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
import typing

from uds import models
from uds.core import consts
from uds.core import types
from uds.core.managers import crypto

from ....utils import random_hostname
from ....utils import random_ip_v4
from ....utils import random_ip_v6
from ....utils import random_mac
from ....utils import rest

logger: logging.Logger = logging.getLogger(__name__)


class ServerRegisterTest(rest.test.RESTTestCase):
    """
    Test server functionality
    """

    _data: dict[str, typing.Any]

    @typing.override
    def setUp(self) -> None:
        super().setUp()
        self._data = {
            "ip": "",  # To be set on tests
            "port": consts.net.SERVER_DEFAULT_LISTEN_PORT,
            "type": "",  # To be set on tests
            "subtype": crypto.CryptoManager.manager().random_string(10),
            "os": "",  # To be set on tests
            "hostname": "test",
            "log_level": types.log.LogLevel.INFO.value,
            "mac": random_mac(),
        }
        self.login(as_admin=True)  # Registration is ADMIN-only

    def ip_type_os_generator(self) -> collections.abc.Generator[tuple[str, int, str], None, None]:
        for ip_v in 4, 6:
            for type in types.servers.ServerType:
                for os in types.os.KnownOS:
                    ip = random_ip_v4() if ip_v == 4 else random_ip_v6()
                    yield ip, type.value, os.value[0]

    def test_valid_register(self) -> None:
        """
        Test server rest api registration
        """

        for ip, type, os in self.ip_type_os_generator():
            self._data["hostname"] = random_hostname()
            self._data["ip"] = ip
            self._data["port"] = 1234
            self._data["mac"] = random_mac()
            self._data["type"] = type
            self._data["os"] = os
            response = self.client.rest_post(
                "servers/register",
                data=self._data,
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 200)
            # This is the server token, should exist on self._database
            token = response.json()["result"]

            server = models.Server.objects.get(token_hash=models.Server.hash_token(token))
            self.assertEqual(server.ip, self._data["ip"])
            self.assertEqual(server.listen_port, self._data["port"])
            self.assertEqual(server.type, self._data["type"])
            self.assertEqual(server.subtype, self._data["subtype"])
            self.assertEqual(server.mac, self._data["mac"])
            self.assertEqual(server.hostname, self._data["hostname"])
            self.assertEqual(server.log_level, self._data["log_level"])
            self.assertEqual(server.os_type, self._data["os"].lower())

            # Second register from same ip and type will update hostname, mac and subtype
            self._data2 = self._data.copy()
            self._data2["ip"] = random_ip_v4()
            self._data2["subtype"] = "test2"
            self._data2["mac"] = random_mac()
            self._data2["os"] = (
                types.os.KnownOS.UNKNOWN.value[0]
                if os != types.os.KnownOS.UNKNOWN.value[0]
                else types.os.KnownOS.WINDOWS.value[0]
            )
            response = self.client.rest_post(
                "servers/register",
                data=self._data2,
                content_type="application/json",
            )

            token2 = response.json()["result"]  # Re-registration rotates the token
            self.assertNotEqual(token, token2)
            self.assertFalse(models.Server.validate_token(token, server_type=types.servers.ServerType(type)))
            self.assertTrue(models.Server.validate_token(token2, server_type=types.servers.ServerType(type)))

            server = models.Server.objects.get(token_hash=models.Server.hash_token(token2))
            self.assertEqual(server.properties.get("token_hint"), models.Server.token_hint(token2))

            self.assertEqual(server.hostname, self._data["hostname"])
            self.assertEqual(server.type, self._data2["type"])
            self.assertEqual(server.subtype, self._data2["subtype"])
            self.assertEqual(server.hostname, self._data2["hostname"])
            self.assertEqual(server.mac, self._data2["mac"])
            # Rest of fields should be the same

    def test_register_with_optional_timezone(self) -> None:
        """
        Test the optional timezone field: legacy clients (no timezone) must
        keep working, and servers reporting it get it stored as a property.
        """

        self._data["hostname"] = random_hostname()
        self._data["ip"] = random_ip_v4()
        self._data["type"] = types.servers.ServerType.SERVER.value
        self._data["os"] = types.os.KnownOS.LINUX.value[0]

        # Without timezone: registered, but no timezone stored (legacy path)
        response = self.client.rest_post(
            "servers/register",
            data=self._data,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        token = response.json()["result"]
        server = models.Server.objects.get(token_hash=models.Server.hash_token(token))
        self.assertIsNone(server.properties.get("timezone"))

        # Re-register with a timezone: same row (token rotated), property stored
        self._data["timezone"] = "Europe/Madrid"
        response = self.client.rest_post(
            "servers/register",
            data=self._data,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        token2 = response.json()["result"]
        self.assertNotEqual(token, token2)
        server = models.Server.objects.get(token_hash=models.Server.hash_token(token2))
        self.assertEqual(server.properties.get("timezone"), "Europe/Madrid")

    def test_register_broker_generated_certificate(self) -> None:
        """
        request_certificate=True without a client cert: the broker generates
        the keypair (actor model), stores the cert for pinning, and returns
        private/public/password to the registering server.
        """
        self._data["hostname"] = random_hostname()
        self._data["ip"] = random_ip_v4()
        self._data["type"] = types.servers.ServerType.SERVER.value
        self._data["request_certificate"] = True

        response = self.client.rest_post(
            "servers/register",
            data=self._data,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        token = body["result"]
        cert_info = body["certificate"]
        self.assertIn("private", cert_info)
        self.assertIn("public", cert_info)
        self.assertIn("password", cert_info)
        self.assertTrue(cert_info["public"].startswith("-----BEGIN CERTIFICATE-----"))
        self.assertTrue(cert_info["private"].startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        self.assertTrue(cert_info["password"])

        server = models.Server.objects.get(token_hash=models.Server.hash_token(token))
        # The generated cert is stored for broker->server pinning
        self.assertEqual(server.certificate, cert_info["public"])

        # The private key must be encrypted with the returned password and
        # must match the certificate public key.
        from cryptography.hazmat.primitives import serialization
        from cryptography import x509

        key = serialization.load_pem_private_key(
            cert_info["private"].encode(), password=cert_info["password"].encode()
        )
        cert = x509.load_pem_x509_certificate(cert_info["public"].encode())
        self.assertEqual(
            key.public_key().public_numbers(),  # type: ignore[attr-defined]
            cert.public_key().public_numbers(),  # type: ignore[attr-defined]
        )
        # Hostname is present as DNS SAN (clients may connect by name)
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertIn(self._data["hostname"], san.get_values_for_type(x509.DNSName))

    def test_generated_certificate_is_not_a_ca(self) -> None:
        """
        The generated cert must be an end-entity (ca=False): webpki-based
        launcher pinning rejects CA-shaped certs presented as end-entity
        (CaUsedAsEndEntity). Self-signed ca=False remains its own trust
        anchor for exact pinning.
        """
        from cryptography import x509

        from uds.core.util import security

        _key, cert_pem, _pw = security.create_self_signed_cert(
            random_ip_v4(), with_password=True, hostname=random_hostname()
        )
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        self.assertFalse(bc.ca)
        self.assertIsNone(bc.path_length)
        # Still self-signed: issuer == subject
        self.assertEqual(cert.issuer, cert.subject)

    def test_register_client_certificate_unchanged(self) -> None:
        """
        Legacy 4.0-style clients send their own certificate: it is stored
        as-is and NO key material is returned (compat path).
        """
        from uds.core.util import security

        _key, cert_pem, _pw = security.create_self_signed_cert(random_ip_v4(), with_password=True)
        self._data["hostname"] = random_hostname()
        self._data["ip"] = random_ip_v4()
        self._data["type"] = types.servers.ServerType.SERVER.value
        self._data["certificate"] = cert_pem
        self._data["request_certificate"] = True  # even if asked, client cert wins

        response = self.client.rest_post(
            "servers/register",
            data=self._data,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertNotIn("certificate", body)
        server = models.Server.objects.get(token_hash=models.Server.hash_token(body["result"]))
        self.assertEqual(server.certificate, cert_pem)

    def test_registration_requires_admin(self) -> None:
        """
        servers/register is ADMIN-only: staff gets 403 for ANY server type
        (the route no longer issues bearer tokens to staff), while admin
        succeeds.
        """
        self._data["hostname"] = random_hostname()
        self._data["ip"] = random_ip_v4()
        self._data["type"] = types.servers.ServerType.SERVER.value
        self._data["os"] = types.os.KnownOS.LINUX.value[0]

        # As staff: role-denied before any validation
        self.login(as_admin=False)
        response = self.client.rest_post(
            "servers/register",
            data=self._data,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 403)

        # As admin: accepted
        self.login(as_admin=True)
        response = self.client.rest_post(
            "servers/register",
            data=self._data,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        token = response.json()["result"]
        server = models.Server.objects.get(token_hash=models.Server.hash_token(token))
        self.assertEqual(server.type, types.servers.ServerType.SERVER.value)

        # Tunnel and actor types also register fine as admin
        for server_type in (types.servers.ServerType.TUNNEL, types.servers.ServerType.ACTOR):
            self._data["hostname"] = random_hostname()
            self._data["ip"] = random_ip_v4()
            self._data["type"] = server_type.value
            response = self.client.rest_post(
                "servers/register",
                data=self._data,
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 200)
            token = response.json()["result"]
            server = models.Server.objects.get(token_hash=models.Server.hash_token(token))
            self.assertEqual(server.type, server_type.value)

    def test_register_no_certificate_legacy_and_tunnel(self) -> None:
        """
        Without request_certificate and without a client cert, registration
        stays valid with empty certificate (legacy servers), and tunnels
        never get a generated cert even if they (wrongly) ask for one.
        """
        self._data["hostname"] = random_hostname()
        self._data["ip"] = random_ip_v4()
        self._data["type"] = types.servers.ServerType.SERVER.value

        response = self.client.rest_post(
            "servers/register",
            data=self._data,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertNotIn("certificate", body)
        server = models.Server.objects.get(token_hash=models.Server.hash_token(body["result"]))
        self.assertEqual(server.certificate, "")

        # Tunnel asking for a cert: still no generation, registration valid.
        # Tunnel registration is ADMIN-only on this route, so switch to admin.
        self.login(as_admin=True)
        self._data["ip"] = random_ip_v4()
        self._data["type"] = types.servers.ServerType.TUNNEL.value
        self._data["request_certificate"] = True
        response = self.client.rest_post(
            "servers/register",
            data=self._data,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertNotIn("certificate", body)
        server = models.Server.objects.get(token_hash=models.Server.hash_token(body["result"]))
        self.assertEqual(server.certificate, "")

    def test_register_empty_certificate_field(self) -> None:
        """
        An explicitly empty certificate field behaves like absence:
        without request_certificate the registration stays valid with no
        cert stored; with request_certificate the broker generates one.
        """
        self._data["hostname"] = random_hostname()
        self._data["ip"] = random_ip_v4()
        self._data["type"] = types.servers.ServerType.SERVER.value
        self._data["certificate"] = ""

        # Empty cert, no request: legacy no-cert path, nothing returned
        response = self.client.rest_post(
            "servers/register",
            data=self._data,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertNotIn("certificate", body)
        server = models.Server.objects.get(token_hash=models.Server.hash_token(body["result"]))
        self.assertEqual(server.certificate, "")

        # Empty cert + request: broker generates and returns key material
        self._data["request_certificate"] = True
        response = self.client.rest_post(
            "servers/register",
            data=self._data,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        cert_info = body["certificate"]
        self.assertTrue(cert_info["private"])
        self.assertTrue(cert_info["public"])
        self.assertTrue(cert_info["password"])
        server = models.Server.objects.get(token_hash=models.Server.hash_token(body["result"]))
        self.assertEqual(server.certificate, cert_info["public"])

    def test_invalid_register(self) -> None:
        def _do_test(where: str) -> None:
            response = self.client.rest_post(
                "servers/register",
                data=self._data,
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 400)
            self.assertIn("valid", response.content.decode().lower(), where)  # Not valid or invalid match

        for ip, type, os in self.ip_type_os_generator():
            # Invalid IP
            self._data["ip"] = "invalid ip"
            self._data["type"] = type
            self._data["os"] = os
            _do_test("invalid ip")
            # Invalid port
            self._data["ip"] = ip
            self._data["port"] = 0
            _do_test("invalid port")
            # Invalid type
            self._data["ip"] = ip
            self._data["type"] = "x" * 32
            _do_test("invalid type")
            # Invalid subtype
            self._data["type"] = type
            self._data["subtype"] = "x" * 32
            _do_test("invalid subtype")
            # Invalid os
            self._data["subtype"] = ""
            self._data["os"] = "x" * 32
            _do_test("invalid os")
            # Invalid hostname
            self._data["os"] = os
            self._data["hostname"] = "x" * 256
            _do_test("invalid hostname")
            # Invalid mac
            self._data["hostname"] = "test"
            self._data["mac"] = "x" * 32
            _do_test("invalid mac")
            # Invalid json
            self._data["mac"] = random_mac()
            self._data["data"] = "invalid json"
            _do_test("invalid json")

    def test_invalid_user_not_staff_or_admin(self) -> None:
        self.login(self.plain_users[0])
        # Login successfull, but not admin or staff
        # Data is invalid, but we will get a 403 because we are not admin or staff
        response = self.client.rest_post(
            "servers/register",
            data=self._data,
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 403)
        self.assertIn("denied", response.content.decode().lower())
