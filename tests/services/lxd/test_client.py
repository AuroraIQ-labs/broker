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

import contextlib
import hashlib
import http.server
import inspect
import json
import os
import shutil
import ssl
import stat
import tempfile
import threading
import typing
import warnings
from collections.abc import Generator
from unittest import mock

import requests
import urllib3.exceptions
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from tests.utils.test import UDSTestCase
from uds.core.exceptions import services_generics as generics
from uds.services.LXD.lxd import client
from uds.services.LXD.lxd import exceptions as lxd_exceptions
from uds.services.LXD.lxd import types as lxd_types

from . import fixtures


def _client(**kwargs: typing.Any) -> client.LXDClient:
    values: dict[str, typing.Any] = {
        "endpoint": "https://lxd.example.com:8443",
        "project": "uds-test",
        "client_cert": fixtures.CLIENT_CERT,
        "client_key": fixtures.CLIENT_KEY,
        "server_fingerprint": fixtures.FINGERPRINT,
    }
    values.update(kwargs)
    return client.LXDClient(**values)


def _response(status: int, payload: typing.Any) -> mock.MagicMock:
    response = mock.MagicMock()
    response.status_code = status
    response.json.return_value = payload
    return response


def _sync(metadata: typing.Any) -> mock.MagicMock:
    return _response(200, {"type": "sync", "status_code": 200, "metadata": metadata})


def _error(status: int, message: str) -> mock.MagicMock:
    return _response(
        status,
        {"type": "error", "error_code": status, "error": message, "metadata": None},
    )


@contextlib.contextmanager
def _patched_session(
    lxd: client.LXDClient, *responses: mock.MagicMock
) -> Generator[mock.MagicMock, None, None]:
    session = mock.MagicMock()
    session.request.side_effect = list(responses)
    lxd._session = session
    yield session.request


class _Handler(http.server.BaseHTTPRequestHandler):
    """
    Minimal LXD API answering GET /1.0, only to a client presenting a certificate.
    """

    def do_GET(self) -> None:  # http.server API
        peer = typing.cast(ssl.SSLSocket, self.connection).getpeercert()
        if not peer:  # The client certificate is required by the fake LXD
            body: dict[str, typing.Any] = {
                "type": "error",
                "error_code": 403,
                "error": "not authorized",
            }
            code = 403
        else:
            code = 200
            body = {
                "type": "sync",
                "status_code": 200,
                "metadata": {
                    "auth": "trusted",
                    "environment": {"server_version": "6.10.2", "server_name": "fake"},
                },
            }
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    @typing.override
    def log_message(self, format: str, *args: typing.Any) -> None:  # http.server API
        pass


class _QuietServer(http.server.ThreadingHTTPServer):
    """
    HTTPS test server that does not print the handshakes the tests make fail.
    """

    @typing.override
    def handle_error(self, request: typing.Any, client_address: typing.Any) -> None:
        pass  # Handshakes the tests make fail on purpose


@contextlib.contextmanager
def _tls_server(
    sans: tuple[str, ...] = ("127.0.0.1", "localhost"),
) -> Generator[tuple[str, str, str], None, None]:
    """
    Local HTTPS server (127.0.0.1) whose certificate (SANs "sans") is signed by a test CA, asking
    for the client certificate. Yields (url, CA certificate PEM, SHA-256 fingerprint of the server
    certificate).
    """
    ca = fixtures.make_cert("Test CA", ca=True)
    key, cert = fixtures.make_cert("lxd.test", sans=sans, issuer=ca)
    directory = tempfile.mkdtemp()
    try:
        with open(os.path.join(directory, "s.crt"), "w", encoding="ascii") as f:
            f.write(cert)
        with open(os.path.join(directory, "s.key"), "w", encoding="ascii") as f:
            f.write(key)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(os.path.join(directory, "s.crt"), os.path.join(directory, "s.key"))
        context.verify_mode = ssl.CERT_OPTIONAL
        context.load_verify_locations(cadata=fixtures.CLIENT_CERT)
        server = _QuietServer(("127.0.0.1", 0), _Handler)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        der = x509.load_pem_x509_certificate(cert.encode()).public_bytes(serialization.Encoding.DER)
        try:
            yield (
                f"https://127.0.0.1:{server.server_address[1]}",
                ca[1],
                hashlib.sha256(der).hexdigest(),
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
    finally:
        shutil.rmtree(directory)


class TestTLSSelection(UDSTestCase):
    """
    Which TLS mode a configuration selects, and fingerprint parsing.
    """

    def test_mode_precedence(self) -> None:
        """
        Pin > CA > system > insecure, whatever "verify_ssl" says when a pin is set.
        """
        for verify, ca, pin, expected in (
            (True, "", "", client.TLSMode.SYSTEM),
            (True, "CA", "", client.TLSMode.CUSTOM_CA),
            (True, "", "PIN", client.TLSMode.PINNED),
            (True, "CA", "PIN", client.TLSMode.PINNED),
            (False, "", "", client.TLSMode.INSECURE),
            (False, "CA", "", client.TLSMode.INSECURE),
            (False, "", "PIN", client.TLSMode.PINNED),
            (False, "CA", "PIN", client.TLSMode.PINNED),
        ):
            with self.subTest(verify=verify, ca=ca, pin=pin):
                self.assertIs(
                    client.TLSMode.select(
                        verify_ssl=verify,
                        ca_certificate=ca,
                        server_fingerprint=pin,
                    ),
                    expected,
                )

    def test_verify_ssl_default_is_true(self) -> None:
        lxd = client.LXDClient("https://lxd.example.com:8443", "p", "c", "k")
        self.assertTrue(lxd.verify_ssl)
        self.assertIs(lxd.tls_mode, client.TLSMode.SYSTEM)

    def test_normalize_fingerprint(self) -> None:
        self.assertEqual(client.normalize_fingerprint(fixtures.FINGERPRINT), "ab" * 32)
        self.assertEqual(client.normalize_fingerprint(" AB" * 32), "ab" * 32)
        for bad in ("", "ab" * 31, "zz" * 32, "ab" * 33):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                client.normalize_fingerprint(bad)


class TestSSLContext(UDSTestCase):
    """
    SSL contexts per mode, and handling of the client key material.
    """

    def test_context_per_mode(self) -> None:
        for mode, verify_mode, check_hostname in (
            (client.TLSMode.PINNED, ssl.CERT_NONE, False),
            (client.TLSMode.INSECURE, ssl.CERT_NONE, False),
            (client.TLSMode.SYSTEM, ssl.CERT_REQUIRED, True),
            (client.TLSMode.CUSTOM_CA, ssl.CERT_REQUIRED, True),
        ):
            with self.subTest(mode=mode):
                context = client.create_ssl_context(
                    mode=mode,
                    client_cert=fixtures.CLIENT_CERT,
                    client_key=fixtures.CLIENT_KEY,
                    ca_certificate=fixtures.CLIENT_CERT,
                )
                self.assertEqual(context.verify_mode, verify_mode)
                self.assertEqual(context.check_hostname, check_hostname)
                self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_custom_ca_trusts_only_the_given_ca(self) -> None:
        context = client.create_ssl_context(
            mode=client.TLSMode.CUSTOM_CA,
            client_cert=fixtures.CLIENT_CERT,
            client_key=fixtures.CLIENT_KEY,
            ca_certificate=fixtures.make_cert("Test CA", ca=True)[1],
        )
        self.assertEqual(context.cert_store_stats()["x509_ca"], 1)

    def test_key_material_is_private_and_removed(self) -> None:
        seen: list[tuple[str, int, int, int]] = []
        real_load = ssl.SSLContext.load_cert_chain

        def load(context: ssl.SSLContext, certfile: str, keyfile: str) -> None:
            directory = os.path.dirname(keyfile)
            seen.append(
                (
                    directory,
                    stat.S_IMODE(os.stat(directory).st_mode),
                    stat.S_IMODE(os.stat(certfile).st_mode),
                    stat.S_IMODE(os.stat(keyfile).st_mode),
                )
            )
            real_load(context, certfile, keyfile)

        with mock.patch.object(ssl.SSLContext, "load_cert_chain", new=load):
            client.create_ssl_context(
                mode=client.TLSMode.PINNED,
                client_cert=fixtures.CLIENT_CERT,
                client_key=fixtures.CLIENT_KEY,
            )
        directory, dir_mode, cert_mode, key_mode = seen[0]
        self.assertEqual((dir_mode, cert_mode, key_mode), (0o700, 0o600, 0o600))
        self.assertFalse(os.path.exists(directory))

    def test_key_material_removed_on_error(self) -> None:
        created: list[str] = []
        real_mkdtemp = tempfile.mkdtemp

        def mkdtemp(prefix: str, dir: str | None = None) -> str:  # tempfile API
            created.append(real_mkdtemp(prefix=prefix, dir=dir))
            return created[-1]

        with (
            mock.patch.object(tempfile, "mkdtemp", side_effect=mkdtemp),
            self.assertRaises(ssl.SSLError),
        ):
            client.create_ssl_context(
                mode=client.TLSMode.PINNED,
                client_cert=fixtures.CLIENT_CERT,
                client_key="not a key",
            )
        self.assertEqual(len(created), 1)
        self.assertFalse(os.path.exists(created[0]))


class TestTLSHandshake(UDSTestCase):
    """
    Real TLS handshakes against a local server: the four modes and the client certificate.
    Every client is closed after the test (no socket left to the garbage collector).
    """

    def _client(self, **kwargs: typing.Any) -> client.LXDClient:
        lxd = _client(**kwargs)
        self.addCleanup(lxd.close)
        return lxd

    def test_pinned_fingerprint_accepts_the_server(self) -> None:
        with _tls_server() as (url, _, fingerprint):
            lxd = self._client(endpoint=url, server_fingerprint=fingerprint)
            self.assertIn("6.10.2", lxd.test())

    def test_pinned_fingerprint_rejects_another_certificate(self) -> None:
        with _tls_server() as (url, _, _), self.assertRaises(lxd_exceptions.LXDAuthError):
            self._client(endpoint=url, server_fingerprint="ab" * 32).test()

    def test_pin_wins_over_verify_off(self) -> None:
        with _tls_server() as (url, _, _), self.assertRaises(lxd_exceptions.LXDAuthError):
            self._client(endpoint=url, server_fingerprint="ab" * 32, verify_ssl=False).test()

    def test_custom_ca_accepts_the_server(self) -> None:
        with _tls_server() as (url, cert, _):
            self.assertIn(
                "6.10.2",
                self._client(endpoint=url, server_fingerprint="", ca_certificate=cert).test(),
            )

    def test_custom_ca_rejects_a_server_of_another_ca(self) -> None:
        other_ca = fixtures.make_cert("Other CA", ca=True)[1]
        with _tls_server() as (url, _, _):
            lxd = self._client(endpoint=url, server_fingerprint="", ca_certificate=other_ca)
            with self.assertRaises(lxd_exceptions.LXDAuthError):
                lxd.test()

    def test_custom_ca_checks_the_host_name(self) -> None:
        with _tls_server() as (url, ca, _):
            lxd = self._client(
                endpoint=url.replace("127.0.0.1", "localhost"),
                server_fingerprint="",
                ca_certificate=ca,
            )
            self.assertIn("6.10.2", lxd.test())  # "localhost" is in the certificate
        with (
            _tls_server(sans=("lxd.example.com",)) as (url, ca, _),
            self.assertRaises(lxd_exceptions.LXDAuthError),
        ):  # 127.0.0.1 is not
            self._client(endpoint=url, server_fingerprint="", ca_certificate=ca).test()

    def test_environment_ca_bundle_is_ignored(self) -> None:
        """
        REQUESTS_CA_BUNDLE naming the server's CA must not make a configuration that trusts
        another CA accept the server.
        """
        other_ca = fixtures.make_cert("Other CA", ca=True)[1]
        with (
            _tls_server() as (url, ca, _),
            tempfile.NamedTemporaryFile("w", suffix=".pem") as bundle,
        ):
            bundle.write(ca)
            bundle.flush()
            with mock.patch.dict(
                os.environ, {"REQUESTS_CA_BUNDLE": bundle.name, "CURL_CA_BUNDLE": bundle.name}
            ):
                with self.assertRaises(lxd_exceptions.LXDAuthError):
                    lxd = self._client(endpoint=url, server_fingerprint="", ca_certificate=other_ca)
                    lxd.test()
                with self.assertRaises(lxd_exceptions.LXDAuthError):
                    self._client(endpoint=url, server_fingerprint="").test()

    def test_system_trust_rejects_a_self_signed_server(self) -> None:
        with _tls_server() as (url, _, _), self.assertRaises(lxd_exceptions.LXDAuthError):
            self._client(endpoint=url, server_fingerprint="").test()

    def test_insecure_connects_and_warns(self) -> None:
        with _tls_server() as (url, _, _):
            lxd = self._client(endpoint=url, server_fingerprint="", verify_ssl=False)
            with (
                self.assertLogs("uds.services.LXD.lxd.client", level="WARNING") as logs,
                warnings.catch_warnings(),
            ):
                # Production silences it (uds.core.util.security disables InsecureRequestWarning);
                # the "error" filter of pytest.ini, set for each test, does not
                warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
                self.assertIn("6.10.2", lxd.test())
            self.assertIn("DISABLED", "\n".join(logs.output))

    def test_client_certificate_is_presented(self) -> None:
        with _tls_server() as (url, _, fingerprint):
            # The fake server answers 403 when no client certificate was presented
            lxd = self._client(endpoint=url, server_fingerprint=fingerprint)
            self.assertIn("fake", lxd.test())


class TestErrorMapping(UDSTestCase):
    """
    LXD answers and transport errors mapped to the provider exceptions.
    """

    def test_status_and_message_mapping(self) -> None:
        for response, expected in (
            (_error(404, "Instance not found"), lxd_exceptions.LXDNotFoundError),
            (_error(403, "not authorized"), lxd_exceptions.LXDAuthError),
            (_error(401, "unauthorized"), lxd_exceptions.LXDAuthError),
            (
                _error(400, 'Reached maximum number of instances in project "p"'),
                lxd_exceptions.LXDQuotaError,
            ),
            (
                _error(500, 'The maximum aggregate value of "limits.memory" is exceeded'),
                lxd_exceptions.LXDQuotaError,
            ),
            (
                _error(400, 'Instance is busy running a "create" operation'),
                lxd_exceptions.LXDBusyError,
            ),
            (_error(409, 'Instance "x" already exists'), lxd_exceptions.LXDAlreadyExistsError),
            (_error(503, "unavailable"), lxd_exceptions.LXDConnectionError),
            (_error(429, "slow down"), lxd_exceptions.LXDConnectionError),
            (_error(500, "Failed creating instance"), lxd_exceptions.LXDError),
            (
                _response(200, {"type": "error", "error_code": 404, "error": "gone"}),
                lxd_exceptions.LXDNotFoundError,
            ),
            # Malformed error codes: the HTTP status decides
            (
                _response(404, {"type": "error", "error_code": "not-a-number", "error": "x"}),
                lxd_exceptions.LXDNotFoundError,
            ),
            (
                _response(500, {"type": "error", "error_code": [1], "error": "x"}),
                lxd_exceptions.LXDError,
            ),
        ):
            lxd = _client()
            with self.subTest(response=response.json.return_value), _patched_session(lxd, response):
                with self.assertRaises(expected) as ctx:
                    lxd.get_instance("x")
                self.assertIs(type(ctx.exception), expected)

    def test_not_found_is_only_a_404(self) -> None:
        """
        A failed operation saying "not found" (missing profile, image...) is not "instance deleted".
        """
        lxd = _client()
        with (
            _patched_session(lxd, _error(500, "Profile not found")),
            self.assertRaises(lxd_exceptions.LXDError) as ctx,
        ):
            lxd.get_instance("x")
        self.assertNotIsInstance(ctx.exception, lxd_exceptions.LXDNotFoundError)

    def test_generic_classes(self) -> None:
        self.assertTrue(issubclass(lxd_exceptions.LXDConnectionError, generics.RetryableError))
        self.assertTrue(issubclass(lxd_exceptions.LXDBusyError, generics.RetryableError))
        self.assertTrue(issubclass(lxd_exceptions.LXDAuthError, generics.FatalError))
        self.assertTrue(issubclass(lxd_exceptions.LXDNotFoundError, generics.NotFoundError))
        self.assertFalse(issubclass(lxd_exceptions.LXDQuotaError, generics.RetryableError))
        self.assertTrue(issubclass(lxd_exceptions.LXDQuotaError, generics.FatalError))
        self.assertTrue(
            issubclass(lxd_exceptions.LXDAlreadyExistsError, generics.AlreadyExistsError),
        )
        self.assertEqual(lxd_exceptions.LXDError("x", 418).status_code, 418)

    def test_transport_errors(self) -> None:
        for error, expected in (
            (requests.exceptions.ConnectionError("refused"), lxd_exceptions.LXDConnectionError),
            (requests.exceptions.Timeout("slow"), lxd_exceptions.LXDConnectionError),
            (
                requests.exceptions.SSLError("certificate verify failed"),
                lxd_exceptions.LXDAuthError,
            ),
            (
                requests.exceptions.SSLError("Fingerprints did not match"),
                lxd_exceptions.LXDAuthError,
            ),
            (
                requests.exceptions.SSLError("EOF occurred in violation of protocol"),
                lxd_exceptions.LXDConnectionError,
            ),
            # ValueErrors of requests are not TLS configuration errors
            (requests.exceptions.InvalidURL("bad url"), lxd_exceptions.LXDError),
            (requests.exceptions.InvalidHeader("bad header"), lxd_exceptions.LXDError),
            (requests.exceptions.InvalidJSONError("bad body"), lxd_exceptions.LXDError),
        ):
            lxd = _client()
            session = mock.MagicMock()
            session.request.side_effect = error
            lxd._session = session
            with self.subTest(error=error), self.assertRaises(expected) as ctx:
                lxd.test()
            self.assertIs(type(ctx.exception), expected)
            self.assertNotIn("TLS configuration", str(ctx.exception))

    def test_invalid_json(self) -> None:
        lxd = _client()
        response = _response(502, None)
        response.json.side_effect = ValueError("no json")
        with _patched_session(lxd, response), self.assertRaises(lxd_exceptions.LXDConnectionError):
            lxd.test()
        response = _response(200, None)
        response.json.side_effect = ValueError("no json")
        with _patched_session(lxd, response), self.assertRaises(lxd_exceptions.LXDError):
            lxd.test()


class TestRequests(UDSTestCase):
    """
    Requests sent to LXD and parsing of its answers.
    """

    def test_every_request_is_scoped_to_the_project_with_timeout(self) -> None:
        lxd = _client(timeout=7)
        with _patched_session(lxd, _sync([]), _sync([]), _sync({})) as request:
            lxd.list_instances()
            lxd.list_profiles()
            lxd.get_instance("a")
        for call in request.call_args_list:
            self.assertIn("project=uds-test", call.args[1])
            self.assertEqual(call.kwargs["timeout"], 7)

    def test_test_requires_trust_and_project(self) -> None:
        lxd = _client()
        with (
            _patched_session(lxd, _sync({"auth": "untrusted"})),
            self.assertRaises(lxd_exceptions.LXDAuthError),
        ):
            lxd.test()
        trusted = _sync(
            {"auth": "trusted", "environment": {"server_version": "6.10.2", "server_name": "n1"}},
        )
        with (
            _patched_session(lxd, trusted, _error(404, "Project not found")),
            self.assertRaises(lxd_exceptions.LXDNotFoundError),
        ):
            lxd.test()
        with _patched_session(lxd, trusted, _sync({})) as request:
            self.assertEqual(lxd.test(), "LXD 6.10.2 (n1)")
        self.assertIn("/1.0/projects/uds-test?", request.call_args_list[1].args[1])

    def test_create_instance_body_and_target(self) -> None:
        operation = {
            "type": "async",
            "metadata": {
                "id": "op-1",
                "status": "Running",
                "resources": {"instances": ["/1.0/instances/uds-vdi000?project=uds-test"]},
            },
        }
        lxd = _client(target="member-2")
        with _patched_session(lxd, _response(202, operation)) as request:
            result = lxd.create_instance(
                "uds-vdi000",
                image="f" * 64,
                instance_type=lxd_types.InstanceType.VIRTUAL_MACHINE,
                profiles=["default"],
                devices={"eth0": {"type": "nic", "network": "net", "hwaddr": "00:16:3e:00:00:01"}},
                owner="svc-uuid",
            )
        self.assertEqual(
            (result.id, result.instances, result.is_running()),
            ("op-1", ["uds-vdi000"], True),
        )
        method, url = request.call_args.args
        body = request.call_args.kwargs["json"]
        self.assertEqual(body["config"], {client.CLONE_OWNER_KEY: "svc-uuid"})
        self.assertEqual(method, "POST")
        self.assertIn("target=member-2", url)
        self.assertEqual(body["type"], "virtual-machine")
        self.assertEqual(body["description"], client.CLONE_DESCRIPTION)
        self.assertEqual(body["source"], {"type": "image", "fingerprint": "f" * 64})

    def test_snapshot_requests(self) -> None:
        """
        Names are read through the instance (recursion=1), not the snapshot endpoints.
        """
        lxd = _client()
        instance = {"name": "fixed-1", "snapshots": [{"name": "uds-snapshot"}, {"x": 1}]}
        with _patched_session(lxd, _sync(instance), _sync({}), _sync({})) as request:
            self.assertEqual(lxd.snapshot_names("fixed-1"), ["uds-snapshot"])
            lxd.create_snapshot("fixed-1", "uds-snapshot")
            lxd.restore_snapshot("fixed-1", "uds-snapshot")
        (get, names), (post, create), (put, restore) = (c.args for c in request.call_args_list)
        self.assertEqual((get, post, put), ("GET", "POST", "PUT"))
        self.assertIn("/1.0/instances/fixed-1?", names)
        self.assertIn("recursion=1", names)
        self.assertIn("/1.0/instances/fixed-1/snapshots?", create)
        self.assertIn("/1.0/instances/fixed-1?", restore)
        bodies = [c.kwargs["json"] for c in request.call_args_list[1:]]
        self.assertEqual(
            bodies,
            [{"name": "uds-snapshot", "stateful": False}, {"restore": "uds-snapshot"}],
        )
        with _patched_session(lxd, _sync({"name": "fixed-1", "snapshots": None})):
            self.assertEqual(lxd.snapshot_names("fixed-1"), [])

    def test_sync_answer_to_a_mutation_is_a_finished_operation(self) -> None:
        lxd = _client(target="")
        with _patched_session(lxd, _sync({})) as request:
            operation = lxd.stop("a", force=False)
        self.assertTrue(operation.is_success())
        self.assertNotIn("target=", request.call_args.args[1])
        self.assertEqual(
            request.call_args.kwargs["json"],
            {"action": "stop", "force": False, "timeout": 30},
        )

    def test_state_operations(self) -> None:
        lxd = _client()
        with _patched_session(lxd, _sync({}), _sync({}), _sync({})) as request:
            lxd.start("a")
            lxd.delete_instance("a")
            lxd.delete_image("f" * 64)
        self.assertEqual(
            [(c.args[0], c.args[1].split("?")[0]) for c in request.call_args_list],
            [
                ("PUT", "https://lxd.example.com:8443/1.0/instances/a/state"),
                ("DELETE", "https://lxd.example.com:8443/1.0/instances/a"),
                ("DELETE", "https://lxd.example.com:8443/1.0/images/" + "f" * 64),
            ],
        )

    def test_parsing(self) -> None:
        instance = {
            "name": "a",
            "status": "Running",
            "type": "virtual-machine",
            "description": client.CLONE_DESCRIPTION,
            "profiles": ["default"],
            "config": {"volatile.eth0.hwaddr": "00:16:3E:00:00:02", "limits.cpu": 2},
            "expanded_devices": {
                "eth0": {"type": "nic", "network": "net"},
                "root": {"type": "disk"},
            },
        }
        state = {
            "status": "Running",
            "network": {
                "lo": {"addresses": [{"family": "inet", "address": "127.0.0.1", "scope": "local"}]},
                "eth0": {
                    "addresses": [
                        {"family": "inet6", "address": "fe80::1", "scope": "link"},
                        {"family": "inet", "address": "192.0.2.5", "scope": "global"},
                    ]
                },
            },
        }
        lxd = _client()
        with _patched_session(
            lxd,
            _sync([instance]),
            _sync(state),
            _sync(["/1.0/profiles/default?project=uds-test"]),
            _sync({"devices": {"eth0": {"type": "nic", "network": "net"}}}),
            _sync([{"hostname": "a", "hwaddr": "00:16:3E:00:00:02", "address": "192.0.2.6"}]),
        ):
            listed = lxd.list_instances()[0]
            self.assertEqual(listed.config["limits.cpu"], "2")
            self.assertEqual(listed.mac(), "00:16:3e:00:00:02")
            self.assertEqual(listed.macs(), {"00:16:3e:00:00:02"})
            self.assertEqual(listed.type, lxd_types.InstanceType.VIRTUAL_MACHINE)
            parsed_state = lxd.get_state("a")
            self.assertEqual(parsed_state.ipv4(), "192.0.2.5")
            self.assertTrue(parsed_state.status.is_running())
            self.assertEqual(lxd.list_profiles(), ["default"])
            self.assertEqual(
                lxd.get_profile_devices("default"),
                {"eth0": {"type": "nic", "network": "net"}},
            )
            self.assertEqual(lxd.list_leases("net")[0].hwaddr, "00:16:3e:00:00:02")
        self.assertEqual(
            lxd_types.InstanceStatus.from_str("Weird"),
            lxd_types.InstanceStatus.UNKNOWN,
        )
        self.assertEqual(
            lxd_types.OperationStatus.from_str("Weird"),
            lxd_types.OperationStatus.UNKNOWN,
        )
        self.assertEqual(lxd_types.InstanceState().ipv4(), "")
        unknown = lxd_types.Instance.from_dict({"type": "future-type"})
        self.assertEqual(unknown.type, lxd_types.InstanceType.CONTAINER)
        self.assertEqual(lxd_types.Instance().first_nic(), ("", {}))
        devices = {
            "a-disk": {"type": "disk"},
            "eth1": {"type": "nic", "hwaddr": "00:16:3E:00:00:09"},
        }
        self.assertEqual(lxd_types.Instance(devices=devices).mac(), "00:16:3e:00:00:09")

    def test_operations_and_images(self) -> None:
        running = {
            "id": "op-1",
            "status": "Running",
            "resources": {"instances": ["/1.0/instances/a"]},
        }
        done = {"id": "op-2", "status": "Success", "resources": {"instances": ["/1.0/instances/a"]}}
        other = {
            "id": "op-3",
            "status": "Running",
            "resources": {"instances": ["/1.0/instances/b"]},
        }
        lxd = _client()
        with _patched_session(
            lxd,
            _sync({"running": [running, other], "success": [done]}),
            _sync({"id": "op-2", "status": "Success", "metadata": {"fingerprint": "f" * 64}}),
            _sync(
                [
                    # Same description, another publication's or untagged: never ours
                    {"fingerprint": "a" * 64, "properties": {"description": "UDS publication p"}},
                    {
                        "fingerprint": "b" * 64,
                        "properties": {"description": "p", client.IMAGE_OWNER_KEY: "other"},
                    },
                    {"fingerprint": "e" * 64, "properties": {client.IMAGE_OWNER_KEY: "pub-uuid"}},
                ]
            ),
            _sync([{"fingerprint": "a" * 64, "properties": {"description": "UDS publication p"}}]),
            _sync({"fingerprint": "e" * 64, "properties": {client.IMAGE_OWNER_KEY: "pub-uuid"}}),
            _sync({}),
            _error(404, "not found"),
            _response(202, {"type": "async", "metadata": {"id": "op-4", "status": "Running"}}),
        ) as request:
            self.assertEqual([o.id for o in lxd.running_operations_on("a")], ["op-1"])
            self.assertEqual(lxd.get_operation("op-2").metadata["fingerprint"], "f" * 64)
            self.assertEqual(lxd.find_image("pub-uuid"), "e" * 64)
            self.assertEqual(lxd.find_image(""), "")  # No owner: matches nothing (no request)
            self.assertEqual(lxd.find_image("pub-uuid"), "")
            image = lxd.get_image("e" * 64)
            self.assertEqual(image.properties, {client.IMAGE_OWNER_KEY: "pub-uuid"})
            self.assertTrue(lxd.image_exists("e" * 64))
            self.assertFalse(lxd.image_exists("e" * 64))
            self.assertEqual(lxd.publish_image("tpl", "UDS publication q", "pub-uuid").id, "op-4")
        body = request.call_args.kwargs["json"]
        self.assertEqual(body["source"], {"type": "instance", "name": "tpl"})
        self.assertEqual(
            body["properties"],
            {"description": "UDS publication q", client.IMAGE_OWNER_KEY: "pub-uuid"},
        )
        self.assertFalse(body["public"])

    def test_key_is_not_in_the_repr(self) -> None:
        self.assertNotIn("PRIVATE KEY", repr(_client()))

    def test_invalid_tls_configuration_is_an_auth_error(self) -> None:
        with self.assertRaises(lxd_exceptions.LXDAuthError):
            _client(
                client_key="-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----",
            ).test()
        with self.assertRaises(lxd_exceptions.LXDAuthError):
            _client(server_fingerprint="not-hex").test()

    def test_key_material_goes_to_ram_when_possible(self) -> None:
        with mock.patch.object(tempfile, "mkdtemp", wraps=tempfile.mkdtemp) as mkdtemp:
            client.create_ssl_context(
                mode=client.TLSMode.PINNED,
                client_cert=fixtures.CLIENT_CERT,
                client_key=fixtures.CLIENT_KEY,
            )
        expected = "/dev/shm" if os.access("/dev/shm", os.W_OK) else None
        self.assertEqual(mkdtemp.call_args.kwargs["dir"], expected)

    def test_cache_key(self) -> None:
        base = _client().cache_key()
        self.assertEqual(base, _client(client_key="other").cache_key())  # the key is not hashed
        self.assertNotEqual(base, _client(project="other").cache_key())
        self.assertNotEqual(base, _client(endpoint="https://other.example.com:8443").cache_key())

    def test_session_is_built_once_with_the_pin(self) -> None:
        lxd = _client(server_fingerprint=fixtures.FINGERPRINT)
        session = lxd.session
        self.assertIs(session, lxd.session)
        self.assertFalse(session.verify)
        adapter = typing.cast(typing.Any, session.get_adapter("https://lxd.example.com:8443"))
        self.assertEqual(adapter.poolmanager.connection_pool_kw["assert_fingerprint"], "ab" * 32)
        self.assertIn("ssl_context", adapter.poolmanager.connection_pool_kw)
        self.assertTrue(_client(server_fingerprint="").session.verify)

    def test_hostile_names_stay_in_their_path_segment(self) -> None:
        lxd = _client(project="p/../x?y#z")
        trusted = _sync({"auth": "trusted", "environment": {}})
        answers = [_sync({}) for _ in range(5)]
        with _patched_session(lxd, trusted, *answers) as request:
            lxd.test()
            lxd.get_instance("../1.0/projects/other")
            lxd.get_state("a?project=other#")
            lxd.delete_image("../../1.0/instances/x")
            lxd.get_operation("x/../y")
        urls = [c.args[1] for c in request.call_args_list]
        self.assertIn("/1.0/projects/p%2F..%2Fx%3Fy%23z?project=p%2F..%2Fx%3Fy%23z", urls[1])
        self.assertIn("/1.0/instances/..%2F1.0%2Fprojects%2Fother?", urls[2])
        self.assertIn("/1.0/instances/a%3Fproject%3Dother%23/state?", urls[3])
        self.assertIn("/1.0/images/..%2F..%2F1.0%2Finstances%2Fx?", urls[4])
        self.assertIn("/1.0/operations/x%2F..%2Fy?", urls[5])

    def test_dot_segments_and_empty_names_are_refused(self) -> None:
        lxd = _client()
        with _patched_session(lxd) as request:
            for name in ("", ".", ".."):
                with self.subTest(name=name), self.assertRaises(lxd_exceptions.LXDError) as ctx:
                    lxd.get_instance(name)
                self.assertIn("Invalid LXD object name", str(ctx.exception))
        request.assert_not_called()

    def test_instance_full(self) -> None:
        full = {
            "name": "a",
            "status": "Running",
            "config": {client.CLONE_OWNER_KEY: "svc"},
            "state": {
                "status": "Running",
                "network": {
                    "eth0": {
                        "addresses": [
                            {"family": "inet", "address": "192.0.2.5", "scope": "global"},
                        ],
                    },
                },
            },
            "snapshots": [{"name": "s1"}],
        }
        lxd = _client()
        with _patched_session(lxd, _sync(full)) as request:
            parsed = lxd.get_instance_full("a")
        self.assertIn("recursion=1", request.call_args.args[1])
        self.assertEqual(parsed.instance.config[client.CLONE_OWNER_KEY], "svc")
        self.assertEqual(parsed.state.ipv4(), "192.0.2.5")
        self.assertEqual(parsed.snapshots, ["s1"])
        self.assertEqual(lxd_types.InstanceFull.from_dict({}).state.ipv4(), "")

    def test_quota_details(self) -> None:
        for message, expected in (
            (fixtures.QUOTA_MESSAGE, ("limits.disk", "uds-test")),
            ('Reached maximum number of instances in project "p"', ("limits.instances", "p")),
            ('The maximum aggregate value of "limits.memory" is exceeded', ("limits.memory", "")),
            ("Reached maximum aggregate value", ("", "")),
        ):
            with self.subTest(message=message):
                self.assertEqual(client.quota_details(message), expected)

    def test_close(self) -> None:
        lxd = _client()
        session = lxd.session
        with mock.patch.object(session, "close", wraps=session.close) as close:
            lxd.close()
            lxd.close()  # Nothing left to close
        close.assert_called_once()
        self.assertIsNot(lxd.session, session)  # A new one on the next use
        lxd.close()


class TestFake(UDSTestCase):
    """
    The FakeLXD used by the provider tests has every public method of LXDClient, with the same
    signature: a change of the client cannot go unnoticed by the tests built on the fake.
    """

    def test_fake_matches_the_client(self) -> None:
        methods = [
            name
            for name, _ in inspect.getmembers(client.LXDClient, inspect.isfunction)
            if not name.startswith("_")
        ]
        self.assertIn("create_instance", methods)
        for name in methods:
            with self.subTest(method=name):
                self.assertEqual(
                    inspect.signature(getattr(fixtures.FakeLXD, name)),
                    inspect.signature(getattr(client.LXDClient, name)),
                )
