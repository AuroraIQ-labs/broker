#
# Copyright (c) 2026 Virtual Cable S.L.U.
# All rights reserved.
#
"""ServerApiRequester must fail closed without a registered certificate."""

import os
import tempfile
import typing
from unittest import mock

from tests.fixtures import servers as servers_fixtures
from tests.utils.test import UDSTestCase
from uds.core.managers.servers_api import requester


class RequesterFailClosedTest(UDSTestCase):
    def _server(self, certificate: str) -> "typing.Any":
        server = servers_fixtures.create_server()
        server.certificate = certificate
        server.save(update_fields=["certificate"])
        return server

    def test_setup_session_without_certificate_is_refused(self) -> None:
        server = self._server("")
        with (
            self.assertRaisesRegex(Exception, "no registered certificate"),
            requester.ServerApiRequester(server).setup_session(),
        ):
            pass  # pragma: no cover - never reached

    def test_setup_session_with_certificate_yields_session(self) -> None:
        from uds.core.util import security

        _private_key, cert_pem, _password = security.create_self_signed_cert("10.0.0.9", with_password=True)
        server = self._server(cert_pem)
        with requester.ServerApiRequester(server).setup_session() as session:
            self.assertIsNotNone(session)

    def test_setup_session_verifies_against_registered_certificate(self) -> None:
        from uds.core.util import security

        _private_key, cert_pem, _password = security.create_self_signed_cert("10.0.0.9", with_password=True)
        server = self._server(cert_pem)
        with (
            mock.patch.object(
                requester.security, "secure_requests_session", wraps=security.secure_requests_session
            ) as secure_session,
            requester.ServerApiRequester(server).setup_session(),
        ):
            pinned_path = secure_session.call_args.kwargs["verify"]
            self.assertIsInstance(pinned_path, str)
            with open(pinned_path, encoding="utf-8") as pinned:
                self.assertEqual(pinned.read(), cert_pem)
        self.assertFalse(os.path.exists(pinned_path))

    def test_setup_session_removes_certificate_file_when_setup_fails(self) -> None:
        from uds.core.util import security

        _private_key, cert_pem, _password = security.create_self_signed_cert("10.0.0.9", with_password=True)
        server = self._server(cert_pem)
        with (
            mock.patch.object(
                requester.security, "secure_requests_session", side_effect=RuntimeError("setup failed")
            ) as secure_session,
            self.assertRaises(RuntimeError),
            requester.ServerApiRequester(server).setup_session(),
        ):
            pass
        self.assertFalse(os.path.exists(secure_session.call_args.kwargs["verify"]))

    def test_setup_session_removes_certificate_file_when_write_fails(self) -> None:
        from uds.core.util import security

        _private_key, cert_pem, _password = security.create_self_signed_cert("10.0.0.9", with_password=True)
        server = self._server(cert_pem)
        created_paths: list[str] = []
        real_named_temporary_file = tempfile.NamedTemporaryFile

        def failing_write_file(*args: typing.Any, **kwargs: typing.Any) -> typing.Any:
            temp_file = real_named_temporary_file(*args, **kwargs)
            created_paths.append(temp_file.name)
            temp_file.write = mock.Mock(side_effect=OSError("disk full"))
            return temp_file

        with (
            mock.patch.object(requester.tempfile, "NamedTemporaryFile", side_effect=failing_write_file),
            self.assertRaises(OSError),
            requester.ServerApiRequester(server).setup_session(),
        ):
            pass
        self.assertEqual(len(created_paths), 1)
        self.assertFalse(os.path.exists(created_paths[0]))
