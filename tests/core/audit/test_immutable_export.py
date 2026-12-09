#
# Copyright (c) 2026 Virtual Cable S.L.U.
# All rights reserved.
#
# Author: Janier Rodríguez, jrodriguez at virtualcable dot es
#
import io
import json
from unittest import mock

from django.core.management import call_command

from tests.utils.test import UDSTestCase
from uds.core.audit.immutable import ImmutableLogger
from uds.core.audit.stamping import DummyStampProvider


class ImmutableReadableExportTest(UDSTestCase):
    def setUp(self) -> None:
        super().setUp()
        ImmutableLogger._invalidate_cache()
        ImmutableLogger.configure(stamp_provider=DummyStampProvider())
        ImmutableLogger.initialize()

    def tearDown(self) -> None:
        ImmutableLogger._invalidate_cache()
        super().tearDown()

    def export_json(self) -> tuple[str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        call_command('immutable', export_format='json', filter_type='rest_log', stdout=stdout, stderr=stderr)
        return stdout.getvalue(), stderr.getvalue()

    def test_export_without_tsa_keeps_stdout_parseable(self) -> None:
        stdout, stderr = self.export_json()

        self.assertIsInstance(json.loads(stdout), list)
        self.assertIn('No TSA provider configured', stderr)

    def test_failed_verification_writes_nothing_to_stdout(self) -> None:
        with mock.patch.object(ImmutableLogger, 'verify', return_value=(False, 'broken link')):
            stdout, stderr = self.export_json()

        self.assertEqual(stdout, '')
        self.assertIn('verification FAILED: broken link', stderr)
