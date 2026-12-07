#
# Copyright (c) 2026 Virtual Cable S.L.U.
# All rights reserved.
#
"""log_use fields cannot forge pipes or split the record (finding 12)."""

from unittest import mock

from tests.utils.test import UDSTestCase
from uds.core.util import log


class LogUseSanitizedTest(UDSTestCase):
    def _capture(self, **kwargs: str) -> str:
        use_logger = log.use_logger
        with mock.patch.object(use_logger, "info") as mocked:
            log.log_use(
                kwargs.get("type_", "login"),
                kwargs.get("service_unique_id", "mac"),
                kwargs.get("service_ip", "10.0.0.1"),
                kwargs.get("username", "user"),
                kwargs.get("src_ip"),
                kwargs.get("src_user"),
                kwargs.get("userservice_name"),
                kwargs.get("servicepool_name"),
            )
        self.assertEqual(mocked.call_count, 1)
        return str(mocked.call_args[0][0])

    def test_pipes_are_escaped(self) -> None:
        record = self._capture(username="evil|injected|fields")
        # The record keeps exactly 8 columns: the username is one of them
        columns = record.split("|")
        self.assertGreaterEqual(len(columns), 8)
        self.assertIn("evil\\|injected\\|fields", record)

    def test_newlines_do_not_split_the_record(self) -> None:
        record = self._capture(username="line1\n2026-12-07 evil fake record")
        self.assertNotIn("\n", record)
        self.assertIn("line1 2026-12-07 evil fake record", record)

    def test_carriage_returns_are_dropped(self) -> None:
        record = self._capture(username="a\rb")
        self.assertNotIn("\r", record)
