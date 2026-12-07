#
# Copyright (c) 2026 Virtual Cable S.L.U.
# All rights reserved.
#
"""SMS url placeholder values are percent-encoded (finding 11)."""

from unittest import mock

from tests.utils.test import UDSTestCase
from uds.mfas.SMS.mfa import SMSMFA


class SmsUrlQuotingTest(UDSTestCase):
    """build_sms_url percent-encodes placeholder values."""

    def _mfa(self) -> "SMSMFA":
        mfa = SMSMFA(mock.MagicMock(), None)
        mfa.url_pattern.value = (
            "https://sms.example.com/send?to={phone}&user={username}&name={realName}&code={code}"
        )
        mfa.encoding.value = "utf-8"
        return mfa

    def test_metacharacters_are_percent_encoded(self) -> None:
        mfa = self._mfa()
        url = mfa.build_sms_url("userid", "user&co", "Real Name", "123456", "+34 600 000 000")
        self.assertIn("to=%2B34%20600%20000%20000", url)
        self.assertIn("user=user%26co", url)
        self.assertIn("name=Real%20Name", url)
        # Structure of the url cannot be altered by values
        self.assertEqual(url.count("&"), 3)
        self.assertNotIn(" ", url.split("?")[1])

    def test_plain_values_pass_through_unchanged(self) -> None:
        mfa = self._mfa()
        url = mfa.build_sms_url("userid", "user", "name", "123456", "+34600000000")
        self.assertIn("user=user", url)
        self.assertIn("code=123456", url)
