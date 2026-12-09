#
# Copyright (c) 2026 Virtual Cable S.L.U.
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
#    * Neither the name of Virtual Cable S.L.U. nor the names of its contributors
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
Smoke tests for the 12 new reports. Each report is instantiated with a
minimal valid form payload and `generate()` is invoked. The point is to
catch syntax/template/query errors — output content is not asserted.
"""

import csv
import datetime
import logging
import random

import pytest

from uds import models
from uds.core import types
from uds.reports.lists.admin_activity import AdminActivityReport
from uds.reports.lists.admin_activity import AdminActivityReportCSV
from uds.reports.lists.failed_logins import FailedLoginsReport
from uds.reports.lists.failed_logins import FailedLoginsReportCSV
from uds.reports.lists.inactive_users import InactiveUsersReport
from uds.reports.lists.inactive_users import InactiveUsersReportCSV
from uds.reports.stats.cache_efficiency import CacheEfficiencyReport
from uds.reports.stats.cache_efficiency import CacheEfficiencyReportCSV
from uds.reports.stats.client_platforms import ClientPlatformsReport
from uds.reports.stats.client_platforms import ClientPlatformsReportCSV
from uds.reports.stats.peak_concurrency import PeakConcurrencyReport
from uds.reports.stats.peak_concurrency import PeakConcurrencyReportCSV
from uds.reports.stats.pool_saturation import PoolSaturationReport
from uds.reports.stats.pool_saturation import PoolSaturationReportCSV
from uds.reports.stats.session_duration import SessionDurationReport
from uds.reports.stats.session_duration import SessionDurationReportCSV
from uds.reports.stats.top_users import TopUsersReport
from uds.reports.stats.top_users import TopUsersReportCSV
from uds.reports.stats.tunnel_usage import TunnelUsageReport
from uds.reports.stats.tunnel_usage import TunnelUsageReportCSV
from uds.reports.stats.tunnel_usage import _duration_microseconds
from uds.reports.stats.tunnel_usage import _seconds_text
from uds.reports.stats.usage_by_group import UsageByGroupReport
from uds.reports.stats.usage_by_group import UsageByGroupReportCSV
from uds.reports.stats.userservice_errors import UserServiceErrorsReport
from uds.reports.stats.userservice_errors import UserServiceErrorsReportCSV

from ...fixtures import authenticators as fixtures_auths
from ...fixtures import services as fixtures_services
from ...utils.test import UDSTransactionTestCase

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.filterwarnings("ignore::UserWarning"),
    pytest.mark.filterwarnings("ignore::DeprecationWarning"),
]


RANGE_START = datetime.date(2024, 1, 1)
RANGE_END = datetime.date(2024, 1, 31)


def _stamp(rng: random.Random) -> int:
    start = int(datetime.datetime.combine(RANGE_START, datetime.time.min).timestamp())
    end = int(datetime.datetime.combine(RANGE_END, datetime.time.max).timestamp())
    return rng.randint(start, end)


class _NewReportsBase(UDSTransactionTestCase):
    pool: models.ServicePool
    auth: models.Authenticator

    def setUp(self) -> None:
        super().setUp()
        provider = fixtures_services.create_db_provider()
        service = fixtures_services.create_db_service(provider)
        self.pool = fixtures_services.create_db_servicepool(service)
        self.auth = fixtures_auths.create_db_authenticator()

    def _seed_login_logout(self, n_pairs: int = 20) -> None:
        rng = random.Random(0)
        rows: list[models.StatsEvents] = []
        login = int(types.stats.EventType.LOGIN)
        logout = int(types.stats.EventType.LOGOUT)
        owner_type = int(types.stats.EventOwnerType.SERVICEPOOL)
        for _ in range(n_pairs):
            user = rng.choice(["alice", "bob", "carol"])
            t = _stamp(rng)
            rows.append(
                models.StatsEvents(
                    owner_id=self.pool.id,
                    owner_type=owner_type,
                    event_type=login,
                    stamp=t,
                    fld2="10.0.0.1:1234",
                    fld4=user,
                )
            )
            rows.append(
                models.StatsEvents(
                    owner_id=self.pool.id,
                    owner_type=owner_type,
                    event_type=logout,
                    stamp=t + rng.randint(60, 3600),
                    fld2="10.0.0.1:1234",
                    fld4=user,
                )
            )
        models.StatsEvents.objects.bulk_create(rows)

    def _seed_cache_events(self) -> None:
        rng = random.Random(1)
        rows: list[models.StatsEvents] = []
        owner_type = int(types.stats.EventOwnerType.SERVICEPOOL)
        for et in (types.stats.EventType.CACHE_HIT, types.stats.EventType.CACHE_MISS):
            for _ in range(10):
                rows.append(
                    models.StatsEvents(
                        owner_id=self.pool.id,
                        owner_type=owner_type,
                        event_type=int(et),
                        stamp=_stamp(rng),
                    )
                )
        models.StatsEvents.objects.bulk_create(rows)

    def _seed_tunnel_events(self) -> None:
        rng = random.Random(2)
        rows: list[models.StatsEvents] = []
        owner_type = int(types.stats.EventOwnerType.SERVICEPOOL)
        for _ in range(10):
            rows.append(
                models.StatsEvents(
                    owner_id=self.pool.id,
                    owner_type=owner_type,
                    event_type=int(types.stats.EventType.TUNNEL_OPEN),
                    stamp=_stamp(rng),
                )
            )
            rows.append(
                models.StatsEvents(
                    owner_id=self.pool.id,
                    owner_type=owner_type,
                    event_type=int(types.stats.EventType.TUNNEL_CLOSE),
                    stamp=_stamp(rng),
                    fld1="1234",
                    fld2="2048",
                    fld3="4096",
                )
            )
        models.StatsEvents.objects.bulk_create(rows)

    def _seed_platform_events(self) -> None:
        rng = random.Random(3)
        rows: list[models.StatsEvents] = []
        owner_type = int(types.stats.EventOwnerType.AUTHENTICATOR)
        for _ in range(20):
            rows.append(
                models.StatsEvents(
                    owner_id=self.auth.id,
                    owner_type=owner_type,
                    event_type=int(types.stats.EventType.PLATFORM),
                    stamp=_stamp(rng),
                    fld1=rng.choice(["Linux", "Windows", "macOS"]),
                    fld2=rng.choice(["Firefox", "Chrome", "Safari"]),
                    fld3="1.0",
                )
            )
        models.StatsEvents.objects.bulk_create(rows)


class PeakConcurrencyTest(_NewReportsBase):
    def test_generate(self) -> None:
        self._seed_login_logout()
        for cls in (PeakConcurrencyReport, PeakConcurrencyReportCSV):
            r = cls()
            r.pools.value = [self.pool.uuid]  # type: ignore[assignment]
            r.start_date.value = RANGE_START
            r.end_date.value = RANGE_END
            self.assertGreater(len(r.generate()), 0)


class PoolSaturationTest(_NewReportsBase):
    def test_generate(self) -> None:
        for cls in (PoolSaturationReport, PoolSaturationReportCSV):
            r = cls()
            r.pools.value = [self.pool.uuid]  # type: ignore[assignment]
            r.start_date.value = RANGE_START
            r.end_date.value = RANGE_END
            self.assertGreater(len(r.generate()), 0)


class CacheEfficiencyTest(_NewReportsBase):
    def test_generate(self) -> None:
        self._seed_cache_events()
        for cls in (CacheEfficiencyReport, CacheEfficiencyReportCSV):
            r = cls()
            r.pools.value = [self.pool.uuid]  # type: ignore[assignment]
            r.start_date.value = RANGE_START
            r.end_date.value = RANGE_END
            self.assertGreater(len(r.generate()), 0)


class TunnelUsageTest(_NewReportsBase):
    def test_generate(self) -> None:
        self._seed_tunnel_events()
        for cls in (TunnelUsageReport, TunnelUsageReportCSV):
            r = cls()
            r.pools.value = [self.pool.uuid]  # type: ignore[assignment]
            r.start_date.value = RANGE_START
            r.end_date.value = RANGE_END
            self.assertGreater(len(r.generate()), 0)

    def test_duration_is_read_from_stored_timedelta(self) -> None:
        owner_type = int(types.stats.EventOwnerType.SERVICEPOOL)
        close = int(types.stats.EventType.TUNNEL_CLOSE)
        mid_range = int(datetime.datetime(2024, 1, 15, 12, tzinfo=datetime.UTC).timestamp())
        models.StatsEvents.objects.bulk_create(
            [
                models.StatsEvents(
                    owner_id=self.pool.id,
                    owner_type=owner_type,
                    event_type=close,
                    stamp=mid_range,
                    fld1=str(datetime.timedelta(seconds=1234)),
                    fld2="10",
                    fld3="20",
                ),
                models.StatsEvents(
                    owner_id=self.pool.id,
                    owner_type=owner_type,
                    event_type=close,
                    stamp=mid_range,
                    fld1=str(datetime.timedelta(days=1, seconds=7384)),
                    fld2="0",
                    fld3="0",
                ),
            ]
        )
        report = TunnelUsageReport()
        report.pools.value = [self.pool.uuid]  # type: ignore[assignment]
        report.start_date.value = RANGE_START
        report.end_date.value = RANGE_END
        [row] = report.get_data()
        total = 1234 + 86400 + 7384
        self.assertEqual(row["closes"], 2)
        self.assertEqual(row["duration"], str(datetime.timedelta(seconds=total)))
        self.assertEqual(row["avg_duration"], str(datetime.timedelta(seconds=total // 2)))
        self.assertEqual(row["sent"], 10)
        self.assertEqual(row["received"], 20)
        csv_report = TunnelUsageReportCSV()
        csv_report.pools.value = [self.pool.uuid]  # type: ignore[assignment]
        csv_report.start_date.value = RANGE_START
        csv_report.end_date.value = RANGE_END
        data_row = list(csv.reader(csv_report.generate().decode().splitlines()))[1]
        self.assertEqual(data_row[0], self.pool.name)
        self.assertEqual(data_row[2], "2")
        self.assertEqual(data_row[3], str(datetime.timedelta(seconds=total)))
        self.assertEqual(data_row[4], str(datetime.timedelta(seconds=total // 2)))

    def test_fractional_seconds_are_summed_before_display(self) -> None:
        owner_type = int(types.stats.EventOwnerType.SERVICEPOOL)
        close = int(types.stats.EventType.TUNNEL_CLOSE)
        mid_range = int(datetime.datetime(2024, 1, 15, 12, tzinfo=datetime.UTC).timestamp())
        models.StatsEvents.objects.bulk_create(
            [
                models.StatsEvents(
                    owner_id=self.pool.id,
                    owner_type=owner_type,
                    event_type=close,
                    stamp=mid_range,
                    fld1="0:00:01.900000",
                ),
                models.StatsEvents(
                    owner_id=self.pool.id,
                    owner_type=owner_type,
                    event_type=close,
                    stamp=mid_range,
                    fld1="0:00:02.900000",
                ),
            ]
        )
        report = TunnelUsageReport()
        report.pools.value = [self.pool.uuid]  # type: ignore[assignment]
        report.start_date.value = RANGE_START
        report.end_date.value = RANGE_END
        [row] = report.get_data()
        self.assertEqual(row["duration"], "0:00:04")  # 4.8 s in total, not 1 s + 2 s
        self.assertEqual(row["avg_duration"], "0:00:02")  # 2.4 s on average

    def test_stored_duration_formats(self) -> None:
        cases = {
            "0:20:34.123456": 1_234_123_456,
            "1 day, 2:03:04": 93_784_000_000,
            "2 days, 0:00:01.500000": 172_801_500_000,
            "1234": 1_234_000_000,
            " 0:00:05 ": 5_000_000,
            "": 0,
            "-1 day, 23:59:55": 0,
            "-10": 0,
            "999999999 days, 23:59:59.999999": (999_999_999 * 86_400 + 86_399) * 1_000_000 + 999_999,
            "1000000000 days, 0:00:00": 0,
            "0:00:60": 0,
            "0:60:00": 0,
            "24:00:00": 0,
            "86400000000000": 0,
            "86399999999999": (999_999_999 * 86_400 + 86_399) * 1_000_000,
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(_duration_microseconds(text), expected)

    def test_seconds_text_clamps_to_the_largest_timedelta(self) -> None:
        self.assertEqual(_seconds_text(10**30), "999999999 days, 23:59:59")


class ClientPlatformsTest(_NewReportsBase):
    def test_generate(self) -> None:
        self._seed_platform_events()
        for cls in (ClientPlatformsReport, ClientPlatformsReportCSV):
            r = cls()
            r.start_date.value = RANGE_START
            r.end_date.value = RANGE_END
            self.assertGreater(len(r.generate()), 0)


class TopUsersTest(_NewReportsBase):
    def test_generate(self) -> None:
        self._seed_login_logout()
        for cls in (TopUsersReport, TopUsersReportCSV):
            r = cls()
            r.start_date.value = RANGE_START
            r.end_date.value = RANGE_END
            self.assertGreater(len(r.generate()), 0)


class SessionDurationTest(_NewReportsBase):
    def test_generate(self) -> None:
        self._seed_login_logout()
        for cls in (SessionDurationReport, SessionDurationReportCSV):
            r = cls()
            r.pools.value = [self.pool.uuid]  # type: ignore[assignment]
            r.start_date.value = RANGE_START
            r.end_date.value = RANGE_END
            self.assertGreater(len(r.generate()), 0)


class UserServiceErrorsTest(_NewReportsBase):
    def test_generate(self) -> None:
        for cls in (UserServiceErrorsReport, UserServiceErrorsReportCSV):
            r = cls()
            r.pools.value = [self.pool.uuid]  # type: ignore[assignment]
            r.start_date.value = RANGE_START
            r.end_date.value = RANGE_END
            self.assertGreater(len(r.generate()), 0)


class UsageByGroupTest(_NewReportsBase):
    def test_generate(self) -> None:
        self._seed_login_logout()
        for cls in (UsageByGroupReport, UsageByGroupReportCSV):
            r = cls()
            r.authenticator.value = self.auth.uuid  # type: ignore[assignment]
            r.pools.value = [self.pool.uuid]  # type: ignore[assignment]
            r.start_date.value = RANGE_START
            r.end_date.value = RANGE_END
            self.assertGreater(len(r.generate()), 0)


class InactiveUsersTest(_NewReportsBase):
    def test_generate(self) -> None:
        for cls in (InactiveUsersReport, InactiveUsersReportCSV):
            r = cls()
            r.authenticator.value = "0-0-0-0"  # type: ignore[assignment]
            r.days.value = 30
            r.include_never.value = True
            self.assertGreater(len(r.generate()), 0)


class AdminActivityTest(_NewReportsBase):
    def test_generate(self) -> None:
        for cls in (AdminActivityReport, AdminActivityReportCSV):
            r = cls()
            r.start_date.value = RANGE_START
            r.end_date.value = RANGE_END
            r.top_paths.value = 5
            self.assertGreater(len(r.generate()), 0)


class FailedLoginsTest(_NewReportsBase):
    def test_generate(self) -> None:
        for cls in (FailedLoginsReport, FailedLoginsReportCSV):
            r = cls()
            r.authenticator.value = "0-0-0-0"  # type: ignore[assignment]
            r.start_date.value = RANGE_START
            r.end_date.value = RANGE_END
            self.assertGreater(len(r.generate()), 0)
