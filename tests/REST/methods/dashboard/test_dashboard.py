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
Contract tests for the ``/dashboard`` endpoint.

Freezes the external semantics the administration dashboard (and the MCP
``get_dashboard`` tool built on top of it) rely on: the look-back window
parameter travels on the query string, is clamped to a sane range and
never fails the request, the payload always carries the kpis plus one
entry per widget, and the endpoint is admin-only.

The handler reads its parameters through ``self.params`` (the
dispatcher's canonical channel) instead of the raw query string, so both
the HTTP GET and the in-process MCP proxy reach it the same way; these
tests pin that the HTTP side is undisturbed by the change.

Reference: src/uds/REST/methods/dashboard.py

Author: Adolfo Gómez, dkmaster at dkmon dot com
Author: Andres Schumann, aschumann at virtualcable dot es
"""

import datetime
import logging
import typing
from unittest import mock

from uds.REST.methods import dashboard
from uds.reports.stats.peak_concurrency import PeakConcurrencyReport

from ....utils import rest

logger: logging.Logger = logging.getLogger(__name__)

#: One distinct window per test: the payload is cached per day-range, so
#: sharing a range between tests would let one warm the other's answer.
_WIDGETS: typing.Final[tuple[str, ...]] = (
    "kpis",
    "peak_concurrency",
    "pool_saturation",
    "cache_efficiency",
    "tunnel_usage",
    "client_platforms",
    "top_users",
    "session_duration",
    "userservice_errors",
    "failed_logins",
)


class DashboardTest(rest.test.RESTTestCase):
    """Freezes the external contract of GET /dashboard/data."""

    def _data(self, query: str = "") -> dict[str, typing.Any]:
        self.login()
        response = self.client.rest_get(f"dashboard/data{query}")
        self.assertEqual(response.status_code, 200, response.content)
        return typing.cast("dict[str, typing.Any]", response.json())

    def test_payload_carries_every_widget(self) -> None:
        data = self._data("?days=31&flush=1")
        self.assertEqual(data["days"], 31)
        for widget in _WIDGETS:
            self.assertIn(widget, data)
        self.assertIsInstance(data["kpis"], dict)

    def test_days_is_clamped_to_the_sane_range(self) -> None:
        self.assertEqual(self._data("?days=99999&flush=1")["days"], 365)
        self.assertEqual(self._data("?days=0&flush=1")["days"], 1)

    def test_garbage_days_fall_back_to_the_default(self) -> None:
        self.assertEqual(self._data("?days=abc&flush=1")["days"], 30)

    def test_dashboard_alias_without_data_segment(self) -> None:
        self.login()
        response = self.client.rest_get("dashboard?days=33&flush=1")
        self.assertEqual(response.status_code, 200, response.content)
        data = typing.cast("dict[str, typing.Any]", response.json())
        self.assertEqual(data["days"], 33)
        self.assertIn("kpis", data)

    def test_staff_is_denied(self) -> None:
        self.login(as_admin=False)
        response = self.client.rest_get("dashboard/data")
        self.assertEqual(response.status_code, 403)

    def test_anonymous_is_denied(self) -> None:
        response = self.client.rest_get("dashboard/data")
        self.assertEqual(response.status_code, 403)

    def _section(self, name: str, query: str = "") -> dict[str, typing.Any]:
        self.login()
        response = self.client.rest_get(f"dashboard/{name}{query}")
        self.assertEqual(response.status_code, 200, response.content)
        return typing.cast("dict[str, typing.Any]", response.json())

    def test_every_section_is_served_on_its_own(self) -> None:
        for widget in _WIDGETS:
            section = self._section(widget, "?days=41&flush=1")
            self.assertEqual(set(section), {"days", "since", "until", "generated", "data"})
            self.assertEqual(section["days"], 41)

    def test_section_is_admin_only(self) -> None:
        self.login(as_admin=False)
        response = self.client.rest_get("dashboard/kpis")
        self.assertEqual(response.status_code, 403)

    def test_unknown_section_is_rejected(self) -> None:
        self.login()
        response = self.client.rest_get("dashboard/not_a_section")
        self.assertEqual(response.status_code, 400, response.content)

    def test_flush_rebuilds_only_the_requested_section(self) -> None:
        self._section("kpis", "?days=42&flush=1")
        self._section("top_users", "?days=42&flush=1")
        with mock.patch.object(
            dashboard.Dashboard,
            "_build_section",
            autospec=True,
            side_effect=dashboard.Dashboard._build_section,
        ) as build:
            self._section("top_users", "?days=42")
            build.assert_not_called()
            self._section("top_users", "?days=42&flush=1")
            build.assert_called_once()
            self.assertEqual(build.call_args.args[1], "top_users")
            self._section("kpis", "?days=42")
            build.assert_called_once()  # kpis was still cached, so it was not rebuilt

    def test_full_payload_reuses_cached_sections(self) -> None:
        self._section("tunnel_usage", "?days=43&flush=1")
        with mock.patch.object(
            dashboard.Dashboard,
            "_build_section",
            autospec=True,
            side_effect=dashboard.Dashboard._build_section,
        ) as build:
            self._data("?days=43")
            built = {call.args[1] for call in build.call_args_list}
        self.assertNotIn("tunnel_usage", built)
        self.assertEqual(built, set(_WIDGETS) - {"tunnel_usage"})

    def test_broken_section_does_not_take_the_others_down(self) -> None:
        with mock.patch.object(PeakConcurrencyReport, "get_data", side_effect=RuntimeError("boom")):
            data = self._data("?days=44&flush=1")
        self.assertEqual(data["peak_concurrency"], {"error": "boom"})
        self.assertIn("kpis", data)
        self.assertIn("top_users", data)

    def test_anonymous_section_is_denied(self) -> None:
        response = self.client.rest_get("dashboard/kpis")
        self.assertEqual(response.status_code, 403)

    def test_failed_section_reports_its_error(self) -> None:
        with mock.patch.object(PeakConcurrencyReport, "get_data", side_effect=RuntimeError("boom")):
            section = self._section("peak_concurrency", "?days=46&flush=1")
        self.assertEqual(section["data"], {"error": "boom"})

    def test_failed_section_is_not_cached(self) -> None:
        with mock.patch.object(
            PeakConcurrencyReport, "get_data", side_effect=[RuntimeError("boom"), []]
        ) as get_data:
            self.assertEqual(self._data("?days=45&flush=1")["peak_concurrency"], {"error": "boom"})
            self.assertEqual(self._data("?days=45")["peak_concurrency"], [])
        self.assertEqual(get_data.call_count, 2)

    def test_sections_of_one_answer_share_one_window(self) -> None:
        self.login()
        # The first section is built just before midnight, the others just after it.
        first = dashboard.sql_now().replace(hour=23, minute=59, second=59, microsecond=0)
        later = first + datetime.timedelta(seconds=2)
        instants = iter([first])
        with (
            mock.patch.object(dashboard, "sql_now", side_effect=lambda: next(instants, later)),
            mock.patch.object(
                dashboard.Dashboard,
                "_build_section",
                autospec=True,
                side_effect=dashboard.Dashboard._build_section,
            ) as build,
        ):
            self._data("?days=47&flush=1")
        window = (
            (first - datetime.timedelta(days=47)).date(),
            first.date() + datetime.timedelta(days=1),
        )
        self.assertEqual(build.call_count, len(_WIDGETS))
        self.assertEqual({(call.args[2], call.args[3]) for call in build.call_args_list}, {window})
