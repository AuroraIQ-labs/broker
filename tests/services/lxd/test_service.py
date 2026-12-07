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

from tests.utils.test import UDSTransactionTestCase
from uds.core import exceptions
from uds.core.util import validators
from uds.services.LXD.lxd import client
from uds.services.LXD.lxd import exceptions as lxd_exceptions
from uds.services.LXD.lxd import types as lxd_types

from . import fixtures

OTHER_SERVICE: typing.Final[str] = "0b0b0b0b-0000-4000-8000-000000000000"


class TestLXDService(UDSTransactionTestCase):
    """
    The linked clone service: form choices, names, NICs, addresses and deletion.
    """

    @typing.override
    def setUp(self) -> None:
        super().setUp()
        self.provider, self.fake, self.api = fixtures.patched_setup()
        self.service = fixtures.create_service(self.provider)

    def test_validation(self) -> None:
        invalid: list[dict[str, typing.Any]] = [
            {"profiles": []},
            {"macs_range": "02:16:3e:10:00:00"},
            {"macs_range": "02:16:3e:10:ff:ff-02:16:3e:10:00:00"},
            {"basename": "-vdi"},
            {"basename": "vdi_1"},
            {"basename": "vdi", "lenname": 13},
        ]
        for values in invalid:
            with self.subTest(values=values), self.assertRaises(exceptions.ui.ValidationError):
                fixtures.create_service(self.provider, **values)
        srv = fixtures.create_service(self.provider)
        self.assertEqual(srv.macs_range.value, fixtures.SERVICE_VALUES_DICT["macs_range"])
        self.assertEqual(srv.basename.value, "vdi")

    def test_mac_range_default_is_outside_the_lxd_range(self) -> None:
        """
        The core's macs_range_field, with a locally administered default: LXD draws the MACs
        of its other instances from 00:16:3e.
        """
        default = self.service.macs_range._field_info.default
        self.assertEqual(default, "02:16:3E:00:00:00-02:16:3E:FF:FF:FF")
        self.assertNotIn("00:16:3e", str(default).lower())
        self.assertEqual(validators.validate_mac_range(str(default)), default)

    def test_init_gui_hides_clones_and_survives_errors(self) -> None:
        self.fake.instances["uds-vdi000"] = fixtures._instance(
            "uds-vdi000", lxd_types.InstanceStatus.RUNNING, client.CLONE_DESCRIPTION
        )
        self.service.init_gui()
        choices = fixtures.choice_ids(self.service.base_machine)
        self.assertEqual(choices, ["fixed-1", "fixed-2", "tpl-ubuntu"])
        self.assertEqual(fixtures.choice_ids(self.service.profiles), ["default", "uds-small"])
        self.assertEqual(self.service.prov_uuid.value, self.provider.get_uuid())
        self.fake.down = True
        with self.assertLogs("uds.services.LXD.service", level="WARNING"):
            self.service.init_gui()

    def test_sanitized_name(self) -> None:
        for name, expected in (
            ("UDS_vdi000", "uds-vdi000"),
            ("UDS__Ünïcode name!", "uds-n-code-name"),
            ("-x-", "x"),
            ("a" * 80, "a" * 63),
        ):
            with self.subTest(name=name):
                self.assertEqual(self.service.sanitized_name(name), expected)

    def test_nic_devices_copy_the_profile_nic(self) -> None:
        self.assertEqual(
            self.service.nic_devices("00:16:3e:00:00:01"),
            {
                "eth0": {
                    "type": "nic",
                    "network": "uds-net",
                    "name": "eth0",
                    "hwaddr": "00:16:3e:00:00:01",
                }
            },
        )
        self.service.profiles.value = ["uds-small"]
        self.assertEqual(self.service.nic_devices("00:16:3e:00:00:01"), {})

    def test_get_ip(self) -> None:
        self.fake.addresses["fixed-2"] = "192.0.2.7"
        self.assertEqual(self.service.get_ip(None, "fixed-2"), "192.0.2.7")
        self.assertEqual([c[0] for c in self.api.mock_calls], ["get_instance_full"])
        # A container without address yet: no lease lookup
        self.api.reset_mock()
        with self.assertRaises(lxd_exceptions.LXDError):
            self.service.get_ip(None, "fixed-1")
        self.api.list_leases.assert_not_called()
        # VM without agent: the lease of the pinned MAC
        self.fake.instances["fixed-1"].type = lxd_types.InstanceType.VIRTUAL_MACHINE
        self.fake.instances["fixed-1"].devices["eth0"]["hwaddr"] = "00:16:3e:aa:00:02"
        self.fake.leases = [
            lxd_types.Lease("other", "00:16:3e:aa:00:09", "192.0.2.9"),
            lxd_types.Lease("fixed-1", "00:16:3e:aa:00:02", "fd00::2"),
            lxd_types.Lease("fixed-1", "00:16:3e:aa:00:02", "192.0.2.8"),
        ]
        self.assertEqual(self.service.get_ip(None, "fixed-1"), "192.0.2.8")
        self.fake.leases = []
        with self.assertRaises(lxd_exceptions.LXDError):
            self.service.get_ip(None, "fixed-1")
        # A NIC without a managed network (or without pinned MAC): no lease to look for
        self.api.reset_mock()
        del self.fake.instances["fixed-1"].devices["eth0"]["network"]
        with self.assertRaises(lxd_exceptions.LXDError):
            self.service.get_ip(None, "fixed-1")
        self.api.list_leases.assert_not_called()

    def test_get_mac(self) -> None:
        self.assertEqual(self.service.get_mac(None, "fixed-1"), "00:16:3e:aa:00:02")
        self.assertEqual(
            self.service.get_mac(None, "fixed-1", for_unique_id=True)[:12].lower(),
            "02:16:3e:10:",
        )
        # A user service draws from its own generator (released with it)
        userservice = fixtures.create_userservice(self.service)
        with mock.patch.object(userservice, "mac_generator") as own:
            own.return_value.get.return_value = "02:16:3e:10:00:42"
            mac = self.service.get_mac(userservice, "", for_unique_id=True)
        self.assertEqual(mac, "02:16:3e:10:00:42")
        own.return_value.get.assert_called_once_with(self.service.macs_range.value)
        self.fake.instances["fixed-1"].config = {}
        with self.assertRaises(lxd_exceptions.LXDError):
            self.service.get_mac(None, "fixed-1")

    def test_start_stop_shutdown(self) -> None:
        self._as_clones("fixed-1")  # Caller-less calls act only on clones of this service
        self.service.start(None, "fixed-1")
        self.fake.complete_all()
        self.assertTrue(self.service.is_running(None, "fixed-1"))
        self.service.start(None, "fixed-1")  # Already running: nothing submitted
        self.assertEqual(self.api.start.call_count, 1)
        self.service.shutdown(None, "fixed-1")
        self.api.stop.assert_called_with("fixed-1", force=False)
        self.service.shutdown(None, "fixed-1")  # Stopped: nothing
        self.assertEqual(self.api.stop.call_count, 1)
        self.service.start(None, "fixed-1")
        self.fake.complete_all()
        self.service.stop(None, "fixed-1")
        self.api.stop.assert_called_with("fixed-1", force=True)
        self.service.stop(None, "fixed-1")
        self.assertEqual(self.api.stop.call_count, 2)

    def test_start_refuses_an_instance_in_error(self) -> None:
        self.fake.instances["fixed-1"].status = lxd_types.InstanceStatus.ERROR
        with self.assertRaises(exceptions.services.generics.FatalError):
            self.service.start(None, "fixed-1")

    def _as_clones(self, *names: str) -> None:
        for name in names:
            self.fake.instances[name].description = client.CLONE_DESCRIPTION
            self.fake.instances[name].config[client.CLONE_OWNER_KEY] = self.service.get_uuid()

    def test_execute_delete_and_is_deleted(self) -> None:
        self._as_clones("fixed-1", "fixed-2")
        name = "fixed-2"  # Running
        with self.assertRaises(lxd_exceptions.LXDBusyError):  # Stopped first
            self.service.execute_delete(name)
        self.assertFalse(self.service.is_deleted(name))
        self.service.execute_delete(name)
        self.assertTrue(self.service.is_deleted(name))
        with self.assertRaises(lxd_exceptions.LXDNotFoundError):  # "already gone" for the deleter
            self.service.execute_delete(name)

    def test_execute_delete_waits_for_running_operations(self) -> None:
        self._as_clones("fixed-1", "fixed-2")
        self.fake.polls = 3
        self.fake.start("fixed-1")
        with self.assertRaises(lxd_exceptions.LXDBusyError):
            self.service.execute_delete("fixed-1")
        self.api.delete_instance.assert_not_called()

    def test_execute_delete_errors_keep_their_class(self) -> None:
        """
        The deferred deleter retries a fatal error (a certificate restricted away from the project)
        a bounded number of times, a retryable one for longer: errors are not converted.
        """
        self._as_clones("fixed-1", "fixed-2")
        for error in (
            lxd_exceptions.LXDAuthError("not authorized", 403),
            lxd_exceptions.LXDError("boom", 500),
            lxd_exceptions.LXDConnectionError("unreachable"),
        ):
            for method, call in (
                ("delete_instance", lambda: self.service.execute_delete("fixed-1")),
                ("get_instance", lambda: self.service.execute_delete("fixed-1")),
                ("get_instance", lambda: self.service.is_deleted("fixed-1")),
            ):
                with (
                    self.subTest(error=error, method=method),
                    mock.patch.object(self.api, method, side_effect=error),
                    self.assertRaises(lxd_exceptions.LXDError) as ctx,
                ):
                    call()
                self.assertIs(ctx.exception, error)

    def test_find_duplicates(self) -> None:
        clone = fixtures._instance(
            "uds-old",
            lxd_types.InstanceStatus.STOPPED,
            client.CLONE_DESCRIPTION,
            "02:16:3e:10:00:05",
        )
        manual = fixtures._instance(
            "manual",
            lxd_types.InstanceStatus.STOPPED,
            "",
            "02:16:3e:10:00:05",
        )
        self.fake.instances.update({"uds-old": clone, "manual": manual})
        self.assertEqual(list(self.service.find_duplicates("UDS-VDI000", "")), [])
        # Untagged (another broker's, a hand-made instance): never, by name or by MAC
        self.assertEqual(list(self.service.find_duplicates("fixed-1", "")), [])
        self.assertEqual(list(self.service.find_duplicates("uds-old", "02:16:3E:10:00:05")), [])
        clone.config[client.CLONE_OWNER_KEY] = self.service.get_uuid()
        self.assertEqual(
            list(self.service.find_duplicates("uds-new", "02:16:3E:10:00:05")),
            ["uds-old"],
        )
        self.assertEqual(list(self.service.find_duplicates("UDS-OLD", "")), ["uds-old"])
        self.assertEqual(list(self.service.find_duplicates("uds-new", "02:16:3e:10:00:06")), [])

    def test_find_duplicates_ignores_clones_of_other_services(self) -> None:
        """
        Live T6 finding: a second broker in the project, with an overlapping MAC range, had its
        clone deleted as a "duplicate" (same MAC, same description).
        """
        other = fixtures._instance(
            "uds-dp000",
            lxd_types.InstanceStatus.STOPPED,
            client.CLONE_DESCRIPTION,
            "00:16:3e:75:00:01",
            owner="0b0b0b0b-0000-4000-8000-000000000000",
        )
        self.fake.instances["uds-dp000"] = other
        self.assertEqual(list(self.service.find_duplicates("uds-vdi101", "00:16:3e:75:00:01")), [])

    def test_find_duplicates_never_returns_another_brokers_instance_with_our_name_and_mac(
        self,
    ) -> None:
        """
        Another broker's clone with our next name AND our next MAC, tagged by another service or
        untagged, is never a duplicate.
        """
        for owner in ("0b0b0b0b-0000-4000-8000-000000000000", ""):
            with self.subTest(owner=owner or "untagged"):
                self.fake.instances["uds-vdi101"] = fixtures._instance(
                    "uds-vdi101",
                    lxd_types.InstanceStatus.RUNNING,
                    client.CLONE_DESCRIPTION,
                    "00:16:3e:76:00:01",
                    owner=owner,
                )
                self.assertEqual(
                    list(self.service.find_duplicates("uds-vdi101", "00:16:3e:76:00:01")),
                    [],
                )

    def test_deleter_never_deletes_another_services_clone(self) -> None:
        """
        Last guard: whatever queued it, the deferred deleter deletes only clones tagged by this
        service. Another's is logged and left alone (not reported "not found": it exists).
        """
        for name, description, owner in (
            ("uds-foreign", client.CLONE_DESCRIPTION, OTHER_SERVICE),
            ("uds-untagged", client.CLONE_DESCRIPTION, ""),
            ("fixed-1", "", ""),
        ):
            with self.subTest(name=name):
                self.fake.instances[name] = fixtures._instance(
                    name,
                    lxd_types.InstanceStatus.RUNNING,
                    description,
                    "00:16:3e:76:00:09",
                    owner=owner,
                )
                with self.assertLogs("uds.services.LXD.service", level="WARNING") as logs:
                    self.service.execute_delete(name)  # Returns: nothing raised
                self.assertIn("not a clone of this service", logs.output[0])
                self.assertIn(name, self.fake.instances)
                self.assertTrue(self.service.is_deleted(name))  # Nothing of ours to wait for
        self.api.stop.assert_not_called()
        self.api.delete_instance.assert_not_called()
        # Ours
        self.fake.instances["uds-gone"] = fixtures._instance(
            "uds-gone",
            lxd_types.InstanceStatus.STOPPED,
            client.CLONE_DESCRIPTION,
            owner=self.service.get_uuid(),
        )
        self.service.execute_delete("uds-gone")
        self.assertNotIn("uds-gone", self.fake.instances)

    def test_deleter_never_stops_another_brokers_instance(self) -> None:
        """
        While a deletion waits in the deferred deleter, our clone may be deleted outside UDS and its
        name taken by another broker's running desktop: the deleter's caller-less calls neither stop
        nor shut it down, and see nothing of ours left.
        """
        for description, owner in (
            (client.CLONE_DESCRIPTION, OTHER_SERVICE),
            (client.CLONE_DESCRIPTION, ""),
            ("hand made", ""),
        ):
            with self.subTest(owner=owner or "untagged", description=description):
                self.fake.instances["uds-x"] = fixtures._instance(
                    "uds-x",
                    lxd_types.InstanceStatus.RUNNING,
                    description,
                    "00:16:3e:76:00:09",
                    owner=owner,
                )
                self.assertFalse(self.service.is_running(None, "uds-x"))
                with self.assertLogs("uds.services.LXD.service", level="WARNING"):
                    self.service.stop(None, "uds-x")
                    self.service.shutdown(None, "uds-x")
                self.assertTrue(self.service.is_deleted("uds-x"))
                self.assertTrue(self.fake.instances["uds-x"].status.is_running())
        self.api.stop.assert_not_called()
        # Ours: handled as before
        self.fake.instances["uds-x"] = fixtures._instance(
            "uds-x",
            lxd_types.InstanceStatus.RUNNING,
            client.CLONE_DESCRIPTION,
            owner=self.service.get_uuid(),
        )
        self.assertTrue(self.service.is_running(None, "uds-x"))
        self.assertFalse(self.service.is_deleted("uds-x"))
        self.service.shutdown(None, "uds-x")  # Stops it (the fake at once)
        self.service.stop(None, "uds-x")  # Already stopped: nothing
        self.assertEqual(self.api.stop.call_count, 1)
        # A caller (user service or publication) is not checked here
        self.fake.instances["uds-x"].description = "template"
        self.fake.instances["uds-x"].config = {}
        self.fake.instances["uds-x"].status = lxd_types.InstanceStatus.RUNNING
        self.service.stop(mock.MagicMock(), "uds-x")
        self.assertEqual(self.api.stop.call_count, 2)
        del self.fake.instances["uds-x"]  # Gone: nothing to stop, not running
        self.assertFalse(self.service.is_running(None, "uds-x"))
        self.service.stop(None, "uds-x")

    def test_profiles_without_a_nic_are_refused(self) -> None:
        self.enterContext(mock.patch.object(self.api, "get_profile_devices", return_value={}))
        with self.assertRaises(lxd_exceptions.LXDError) as ctx:
            self.service.create_instance("uds-nonic", "f" * 64, "02:16:3e:10:00:08")
        self.assertIn("network interface", str(ctx.exception))
        self.assertNotIn("uds-nonic", self.fake.instances)

    def test_stop_and_state_of_a_vanished_instance(self) -> None:
        self.service.stop(None, "uds-gone")
        self.service.shutdown(None, "uds-gone")
        self.assertFalse(self.service.is_running(None, "uds-gone"))

    def test_clones_are_tagged_with_their_service(self) -> None:
        self.service.create_instance("uds-tagged", "f" * 64, "02:16:3e:10:00:07")
        self.fake.complete_all()
        self.assertEqual(
            self.fake.instances["uds-tagged"].config[client.CLONE_OWNER_KEY],
            self.service.get_uuid(),
        )

    def test_deleter_does_not_stop_first(self) -> None:
        """
        execute_delete() stops the instance itself; the deferred deleter's own stop step (whose
        non-retryable errors make it forget the instance) is not used.
        """
        self.assertFalse(self.service.must_stop_before_deletion)

    def test_delete_of_a_publication_image(self) -> None:
        pub = fixtures.create_publication(self.service)
        self.fake.images["f" * 64] = {client.IMAGE_OWNER_KEY: pub.get_uuid()}
        # Same description, another publication's or untagged: never deleted
        self.fake.images["e" * 64] = {
            "description": "UDS publication x",
            client.IMAGE_OWNER_KEY: "other",
        }
        self.fake.images["d" * 64] = {"description": "UDS publication x"}
        with mock.patch(
            "uds.core.services.generics.dynamic.service.DeferredDeletionWorker.add",
        ) as add:
            self.service.delete(pub, "f" * 64)
            self.assertNotIn("f" * 64, self.fake.images)
            self.service.delete(pub, "f" * 64)  # Already gone: nothing
            for fingerprint in ("e" * 64, "d" * 64):
                with self.assertLogs("uds.services.LXD.service", level="WARNING") as logs:
                    self.service.delete(pub, fingerprint)
                self.assertIn("not deleted", logs.output[0])
            self.assertEqual(sorted(self.fake.images), ["d" * 64, "e" * 64])
            self.fake.down = True
            with self.assertLogs("uds.services.LXD.service", level="WARNING") as logs:
                self.service.delete(pub, "e" * 64)
            self.assertIn("left in LXD", logs.output[0])
        add.assert_not_called()  # Never sent to the instance deleter
        self.api.delete_image.assert_called_once_with("f" * 64)

    def test_delete_of_an_instance_is_deferred(self) -> None:
        with mock.patch(
            "uds.core.services.generics.dynamic.service.DeferredDeletionWorker.add",
        ) as add:
            self.service.delete(None, "fixed-1")
        add.assert_called_once_with(self.service, "fixed-1")

    def test_is_available(self) -> None:
        self.assertTrue(self.service.is_available())
