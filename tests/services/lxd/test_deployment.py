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
# pylint: disable=protected-access,missing-function-docstring,too-many-public-methods

import collections.abc
import typing
from unittest import mock

from tests.utils.helpers import limited_iterator
from tests.utils.test import UDSTransactionTestCase
from uds.core import exceptions
from uds.core import types
from uds.core.services.generics.dynamic.service import DynamicService
from uds.core.services.generics.dynamic.userservice import DynamicUserService
from uds.services.LXD import deployment
from uds.services.LXD.lxd import client
from uds.services.LXD.lxd import exceptions as lxd_exceptions

from . import fixtures

TaskState = types.states.TaskState
Operation = types.services.Operation
Status = fixtures.lxd_types.InstanceStatus

OTHER_SERVICE: typing.Final[str] = "0b0b0b0b-0000-4000-8000-000000000000"
CORE_LOGGER: typing.Final[str] = "uds.core.services.generics.dynamic.userservice"


def _run(
    userservice: deployment.LXDUserService,
    state: TaskState,
    limit: int = 64,
    between: collections.abc.Callable[[], None] = lambda: None,
) -> TaskState:
    """
    Calls check_state() while RUNNING, as the core's op checker does. FINISHED (or ERROR's
    keep-on-error FINISHED) must come with the queue ended: a FINISHED with operations still
    queued is what the core's executor path returns after a RetryableError (a RETRY queued), and
    the op checker would take it as the end of the operation. That fails the test.
    """

    def checked(result: TaskState) -> TaskState:
        current = userservice._current_op()
        if result == TaskState.FINISHED and current not in (Operation.FINISH, Operation.ERROR):
            raise AssertionError(f"FINISHED returned with {userservice._queue} still queued")
        return result

    state = checked(state)
    for _ in limited_iterator(lambda: state == TaskState.RUNNING, limit=limit):
        between()
        state = checked(userservice.check_state())
    return state


def _check_create(userservice: deployment.LXDUserService, limit: int = 64) -> TaskState:
    """
    Calls op_create_checker until it is not RUNNING (op_create was called directly).
    """
    state = TaskState.RUNNING
    for _ in limited_iterator(lambda: state == TaskState.RUNNING, limit=limit):
        state = userservice.op_create_checker()
    return state


class TestLXDUserService(UDSTransactionTestCase):
    """
    Creation of linked clones: failures first (quota, names held by others, failed and lost
    operations), then the normal paths.
    """

    @typing.override
    def setUp(self) -> None:
        super().setUp()
        self.provider, self.fake, self.api = fixtures.patched_setup()
        self.service = fixtures.create_service(self.provider)

    def _userservice(self, name: str = "") -> deployment.LXDUserService:
        userservice = fixtures.create_userservice(self.service)
        if name:
            userservice._name = name
            userservice.get_unique_id()
        return userservice

    def _foreign(
        self,
        name: str,
        mac: str = "00:16:3e:99:99:99",
        owner: str = OTHER_SERVICE,
    ) -> None:
        """
        An instance holding "name" that this user service did not create.
        """
        self.fake.instances[name] = fixtures._instance(
            name, Status.RUNNING, client.CLONE_DESCRIPTION, mac, owner=owner
        )

    # Quota
    def test_quota_refusal_fails_the_creation_at_once(self) -> None:
        userservice = self._userservice()
        self.fake.quota_refusals = 1000
        with mock.patch.object(DynamicService, "delete") as queue_deletion:
            state = _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
            self.assertEqual(state, TaskState.ERROR)
            self.assertEqual(userservice.check_state(), TaskState.ERROR)  # Stays so
        reason = userservice.error_reason()
        self.assertIn("quota does not allow a new instance", reason)
        self.assertIn("limits.disk reached in project uds-test", reason)
        self.assertIn(fixtures.QUOTA_MESSAGE, reason)  # LXD's own text
        self.assertEqual(self.fake.quota_refusals, 999)  # Submitted once, never again
        self.assertEqual(self.api.create_instance.call_count, 1)
        self.assertEqual(userservice._vmid, "")
        queue_deletion.assert_not_called()
        self.api.delete_instance.assert_not_called()

    def test_quota_refusal_reported_by_the_operation(self) -> None:
        userservice = self._userservice("vdi004")
        userservice._operation = "op-x"
        failed = fixtures.lxd_types.Operation(
            id="op-x",
            status=fixtures.lxd_types.OperationStatus.FAILURE,
            err='The maximum aggregate value of "limits.memory" is exceeded',
        )
        userservice._set_queue([Operation.CREATE, Operation.FINISH])
        with (
            mock.patch.object(self.fake, "get_operation", return_value=failed),
            mock.patch.object(DynamicService, "delete") as queue_deletion,
        ):
            self.assertEqual(userservice.check_state(), TaskState.ERROR)
        self.assertIn("limits.memory reached in project uds-test", userservice.error_reason())
        self.assertEqual(self.api.create_instance.call_count, 0)
        queue_deletion.assert_not_called()

    def test_quota_refusal_without_named_limit(self) -> None:
        userservice = self._userservice("vdi005")
        error = lxd_exceptions.LXDQuotaError('Reached maximum number of instances in project "p2"')
        with (
            mock.patch.object(self.api, "create_instance", side_effect=error),
            self.assertRaises(exceptions.services.generics.FatalError) as ctx,
        ):
            userservice.op_create()
        self.assertIn("limits.instances reached in project p2", str(ctx.exception))
        error = lxd_exceptions.LXDQuotaError("Reached maximum aggregate value")
        with (
            mock.patch.object(self.api, "create_instance", side_effect=error),
            self.assertRaises(lxd_exceptions.LXDQuotaError) as quota_ctx,
        ):
            userservice.op_create()
        self.assertIn(
            "The LXD quota of project uds-test does not allow a new instance",
            str(quota_ctx.exception),
        )

    def test_error_after_a_refused_creation_does_not_try_to_delete(self) -> None:
        userservice = self._userservice()
        self.fake.quota_refusals = 1
        with self.assertNoLogs("uds.services.LXD", level="INFO"):
            _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
        self.api.get_instance.assert_not_called()

    # Names held by other instances
    def test_instance_holding_our_name_fails_the_creation(self) -> None:
        """
        LXD answers 409: the creation fails at once with a clear reason; the other instance is
        neither adopted nor deleted (the core's op_initialize removes this service's duplicates when
        "remove duplicates" is set).
        """
        userservice = self._userservice("vdi030")
        self._foreign("uds-vdi030")
        with mock.patch.object(DynamicService, "delete") as queue_deletion:
            state = _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
        self.assertEqual(state, TaskState.ERROR)
        self.assertEqual(self.api.create_instance.call_count, 1)
        self.assertIn("uds-vdi030 already exists", userservice.error_reason())
        queue_deletion.assert_not_called()
        self.assertTrue(self.fake.instances["uds-vdi030"].status.is_running())
        self.assertEqual(userservice._vmid, "")

    def test_untagged_instance_with_our_name_and_mac_is_never_used(self) -> None:
        """
        An untagged instance with the clone description, our name and our MAC (another broker's, a
        hand-made one) is never adopted, started, stopped or deleted.
        """
        userservice = self._userservice("vdi036")
        mac = userservice.get_unique_id()
        self._foreign("uds-vdi036", mac, owner="")
        self.fake.instances["uds-vdi036"].status = Status.STOPPED
        with self.assertRaises(exceptions.services.generics.AlreadyExistsError):
            userservice.op_create_checker()  # As after a lost answer to the submission
        self.assertEqual(userservice._vmid, "")
        with mock.patch.object(DynamicService, "delete") as queue_deletion:
            self.assertEqual(userservice.error("given up"), TaskState.ERROR)
            userservice._set_queue([Operation.FINISH])
            self.assertEqual(_run(userservice, userservice.destroy()), TaskState.FINISHED)
        queue_deletion.assert_not_called()
        with self.assertRaises(lxd_exceptions.LXDNotFoundError):
            self.service.start(userservice, "uds-vdi036")
        self.fake.instances["uds-vdi036"].status = Status.RUNNING
        with self.assertLogs("uds.services.LXD.service", level="WARNING"):
            self.service.stop(None, "uds-vdi036")
            self.service.shutdown(None, "uds-vdi036")
            self.service.execute_delete("uds-vdi036")
        self.assertIn("uds-vdi036", self.fake.instances)
        self.api.start.assert_not_called()
        self.api.stop.assert_not_called()
        self.api.delete_instance.assert_not_called()

    def test_a_name_taken_over_after_creation_is_never_started_nor_handed_out(self) -> None:
        """
        Our clone is deleted outside UDS and another broker's instance takes its name (and MAC):
        the user service neither starts that instance nor gives its address to the user.
        """
        userservice = self._userservice("vdi038")
        userservice._vmid = "uds-vdi038"
        for status in (Status.STOPPED, Status.RUNNING):
            with self.subTest(status=status):
                self._foreign("uds-vdi038", userservice.get_unique_id())
                self.fake.instances["uds-vdi038"].status = status
                with self.assertRaises(lxd_exceptions.LXDNotFoundError):
                    self.service.start(userservice, "uds-vdi038")
                with self.assertRaises(lxd_exceptions.LXDNotFoundError):
                    self.service.get_ip(userservice, "uds-vdi038")
                self.api.start.assert_not_called()
                self.assertEqual(self.fake.instances["uds-vdi038"].status, status)
        # Its own clone: started as before
        self._foreign("uds-vdi038", userservice.get_unique_id(), owner=self.service.get_uuid())
        self.fake.instances["uds-vdi038"].status = Status.STOPPED
        self.service.start(userservice, "uds-vdi038")
        self.api.start.assert_called_once()

    def test_409_while_resubmitting_is_checked_again(self) -> None:
        userservice = self._userservice("vdi039")
        conflict = lxd_exceptions.LXDAlreadyExistsError("Instance already exists", 409)
        with mock.patch.object(self.api, "create_instance", side_effect=conflict):
            self.assertEqual(userservice.op_create_checker(), TaskState.RUNNING)

    # Failed and lost operations
    def test_failed_creation_is_an_error_and_its_partial_clone_removed(self) -> None:
        userservice = self._userservice()
        self.fake.failing_creations = 1
        self.fake.leave_partial = True
        with mock.patch.object(DynamicService, "delete") as queue_deletion:
            state = _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
        self.assertEqual(state, TaskState.ERROR)
        self.assertIn("unpack failed", userservice.error_reason())
        name = userservice.get_vmname()
        queue_deletion.assert_called_once_with(userservice, name)
        self.assertEqual(self.api.create_instance.call_count, 1)  # Not resubmitted

    def test_failed_creation_honours_keep_on_error(self) -> None:
        # v5.0 core: "maintain on error" keeps a failed machine only if it is assigned to a user
        self.service.maintain_on_error.value = True
        userservice = self._userservice()
        self.fake.failing_creations = 1
        self.fake.leave_partial = True
        with (
            mock.patch.object(DynamicUserService, "is_assigned_to_user", return_value=True),
            mock.patch.object(DynamicService, "delete") as queue_deletion,
        ):
            state = _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
        self.assertEqual(state, TaskState.FINISHED)
        queue_deletion.assert_not_called()
        self.assertIn(userservice.get_vmname(), self.fake.instances)

    def test_failed_cache_creation_is_removed_even_with_keep_on_error(self) -> None:
        self.service.maintain_on_error.value = True
        userservice = self._userservice()
        self.fake.failing_creations = 1
        self.fake.leave_partial = True
        with (
            mock.patch.object(DynamicUserService, "is_assigned_to_user", return_value=False),
            mock.patch.object(DynamicService, "delete") as queue_deletion,
        ):
            state = _run(userservice, userservice.deploy_for_cache(types.services.CacheLevel.L1))
        self.assertEqual(state, TaskState.ERROR)
        queue_deletion.assert_called_once_with(userservice, userservice.get_vmname())

    def test_failed_creation_never_deletes_another_instance(self) -> None:
        userservice = self._userservice("vdi035")
        self._foreign("uds-vdi035")
        userservice._operation = "op-x"
        failed = fixtures.lxd_types.Operation(
            id="op-x", status=fixtures.lxd_types.OperationStatus.FAILURE, err=""
        )
        with (
            mock.patch.object(self.fake, "get_operation", return_value=failed),
            self.assertRaises(lxd_exceptions.LXDError) as ctx,
        ):
            userservice.op_create_checker()
        self.assertIn("could not create the instance uds-vdi035: failed", str(ctx.exception))
        self.assertEqual(userservice._vmid, "")
        with mock.patch.object(DynamicService, "delete") as queue_deletion:
            userservice.error(ctx.exception)
        queue_deletion.assert_not_called()
        # Nothing left at all
        del self.fake.instances["uds-vdi035"]
        with (
            mock.patch.object(self.fake, "get_operation", return_value=failed),
            self.assertRaises(lxd_exceptions.LXDError),
        ):
            userservice._operation = "op-x"
            userservice.op_create_checker()
        self.assertEqual(userservice._vmid, "")

    def test_failed_operation_is_raised_while_others_run_on_the_name(self) -> None:
        userservice = self._userservice("vdi013")
        userservice._operation = "op-x"
        failed = fixtures.lxd_types.Operation(
            id="op-x", status=fixtures.lxd_types.OperationStatus.FAILURE, err="unpack failed"
        )
        other = fixtures.lxd_types.Operation(
            id="op-other",
            status=fixtures.lxd_types.OperationStatus.RUNNING,
            instances=["uds-vdi013"],
        )
        with (
            mock.patch.object(self.fake, "get_operation", return_value=failed),
            mock.patch.object(self.api, "running_operations_on", return_value=[other]),
            self.assertRaises(lxd_exceptions.LXDError) as ctx,
        ):
            userservice.op_create_checker()
        self.assertIn("unpack failed", str(ctx.exception))
        self.api.create_instance.assert_not_called()

    def test_other_lxd_errors_on_submit_fail_the_creation(self) -> None:
        userservice = self._userservice("vdi032")
        with (
            mock.patch.object(
                self.api,
                "create_instance",
                side_effect=lxd_exceptions.LXDError("Profile not found", 400),
            ),
            self.assertRaises(lxd_exceptions.LXDError),
        ):
            userservice.op_create()

    def test_transient_submission_error_is_resubmitted_by_the_checker(self) -> None:
        """
        op_create never raises RetryableError (the core's executor path would report the
        deployment as finished): the checker submits again.
        """
        userservice = self._userservice("vdi001")
        self.fake.down = True
        userservice.op_create()
        self.assertEqual((userservice._vmid, userservice._operation), ("", ""))
        with self.assertRaises(exceptions.services.generics.RetryableError):
            userservice.op_create_checker()  # A checker may raise it: the core checks again
        self.fake.down = False
        self.assertEqual(_check_create(userservice), TaskState.FINISHED)
        self.assertEqual(userservice._vmid, "uds-vdi001")
        self.assertEqual(self.api.create_instance.call_count, 1)  # The first never reached LXD

    def test_lost_answer_waits_for_the_running_creation(self) -> None:
        """
        The answer to the submission was lost while LXD creates the instance (its record exists
        before the image is unpacked): not adopted before LXD's operation ends.
        """
        userservice = self._userservice("vdi007")
        self.fake.polls = 5
        userservice.op_create()
        userservice._operation = ""  # As if the answer had never arrived
        self._foreign("uds-vdi007", userservice.get_unique_id(), owner=self.service.get_uuid())
        self.assertEqual(userservice.op_create_checker(), TaskState.RUNNING)
        self.assertEqual(userservice._vmid, "")
        del self.fake.instances["uds-vdi007"]
        self.fake.complete_all()
        self.assertEqual(userservice.op_create_checker(), TaskState.FINISHED)
        self.assertEqual(userservice._vmid, "uds-vdi007")
        self.assertEqual(self.api.create_instance.call_count, 1)

    def test_lost_operation_is_resolved_from_the_instance(self) -> None:
        """
        LXD restarted while creating: the operation is gone, the instance tells the result.
        """
        userservice = self._userservice("vdi008")
        self.fake.polls = 5
        userservice.op_create()
        self.fake.forget_operations()
        self.assertEqual(userservice.op_create_checker(), TaskState.FINISHED)
        self.assertEqual(self.api.create_instance.call_count, 1)

    def test_lost_operation_without_instance_resubmits(self) -> None:
        userservice = self._userservice("vdi009")
        userservice._operation = "op-gone"
        self.assertEqual(userservice.op_create_checker(), TaskState.RUNNING)
        self.assertNotEqual(userservice._operation, "op-gone")
        self.assertEqual(_check_create(userservice), TaskState.FINISHED)

    def test_start_failure_is_an_error(self) -> None:
        userservice = self._userservice("vdi010")
        userservice._vmid = "uds-vdi010"
        userservice._operation = "op-start"
        patcher = mock.patch.object(
            self.fake,
            "get_operation",
            return_value=fixtures.lxd_types.Operation(
                id="op-start", status=fixtures.lxd_types.OperationStatus.FAILURE, err="QEMU failed"
            ),
        )
        with patcher, self.assertRaises(lxd_exceptions.LXDError):
            userservice.op_start_checker()

    def test_no_publication(self) -> None:
        userservice = self._userservice()
        userservice._publication = None
        with self.assertRaises(exceptions.services.generics.NotFoundError):
            userservice.publication()

    # IP and MAC
    def test_get_ip_before_creation_calls_nothing(self) -> None:
        """
        The client's "preparing" page asks for the IP while the clone is being created: no LXD
        call, no warning.
        """
        userservice = self._userservice()
        self.fake.polls = 3
        state = userservice.deploy_for_user(mock.MagicMock())
        with self.assertNoLogs(CORE_LOGGER, level="WARNING"):
            while userservice._current_op() in (Operation.INITIALIZE, Operation.CREATE):
                self.api.reset_mock()
                self.assertEqual(userservice.get_ip(), "")
                self.assertEqual(self.api.mock_calls, [])
                state = userservice.check_state()
        self.assertEqual(_run(userservice, state), TaskState.FINISHED)
        self.assertEqual(userservice.get_ip(), "192.0.2.100")

    def test_get_ip_is_one_call(self) -> None:
        userservice = self._userservice()
        _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
        userservice._ip = ""
        self.api.reset_mock()
        self.assertEqual(userservice.get_ip(), "192.0.2.100")
        self.assertEqual([c[0] for c in self.api.mock_calls], ["get_instance_full"])

    def test_mac_from_the_user_service_generator(self) -> None:
        """
        Released with the user service's environment, not kept by the service's generator.
        """
        userservice = self._userservice()
        with mock.patch.object(self.service, "mac_generator") as service_generator:
            mac = userservice.get_unique_id()
        service_generator.assert_not_called()
        self.assertTrue(mac.lower().startswith("02:16:3e:10:"))

    # Ownership and deletion guard
    def test_owns(self) -> None:
        userservice = self._userservice("vdi033")
        mac = userservice.get_unique_id()
        uuid = self.service.get_uuid()
        clone = client.CLONE_DESCRIPTION
        for owner, inst_mac, description, expected in (
            (uuid, mac, clone, True),
            (uuid, mac, "", True),  # The tag decides, not the description
            ("", mac, clone, False),  # Untagged
            ("", mac, "", False),  # Hand-made instance with our name and MAC
            (OTHER_SERVICE, mac, clone, False),  # Another service's
            (uuid, "00:16:3e:99:99:99", clone, False),  # Same service, another user service
            (uuid, "", clone, False),
        ):
            with self.subTest(owner=owner, mac=inst_mac, description=description):
                instance = fixtures._instance(
                    "uds-vdi033",
                    Status.STOPPED,
                    description,
                    inst_mac,
                    owner=owner,
                )
                self.assertIs(userservice.owns(instance), expected)
        userservice._mac = ""  # Never allocates a MAC to answer
        self.assertFalse(userservice.owns(fixtures._instance("x", Status.STOPPED, owner=uuid)))
        self.assertEqual(userservice._mac, "")

    def test_may_delete_logs_not_found_and_not_ours_apart(self) -> None:
        userservice = self._userservice("vdi034")
        userservice._vmid = "uds-vdi034"
        self.assertTrue(userservice.may_delete("uds-other"))  # A duplicate: find_duplicates' rules
        with (
            self.assertNoLogs("uds.services.LXD.deployment", level="WARNING"),
            self.assertLogs("uds.services.LXD.deployment", level="INFO") as logs,
        ):
            self.assertFalse(userservice.may_delete("uds-vdi034"))
        self.assertIn("does not exist", logs.output[0])
        for owner in (OTHER_SERVICE, ""):  # Another's, also with our MAC
            with self.subTest(owner=owner or "untagged"):
                self._foreign("uds-vdi034", userservice.get_unique_id(), owner=owner)
                with self.assertLogs("uds.services.LXD.deployment", level="WARNING") as logs:
                    self.assertFalse(userservice.may_delete("uds-vdi034"))
                self.assertIn("is not this user service's clone", logs.output[0])
        self._foreign("uds-vdi034", userservice.get_unique_id(), owner=self.service.get_uuid())
        self.assertTrue(userservice.may_delete("uds-vdi034"))
        error = lxd_exceptions.LXDError("Internal error", 500)
        with (
            mock.patch.object(self.api, "get_instance", side_effect=error),
            self.assertLogs("uds.services.LXD.deployment", level="WARNING"),
        ):
            self.assertTrue(userservice.may_delete("uds-vdi034"))  # Verified at creation

    def test_delete_through_the_service_is_guarded(self) -> None:
        userservice = self._userservice("vdi037")
        userservice._vmid = "uds-vdi037"
        self._foreign("uds-vdi037", userservice.get_unique_id())
        with (
            mock.patch.object(DynamicService, "delete") as queue_deletion,
            self.assertLogs("uds.services.LXD.deployment", level="WARNING"),
        ):
            self.service.delete(userservice, "uds-vdi037")
        queue_deletion.assert_not_called()

    def test_error_after_creation_deletes_our_clone(self) -> None:
        userservice = self._userservice("vdi033")
        userservice.op_create()
        self.assertEqual(_check_create(userservice), TaskState.FINISHED)
        self.assertEqual(userservice._vmid, "uds-vdi033")
        with mock.patch.object(DynamicService, "delete") as queue_deletion:
            userservice.error("start failed")
        queue_deletion.assert_called_once_with(userservice, "uds-vdi033")

    # Normal paths
    def test_deploy_for_user(self) -> None:
        userservice = self._userservice()
        state = _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
        self.assertEqual(state, TaskState.FINISHED, userservice._error_debug_info)
        name = userservice._vmid
        self.assertEqual(name, f"uds-{userservice._name}")
        instance = self.fake.instances[name]
        self.assertTrue(instance.status.is_running())
        self.assertEqual(instance.description, client.CLONE_DESCRIPTION)
        self.assertEqual(instance.config[client.CLONE_OWNER_KEY], self.service.get_uuid())
        # The MAC allocated as unique id is the one pinned on the profile's NIC
        self.assertEqual(instance.devices["eth0"]["hwaddr"], userservice.get_unique_id())
        self.assertEqual(instance.devices["eth0"]["network"], "uds-net")
        self.assertEqual(userservice.get_ip(), "192.0.2.100")
        self.assertEqual(userservice._operation, "")

    def test_deploy_virtual_machine_for_cache(self) -> None:
        self.service.instance_type.value = "virtual-machine"
        userservice = self._userservice()
        state = _run(userservice, userservice.deploy_for_cache(types.services.CacheLevel.L1))
        self.assertEqual(state, TaskState.FINISHED, userservice._error_debug_info)
        self.assertEqual(self.fake.instances[userservice._vmid].type.value, "virtual-machine")

    def test_survives_a_broker_restart_mid_creation(self) -> None:
        userservice = self._userservice()
        self.fake.polls = 3
        state = userservice.deploy_for_user(mock.MagicMock())
        for _ in range(3):
            state = userservice.check_state()
        self.assertEqual(state, TaskState.RUNNING)
        self.assertNotEqual(userservice._operation, "")
        # Serialized as the broker does on every state change, restored by a "new" broker
        restored = self._userservice()
        restored.unmarshal(userservice.marshal())
        self.assertEqual(
            (restored._name, restored._mac, restored._operation),
            (userservice._name, userservice._mac, userservice._operation),
        )
        self.assertEqual(
            _run(restored, TaskState.RUNNING),
            TaskState.FINISHED,
            restored._error_debug_info,
        )
        self.assertTrue(self.fake.instances[restored._vmid].status.is_running())

    def test_error_removes_the_instance(self) -> None:
        userservice = self._userservice()
        _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
        name = userservice._vmid
        with mock.patch.object(self.service, "delete") as delete:
            self.assertEqual(userservice.error("boom"), TaskState.ERROR)
        delete.assert_called_once_with(userservice, name)


class InlineDeleterTestCase(UDSTransactionTestCase):
    """
    LXDService.delete runs (may_delete included); the deferred deleter it hands over to runs
    inline (execute_delete until is_deleted), its deletions postponed while LXD is unreachable
    (flush_deleter()).
    """

    @typing.override
    def setUp(self) -> None:
        super().setUp()
        self.provider, self.fake, self.api = fixtures.patched_setup()
        self.service = fixtures.create_service(self.provider)
        self.deleted: list[str] = []  # Handed over to the deferred deleter
        self.postponed: list[str] = []  # Not deleted yet: LXD unreachable
        self.enterContext(
            mock.patch(
                "uds.core.services.generics.dynamic.service.DeferredDeletionWorker.add",
                side_effect=self._deferred_add,
            )
        )

    def _deferred_add(self, service: typing.Any, vmid: str, execute_later: bool = False) -> None:
        self.assertIs(service, self.service)
        self.assertFalse(execute_later)
        self.deleted.append(vmid)
        if vmid not in self.postponed:
            self.postponed.append(vmid)
        self.flush_deleter()

    def flush_deleter(self) -> None:
        """
        What DeferredDeletionWorker does, synchronously: delete, confirm, notify.
        """
        for vmid in list(self.postponed):
            for _ in range(8):
                try:
                    self.service.execute_delete(vmid)
                    if self.service.is_deleted(vmid):
                        break
                except lxd_exceptions.LXDNotFoundError:
                    break
                except lxd_exceptions.LXDBusyError:
                    self.fake.complete_all()
                except exceptions.services.generics.RetryableError:
                    return  # Unreachable: retried later
            else:
                self.fail(f"{vmid} not deleted")
            self.postponed.remove(vmid)
            self.service.notify_deleted(vmid)

    def _clones(self) -> list[str]:
        instances = self.fake.instances.items()
        return [n for n, i in instances if i.description == client.CLONE_DESCRIPTION]

    def _userservice(self, name: str = "") -> deployment.LXDUserService:
        userservice = fixtures.create_userservice(self.service)
        if name:
            userservice._name = name
            userservice.get_unique_id()
        return userservice


class TestLXDUserServiceCancel(InlineDeleterTestCase):
    """
    Cancellation (and destroy) in every phase leaves neither a user service nor an instance of
    its own, and never touches another's.
    """

    def _cancel_after(self, checks: int) -> deployment.LXDUserService:
        userservice = self._userservice()
        self.fake.polls = 4
        state = userservice.deploy_for_user(mock.MagicMock())
        for _ in range(checks):
            if state != TaskState.RUNNING:
                break
            state = userservice.check_state()
        state = userservice.cancel()
        state = _run(userservice, state)
        self.assertEqual(state, TaskState.FINISHED, userservice._error_debug_info)
        return userservice

    def test_cancel_in_every_phase_leaves_no_instance(self) -> None:
        for checks in range(14):
            with self.subTest(checks=checks):
                userservice = self._cancel_after(checks)
                self.fake.complete_all()
                self.assertEqual(
                    self._clones(), [], f"left after cancel at check {checks}: {userservice._queue}"
                )

    def test_cancel_waits_for_the_creation_operation(self) -> None:
        userservice = self._userservice()
        self.fake.polls = 10
        userservice.deploy_for_user(mock.MagicMock())
        userservice.check_state()  # INITIALIZE done, CREATE submitted
        self.assertEqual(userservice._current_op(), Operation.CREATE)
        self.assertNotEqual(userservice._operation, "")
        self.assertEqual(userservice.cancel(), TaskState.RUNNING)
        self.assertEqual(self.deleted, [])  # Not before LXD finished creating
        self.assertEqual(_run(userservice, TaskState.RUNNING), TaskState.FINISHED)
        name = userservice.get_vmname()
        self.assertEqual(self.deleted, [name])
        self.assertNotIn(name, self.fake.instances)

    def test_cancel_after_a_lost_answer_waits_for_lxd(self) -> None:
        """
        No operation is followed, but LXD still creates the instance: the cancellation waits for it,
        then removes it.
        """
        userservice = self._userservice("vdi012")
        self.fake.polls = 3
        userservice._set_queue([Operation.CREATE, Operation.FINISH])
        userservice.op_create()
        userservice._operation = ""  # The answer was lost
        self.assertEqual(userservice.cancel(), TaskState.RUNNING)
        self.assertEqual(_run(userservice, TaskState.RUNNING), TaskState.FINISHED)
        self.assertEqual(self.deleted, ["uds-vdi012"])
        self.assertNotIn("uds-vdi012", self.fake.instances)

    def test_destroy_twice_is_harmless(self) -> None:
        userservice = self._userservice()
        _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
        name = userservice._vmid
        self.assertEqual(_run(userservice, userservice.destroy()), TaskState.FINISHED)
        self.assertEqual(_run(userservice, userservice.destroy()), TaskState.FINISHED)
        self.assertNotIn(name, self.fake.instances)
        self.assertEqual(self.deleted, [name])

    def test_destroy_of_an_instance_deleted_outside_uds(self) -> None:
        userservice = self._userservice()
        _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
        name = userservice._vmid
        del self.fake.instances[name]  # lxc delete by an operator
        with self.assertLogs("uds.services.LXD.deployment", level="INFO") as logs:
            self.assertEqual(_run(userservice, userservice.destroy()), TaskState.FINISHED)
        self.assertIn("does not exist", "\n".join(logs.output))
        self.assertEqual(self.deleted, [])

    def test_transient_error_on_the_owner_check_does_not_end_the_removal(self) -> None:
        """
        The clone was verified at creation: it is handed to the deferred deleter (which checks the
        owner tag again) instead of the core's executor path ending the removal.
        """
        userservice = self._userservice()
        _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
        name = userservice._vmid
        real_get_instance = self.fake.get_instance
        calls: list[str] = []

        def get_instance(vmid: str) -> fixtures.lxd_types.Instance:
            calls.append(vmid)
            if len(calls) == 1:  # The validator's check only
                raise lxd_exceptions.LXDConnectionError("unreachable")
            return real_get_instance(vmid)

        self.enterContext(mock.patch.object(self.api, "get_instance", side_effect=get_instance))
        state = userservice.destroy()
        self.assertEqual(state, TaskState.RUNNING)
        self.assertEqual(userservice._vmid, name)
        state = _run(userservice, state)
        self.assertEqual(state, TaskState.FINISHED, userservice._error_debug_info)
        self.assertEqual(self.deleted, [name])
        self.assertNotIn(name, self.fake.instances)

    def test_a_cancelled_creation_unverifiable_past_the_max_checks_names_its_instance(self) -> None:
        """
        B27: LXD unreachable for all the state checks: nothing unverified is handed to the
        deleter; the user service fails naming the instance that may be left in LXD.
        """
        self.enterContext(mock.patch.object(deployment.LXDUserService, "max_state_checks", 3))
        userservice = self._userservice("vdi014")
        userservice.op_create()
        self.fake.complete_all()
        userservice._set_queue([Operation.FINISH])
        self.fake.down = True
        self.assertEqual(_run(userservice, userservice.destroy()), TaskState.ERROR)
        self.assertEqual(
            userservice.error_reason(),
            "Could not verify uds-vdi014 (Cannot reach LXD at https://lxd.example.com:8443): "
            f"uds-vdi014 may be left in LXD; remove it if it carries MAC {userservice._mac} and "
            f"user.uds.service={self.service.get_uuid()}",
        )
        self.assertEqual(self.deleted, [])
        self.assertEqual(userservice._vmid, "")

    def test_a_reused_name_is_never_deleted_for_a_cancelled_creation(self) -> None:
        """
        B27: A's creation is cancelled while LXD is down (it never went through); meanwhile its
        name is taken by B of the same service (same tag, another MAC). Once LXD answers, A finds
        an instance that is not its own: B's clone is never deleted.
        """
        first = self._userservice("vdi015")
        first._set_queue([Operation.FINISH])
        self.fake.down = True
        state = first.destroy()
        for _ in range(3):
            self.assertEqual(first.check_state(), TaskState.RUNNING)
        self.fake.down = False
        second = self._userservice("vdi015")
        self.assertNotEqual(second._mac, first._mac)
        state = _run(second, second.deploy_for_user(mock.MagicMock()))
        self.assertEqual(state, TaskState.FINISHED, second._error_debug_info)
        self.assertEqual(_run(first, TaskState.RUNNING), TaskState.FINISHED)
        self.flush_deleter()
        self.assertEqual(self.deleted, [])
        self.assertTrue(self.fake.instances["uds-vdi015"].status.is_running())

    def test_destroy_validator_error_is_an_error(self) -> None:
        """
        A non-transient error reaches the core: error() still removes the clone verified at
        creation.
        """
        userservice = self._userservice()
        _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
        name = userservice._vmid
        real_get_instance = self.fake.get_instance
        calls: list[str] = []

        def get_instance(vmid: str) -> fixtures.lxd_types.Instance:
            calls.append(vmid)
            if len(calls) == 1:  # The validator's check only
                raise lxd_exceptions.LXDError("Internal error", 500)
            return real_get_instance(vmid)

        self.enterContext(mock.patch.object(self.api, "get_instance", side_effect=get_instance))
        self.assertEqual(userservice.destroy(), TaskState.ERROR)
        self.assertIn("Internal error", userservice.error_reason())
        self.assertNotIn(name, self.fake.instances)

    def test_destroy_finds_the_clone_of_a_cancelled_creation(self) -> None:
        """
        _vmid is set only once the creation is verified: the clone of a creation cancelled before
        that is found by its generated name (and verified).
        """
        userservice = self._userservice("vdi010")
        userservice.op_create()
        self.fake.complete_all()
        self.assertEqual(userservice._vmid, "")
        userservice._set_queue([Operation.FINISH])
        self.assertEqual(_run(userservice, userservice.destroy()), TaskState.FINISHED)
        self.assertNotIn("uds-vdi010", self.fake.instances)

    def test_destroy_before_initialization_calls_nothing(self) -> None:
        userservice = self._userservice()
        userservice._set_queue([Operation.FINISH])
        self.assertEqual(_run(userservice, userservice.destroy()), TaskState.FINISHED)
        self.assertEqual(self.api.mock_calls, [])

    def test_destroy_does_not_take_an_instance_with_another_mac(self) -> None:
        userservice = self._userservice("fixed")
        self.fake.instances["uds-fixed"] = fixtures._instance(
            "uds-fixed", Status.STOPPED, "", "00:16:3e:00:00:01", owner=self.service.get_uuid()
        )
        userservice._set_queue([Operation.FINISH])
        self.assertEqual(_run(userservice, userservice.destroy()), TaskState.FINISHED)
        self.assertIn("uds-fixed", self.fake.instances)
        self.assertEqual(self.deleted, [])

    def test_destroy_of_a_cancelled_creation_waits_for_an_unreachable_server(self) -> None:
        """
        The clone of a cancelled creation is verified by the validator's checker: LXD
        unreachable means "check again", never "removed", and nothing is handed over meanwhile.
        """
        userservice = self._userservice("vdi011")
        userservice.op_create()
        self.fake.complete_all()
        userservice._set_queue([Operation.FINISH])
        self.fake.down = True
        state = userservice.destroy()
        self.assertEqual(state, TaskState.RUNNING)
        for _ in range(3):
            self.assertEqual(userservice.check_state(), TaskState.RUNNING)
            self.assertEqual(userservice._current_op(), Operation.DESTROY_VALIDATOR)
        self.assertEqual(self.deleted, [])
        self.fake.down = False
        state = _run(userservice, state)
        self.assertEqual(state, TaskState.FINISHED, userservice._error_debug_info)
        self.assertEqual(self.deleted, ["uds-vdi011"])
        self.assertNotIn("uds-vdi011", self.fake.instances)

    def test_destroy_never_removes_another_instance_holding_the_name(self) -> None:
        """
        Our clone was deleted outside UDS and another broker's instance (with our MAC) took its
        name: it survives the destroy.
        """
        userservice = self._userservice("vdi034")
        userservice._vmid = "uds-vdi034"
        self.fake.instances["uds-vdi034"] = fixtures._instance(
            "uds-vdi034",
            Status.RUNNING,
            client.CLONE_DESCRIPTION,
            userservice.get_unique_id(),
            owner=OTHER_SERVICE,
        )
        userservice._set_queue([Operation.FINISH])
        with self.assertLogs("uds.services.LXD.deployment", level="WARNING"):
            self.assertEqual(_run(userservice, userservice.destroy()), TaskState.FINISHED)
        self.assertTrue(self.fake.instances["uds-vdi034"].status.is_running())
        self.assertEqual(self.deleted, [])


class TestLXDUserServiceOutages(InlineDeleterTestCase):
    """
    B23: an LXD outage injected at each LXD call in turn (one call, then three in a row), through
    the real check_state(): never a FINISHED with operations still queued (_run), and the right
    end once LXD answers again.
    """

    def _fresh(self, **values: typing.Any) -> fixtures.Outage:
        self.provider, self.fake, self.api = fixtures.patched_setup()
        self.service = fixtures.create_service(self.provider, **values)
        self.postponed.clear()
        self.deleted.clear()
        return fixtures.Outage(self.api)

    def _sweep(
        self,
        flow: collections.abc.Callable[[fixtures.Outage, int, int], None],
        **values: typing.Any,
    ) -> None:
        fixtures.sweep_outages(self, lambda: self._fresh(**values), flow)

    def _deploy(self, outage: fixtures.Outage, call: int, length: int) -> deployment.LXDUserService:
        userservice = self._userservice()
        outage.at(call, length)
        state = _run(userservice, userservice.deploy_for_user(mock.MagicMock()))
        self.assertEqual(state, TaskState.FINISHED, userservice._error_debug_info)
        self.assertEqual(self._clones(), [userservice._vmid])
        self.assertTrue(self.fake.instances[userservice._vmid].status.is_running())
        return userservice

    def test_create_and_start(self) -> None:
        def flow(outage: fixtures.Outage, call: int, length: int) -> None:
            self._deploy(outage, call, length)

        self._sweep(flow)

    def _destroy(self, outage: fixtures.Outage, call: int, length: int) -> None:
        userservice = self._deploy(outage, 0, 0)
        self.fake.complete_all()
        outage.at(call, length)
        state = userservice.destroy()
        soft = self.service.try_soft_shutdown.as_bool()
        self.assertEqual(Operation.SHUTDOWN in userservice._queue, soft)
        state = _run(userservice, state, between=self.flush_deleter)
        self.assertEqual(state, TaskState.FINISHED, userservice._error_debug_info)
        self.flush_deleter()
        self.assertEqual(self._clones(), [])
        self.assertEqual(self.postponed, [])

    def test_destroy(self) -> None:
        self._sweep(self._destroy)

    def test_destroy_with_soft_shutdown(self) -> None:
        self._sweep(self._destroy, try_soft_shutdown=True)
