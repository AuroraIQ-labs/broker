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

import collections.abc
import typing
from unittest import mock

from tests.utils.helpers import limited_iterator
from tests.utils.test import UDSTransactionTestCase
from uds.core import types
from uds.services.LXD import publication
from uds.services.LXD.lxd import client
from uds.services.LXD.lxd import exceptions as lxd_exceptions
from uds.services.LXD.lxd import types as lxd_types

from . import fixtures

TaskState = types.states.TaskState


def _check_create(pub: publication.LXDPublication, limit: int = 32) -> TaskState:
    """
    Calls op_create_checker until it is not RUNNING.
    """
    state = TaskState.RUNNING
    for _ in limited_iterator(lambda: state == TaskState.RUNNING, limit=limit):
        state = pub.op_create_checker()
    return state


def _run(pub: publication.LXDPublication, state: TaskState, limit: int = 32) -> TaskState:
    """
    Calls check_state() while RUNNING, as the core does. A FINISHED with operations still queued
    (the core's executor path after a RetryableError, a RETRY queued) would be taken as the end of
    the operation: it fails the test.
    """
    end = (types.services.Operation.FINISH, types.services.Operation.ERROR)

    def checked(result: TaskState) -> TaskState:
        if result == TaskState.FINISHED and pub._current_op() not in end:
            raise AssertionError(f"FINISHED returned with {pub._queue} still queued")
        return result

    state = checked(state)
    for _ in limited_iterator(lambda: state == TaskState.RUNNING, limit=limit):
        state = checked(pub.check_state())
    return state


class TestLXDPublication(UDSTransactionTestCase):
    """
    Publication of the template as an LXD image tagged with the publication's UUID, and its
    removal: failures first.
    """

    @typing.override
    def setUp(self) -> None:
        super().setUp()
        self.provider, self.fake, self.api = fixtures.patched_setup()
        self.service = fixtures.create_service(self.provider)

    def _other_images(self, pub: publication.LXDPublication) -> None:
        """
        Images with this publication's description: another broker's (same pool name and revision)
        and an untagged one.
        """
        description = f"UDS publication {pub._name}"
        self.fake.images["a" * 64] = {"description": description, client.IMAGE_OWNER_KEY: "other"}
        self.fake.images["b" * 64] = {"description": description}

    def test_an_image_of_another_publication_is_never_adopted(self) -> None:
        pub = fixtures.create_publication(self.service)
        self._other_images(pub)
        # As after a submission that did not go through: the checker looks for our image only
        self.assertEqual(pub.op_create_checker(), TaskState.RUNNING)
        self.api.publish_image.assert_called_once()
        self.assertEqual(_check_create(pub), TaskState.FINISHED)
        self.assertNotIn(pub.get_template_id(), ("a" * 64, "b" * 64))
        self.assertEqual(self.api.publish_image.call_count, 1)
        self.assertEqual(len(self.fake.images), 3)

    def test_an_image_of_another_publication_is_never_deleted(self) -> None:
        pub = fixtures.create_publication(self.service)
        self._other_images(pub)
        for fingerprint in ("a" * 64, "b" * 64):
            with self.subTest(fingerprint=fingerprint[0]):
                pub._vmid = fingerprint
                pub._set_queue([types.services.Operation.FINISH])
                with self.assertLogs("uds.services.LXD.service", level="WARNING"):
                    self.assertEqual(_run(pub, pub.destroy()), TaskState.FINISHED)
                self.assertEqual(pub._vmid, "")
        self.assertEqual(len(self.fake.images), 2)
        self.api.delete_image.assert_not_called()

    def test_running_template_is_refused(self) -> None:
        self.fake.instances["tpl-ubuntu"].status = lxd_types.InstanceStatus.RUNNING
        pub = fixtures.create_publication(self.service)
        self.assertEqual(_run(pub, pub.publish()), TaskState.ERROR)
        self.assertIn("must be stopped", pub.error_reason())

    def test_failed_publication(self) -> None:
        pub = fixtures.create_publication(self.service)
        with mock.patch.object(
            self.fake,
            "get_operation",
            return_value=lxd_types.Operation(
                status=lxd_types.OperationStatus.FAILURE,
                err="disk full",
            ),
        ):
            self.assertEqual(_run(pub, pub.publish()), TaskState.ERROR)
        self.assertIn("disk full", pub.error_reason())

    def test_quota_refusal_is_an_error(self) -> None:
        pub = fixtures.create_publication(self.service)
        refusal = lxd_exceptions.LXDQuotaError(fixtures.QUOTA_MESSAGE, 403)
        with mock.patch.object(self.api, "publish_image", side_effect=refusal):
            self.assertEqual(_run(pub, pub.publish()), TaskState.ERROR)
        self.assertIn("limits.disk", pub.error_reason())

    def test_lost_operation_finds_the_image(self) -> None:
        pub = fixtures.create_publication(self.service)
        self.fake.polls = 5
        pub.publish()
        while not pub._operation:
            pub.check_state()
        self.fake.forget_operations()  # LXD restarted after finishing the image
        self.assertEqual(_run(pub, TaskState.RUNNING), TaskState.FINISHED)
        self.assertIn(pub.get_template_id(), self.fake.images)
        self.assertEqual(self.api.publish_image.call_count, 1)

    def test_lost_operation_without_image_is_an_error(self) -> None:
        pub = fixtures.create_publication(self.service)
        self.fake.polls = 5
        state = pub.publish()
        while not pub._operation:
            state = pub.check_state()
        self.assertEqual(state, TaskState.RUNNING)
        self.fake.operations.clear()  # Lost, and its effect too
        self.fake._pending.clear()
        self.assertEqual(_run(pub, TaskState.RUNNING), TaskState.ERROR)
        self.assertIn("cannot be found", pub.error_reason())

    def test_unreachable_server_is_retried_not_finished(self) -> None:
        """
        A transient error must not report the publication as done (it would have no image).
        """
        pub = fixtures.create_publication(self.service)
        self.fake.down = True
        state = pub.publish()
        self.assertEqual(state, TaskState.RUNNING)
        self.assertEqual(pub.check_state(), TaskState.RUNNING)
        self.fake.down = False
        self.assertEqual(_run(pub, pub.check_state()), TaskState.FINISHED, pub._error_debug_info)
        self.assertIn(pub.get_template_id(), self.fake.images)

    def test_retry_adopts_our_image_of_a_lost_answer(self) -> None:
        """
        The publish request reached LXD but its answer was lost: no second image is published.
        """
        pub = fixtures.create_publication(self.service)
        state = pub.publish()
        while not pub._operation:
            state = pub.check_state()
        self.fake.complete_all()
        pub._operation = ""  # As if the answer had never arrived
        self.assertEqual(_run(pub, state), TaskState.FINISHED)
        self.assertEqual(self.api.publish_image.call_count, 1)
        self.assertEqual(len(self.fake.images), 1)

    def test_lost_answer_waits_for_a_running_operation_on_the_template(self) -> None:
        """
        A running operation on the template may be another publication's: never adopted. The
        checker waits for it, then finds our image by its tag (our lost publish) or publishes.
        """
        pub = fixtures.create_publication(self.service)
        self.fake.polls = 5
        state = pub.publish()
        while not pub._operation:
            state = pub.check_state()
        pub._operation = ""  # Our publish runs, its answer was lost
        self.assertEqual(_run(pub, state), TaskState.FINISHED)
        self.assertEqual(self.api.publish_image.call_count, 1)
        # Another operation on the template, ended without an image of ours: published then
        other = fixtures.create_publication(self.service)
        other._name = "UDS-Pub-pool-v2"
        operation = lxd_types.Operation(id="op-other", instances=[self.service.base_machine.value])
        with mock.patch.object(self.api, "running_operations_on", return_value=[operation]):
            self.assertEqual(other.op_create_checker(), TaskState.RUNNING)
        self.assertEqual(self.api.publish_image.call_count, 1)
        self.assertEqual(_check_create(other), TaskState.FINISHED)
        self.assertEqual(self.api.publish_image.call_count, 2)
        self.assertNotEqual(other.get_template_id(), pub.get_template_id())

    def test_publish_and_destroy(self) -> None:
        pub = fixtures.create_publication(self.service)
        self.fake.polls = 3
        self.assertEqual(_run(pub, pub.publish()), TaskState.FINISHED, pub._error_debug_info)
        fingerprint = pub.get_template_id()
        self.assertEqual(len(fingerprint), 64)
        description = f"UDS publication {pub._name}"
        self.assertEqual(
            self.fake.images[fingerprint],
            {"description": description, client.IMAGE_OWNER_KEY: pub.get_uuid()},
        )
        self.api.publish_image.assert_called_once_with("tpl-ubuntu", description, pub.get_uuid())
        self.assertEqual(_run(pub, pub.destroy()), TaskState.FINISHED, pub._error_debug_info)
        self.assertEqual(self.fake.images, {})
        self.assertIn("tpl-ubuntu", self.fake.instances)  # The template is never touched

    def test_destroy_of_a_missing_image(self) -> None:
        pub = fixtures.create_publication(self.service)
        _run(pub, pub.publish())
        self.fake.images.clear()
        self.assertEqual(_run(pub, pub.destroy()), TaskState.FINISHED)

    def test_destroy_while_unreachable_is_retried(self) -> None:
        pub = fixtures.create_publication(self.service)
        _run(pub, pub.publish())
        self.fake.down = True
        # DESTROY_VALIDATOR (no LXD call), then DELETE
        self.assertEqual(pub.destroy(), TaskState.RUNNING)
        state = pub.check_state()
        for _ in range(3):  # Left to the checker: never "removed"
            self.assertEqual(state, TaskState.RUNNING)
            self.assertEqual(pub._current_op(), types.services.Operation.DELETE)
            state = pub.check_state()
        self.assertNotEqual(self.fake.images, {})
        self.fake.down = False
        self.assertEqual(_run(pub, state), TaskState.FINISHED)
        self.assertEqual(self.fake.images, {})

    def test_publication_without_uuid_is_never_published(self) -> None:
        pub = fixtures.create_publication(self.service)
        self.enterContext(mock.patch.object(pub, "get_uuid", return_value=""))
        self.assertEqual(_run(pub, pub.publish()), TaskState.ERROR)
        self.assertIn("has no UUID", pub.error_reason())
        self.api.publish_image.assert_not_called()

    def test_image_gone_while_deleting(self) -> None:
        pub = fixtures.create_publication(self.service)
        _run(pub, pub.publish())
        with mock.patch.object(
            self.fake, "delete_image", side_effect=lxd_exceptions.LXDNotFoundError("gone", 404)
        ):
            pub.op_delete()
        self.fake.images.clear()
        self.assertEqual(pub.op_delete_checker(), TaskState.FINISHED)

    def test_destroy_waits_for_the_image_deletion(self) -> None:
        pub = fixtures.create_publication(self.service)
        _run(pub, pub.publish())
        running = lxd_types.Operation(id="op-del", status=lxd_types.OperationStatus.RUNNING)
        with mock.patch.object(self.fake, "delete_image", return_value=running):
            pub.op_delete()
        self.assertEqual(pub.op_delete_checker(), TaskState.RUNNING)  # Still there
        self.fake.images.clear()
        self.assertEqual(pub.op_delete_checker(), TaskState.FINISHED)

    def test_destroy_of_an_unpublished_publication(self) -> None:
        pub = fixtures.create_publication(self.service)
        pub._vmid = ""
        pub.op_delete()
        self.assertEqual(pub.op_delete_checker(), TaskState.FINISHED)
        self.api.delete_image.assert_not_called()
        self.api.image_exists.assert_not_called()

    def test_error_after_publishing_removes_the_image(self) -> None:
        pub = fixtures.create_publication(self.service)
        _run(pub, pub.publish())
        fingerprint = pub.get_template_id()
        self.assertEqual(pub._error("max checks reached"), TaskState.ERROR)
        self.assertNotIn(fingerprint, self.fake.images)


class TestLXDPublicationOutages(UDSTransactionTestCase):
    """
    B23: an LXD outage injected at each LXD call in turn (one call, then three in a row), through
    the real check_state(): never a FINISHED with operations still queued (_run), and the right
    end once LXD answers again.
    """

    @typing.override
    def setUp(self) -> None:
        super().setUp()
        self._fresh()

    def _fresh(self) -> fixtures.Outage:
        self.provider, self.fake, self.api = fixtures.patched_setup()
        self.service = fixtures.create_service(self.provider)
        return fixtures.Outage(self.api)

    def _sweep(self, flow: collections.abc.Callable[[fixtures.Outage, int, int], None]) -> None:
        fixtures.sweep_outages(self, self._fresh, flow)

    def _publish(
        self,
        outage: fixtures.Outage,
        call: int,
        length: int,
    ) -> publication.LXDPublication:
        pub = fixtures.create_publication(self.service)
        outage.at(call, length)
        self.assertEqual(_run(pub, pub.publish()), TaskState.FINISHED, pub._queue)
        self.assertEqual(len(self.fake.images), 1)
        self.assertEqual(self.fake.images[pub._vmid][client.IMAGE_OWNER_KEY], pub.get_uuid())
        return pub

    def test_publish(self) -> None:
        def flow(outage: fixtures.Outage, call: int, length: int) -> None:
            self._publish(outage, call, length)

        self._sweep(flow)

    def test_delete(self) -> None:
        def flow(outage: fixtures.Outage, call: int, length: int) -> None:
            pub = self._publish(outage, 0, 0)
            outage.at(call, length)
            self.assertEqual(_run(pub, pub.destroy()), TaskState.FINISHED, pub._queue)
            self.assertEqual(self.fake.images, {})

        self._sweep(flow)
