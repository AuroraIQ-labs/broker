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

import collections.abc
import logging
import typing

from uds.core import exceptions
from uds.core import types
from uds.core.services.generics.fixed.userservice import FixedUserService
from uds.core.util import autoserializable

from .lxd import exceptions as lxd_exceptions
from .lxd import types as lxd_types
from . import submission

# Not imported at runtime, just for type checking
if typing.TYPE_CHECKING:
    from .service_fixed import LXDServiceFixed

logger: logging.Logger = logging.getLogger(__name__)

_T = typing.TypeVar("_T")


class LXDUserServiceFixed(FixedUserService, autoserializable.AutoSerializable):
    """
    A fixed LXD instance assigned to a user. _vmid is the instance name.

    Snapshots ("Use snapshots" on the service): taken on assignment if missing; an assignment
    whose snapshot LXD refuses (or which is not there once taken) fails, so no user gets a
    machine that cannot be restored (a transient error is retried). On release the instance is
    stopped and restored to it BEFORE it is freed (the core frees it in DELETE, ahead of
    SNAPSHOT_RECOVER: another user could otherwise get it mid-restore). A machine is never handed
    out again without its restore, or the next user would get the previous user's disk: from the
    release on it is marked unrestored on the service (LXDServiceFixed.mark_unrestored), and the
    service excludes a marked machine once freed, also when the core's error() frees it (a
    refused stop or restore, LXD unreachable past the state checks). An ERROR naming the machine
    and the manual action goes to the user service's and the service's logs. Only a machine
    with no snapshot to restore (removed outside UDS since, or snapshots enabled after its
    assignment) is freed unrestored, with a WARNING.

    LXD refuses to restore a running container to a restricted certificate, hence the stop; the
    instance stays stopped and the next assignment starts it (an admin assignment, which has no
    START, leaves the start to the first connection). A machine prepared with its actor
    registered but never initialized keeps the actor's registration token in the snapshot, so
    each new user service of the machine is initialized again (an actor holding its own token
    reports to its first user service only).
    """

    _operation = autoserializable.StringField(default="")  # LXD operation in progress, if any
    _restore = autoserializable.StringField(default="")  # Snapshot to restore once stopped
    _free_pending = autoserializable.BoolField(default=False)  # Release waits for the restore
    _pending = autoserializable.StringField(default="")  # Not submitted yet (submission.py)

    @typing.override
    def service(self) -> "LXDServiceFixed":
        return typing.cast("LXDServiceFixed", super().service())

    def _start(self) -> None:
        api = self.service().provider().api
        if not api.get_state(self._vmid).status.is_running():
            api.start(self._vmid)

    def _stop(self) -> None:
        api = self.service().provider().api
        if not api.get_state(self._vmid).status.is_stopped():
            api.stop(self._vmid, force=False)

    @typing.override
    def op_start(self) -> None:
        self._pending = submission.submit(types.services.Operation.START, self._start)

    @typing.override
    def op_start_checker(self) -> types.states.TaskState:
        if submission.resubmit(self._pending, types.services.Operation.START, self._start):
            self._pending = ""
            return types.states.TaskState.RUNNING
        return super().op_start_checker()

    @typing.override
    def op_stop(self) -> None:  # SHUTDOWN too (the core's op_shutdown is op_stop)
        self._pending = submission.submit(types.services.Operation.STOP, self._stop)

    @typing.override
    def op_stop_checker(self) -> types.states.TaskState:
        if submission.resubmit(self._pending, types.services.Operation.STOP, self._stop):
            self._pending = ""
            return types.states.TaskState.RUNNING
        return super().op_stop_checker()

    def _warn(self, message: str) -> None:
        logger.warning("%s: %s", self._vmid, message)
        self.do_log(types.log.LogLevel.WARNING, message)

    # Snapshot creation (assignment): a refusal fails the assignment
    def create_snapshot(self, snapshot: str) -> None:
        """
        The core's snapshot_creation() hook (SNAPSHOT_CREATE, before START): takes "snapshot"
        unless the instance already has it. A transient error is retried by the checker
        (submission.py); a refusal fails the assignment.
        """
        self._pending = submission.submit(
            types.services.Operation.SNAPSHOT_CREATE,
            lambda: self._take_snapshot(snapshot),
        )

    def _snapshot_error(self, detail: str) -> lxd_exceptions.LXDError:
        snapshot = self.service().SNAPSHOT_NAME
        return lxd_exceptions.LXDError(f"Snapshot {snapshot} of {self._vmid} not taken: {detail}")

    def _take_snapshot(self, snapshot: str) -> None:
        api = self.service().provider().api
        if snapshot in self._lxd(lambda: api.snapshot_names(self._vmid), self._snapshot_error):
            return
        operation = self._lxd(
            lambda: api.create_snapshot(self._vmid, snapshot),
            self._snapshot_error,
        )
        self._operation = operation.id if operation.is_running() else ""
        if operation.status is lxd_types.OperationStatus.FAILURE:  # Answered as already failed
            raise self._snapshot_error(operation.err)

    @typing.override
    def op_snapshot_create_checker(self) -> types.states.TaskState:
        """
        Waits for the snapshot, then verifies it is there (an operation LXD forgot, or one
        followed when the instance changed meanwhile, is only trusted once seen).
        """
        api = self.service().provider().api
        if not self._mac:  # LXD could not answer the core's op_create (LXDServiceFixed.get_mac)
            self._mac = api.get_instance(self._vmid).mac()
        if not self.service().use_snapshots.as_bool():
            return types.states.TaskState.FINISHED
        snapshot = self.service().SNAPSHOT_NAME
        if submission.resubmit(
            self._pending,
            types.services.Operation.SNAPSHOT_CREATE,
            lambda: self._take_snapshot(snapshot),
        ):
            self._pending = ""
            return types.states.TaskState.RUNNING
        if self._operation:
            try:
                followed = self._lxd(
                    lambda: api.get_operation(self._operation),
                    self._snapshot_error,
                )
            except lxd_exceptions.LXDNotFoundError:
                followed = lxd_types.Operation(id=self._operation)  # Forgotten: verified below
            if followed.is_running():
                return types.states.TaskState.RUNNING
            self._operation = ""
            if followed.status is lxd_types.OperationStatus.FAILURE:
                raise self._snapshot_error(followed.err)
        if snapshot not in self._lxd(lambda: api.snapshot_names(self._vmid), self._snapshot_error):
            raise self._snapshot_error("not found once taken")
        return types.states.TaskState.FINISHED

    # Release
    def _restore_error(self, detail: str) -> lxd_exceptions.LXDError:
        snapshot = self.service().SNAPSHOT_NAME
        message = f"{self._vmid} not restored to its snapshot {snapshot}: {detail}"
        return lxd_exceptions.LXDError(message)

    def _track_release(self, operation: lxd_types.Operation, what: str) -> None:
        self._operation = operation.id if operation.is_running() else ""
        if operation.status is lxd_types.OperationStatus.FAILURE:  # Answered as already failed
            raise self._restore_error(f"the {what} failed: {operation.err}")

    def _lxd(
        self,
        request: collections.abc.Callable[[], _T],
        failure: collections.abc.Callable[[str], lxd_exceptions.LXDError] | None = None,
    ) -> _T:
        """
        Runs an LXD request of the release (or, with "failure", of the snapshot creation): a
        refusal fails it with that error; a transient error propagates (the core checks again,
        submission.py), as does "not found".
        """
        try:
            return request()
        except (exceptions.services.generics.RetryableError, lxd_exceptions.LXDNotFoundError):
            raise
        except lxd_exceptions.LXDError as e:
            raise (failure or self._restore_error)(str(e)) from None

    def _begin_restore(self) -> None:
        """
        Submits the restore of the snapshot, or the forced stop it needs first (the disk is about
        to be reverted). With no snapshot (none was ever taken) there is nothing to restore: the
        machine may be freed.
        """
        api = self.service().provider().api
        snapshot = self.service().SNAPSHOT_NAME
        if snapshot not in self._lxd(lambda: api.snapshot_names(self._vmid)):
            self._warn(f"no snapshot {snapshot}: freed without restore")
            self.service().mark_restored(self._vmid)
            return
        self._restore = snapshot
        if self._lxd(lambda: api.get_state(self._vmid)).status.is_stopped():
            self._submit_restore()
        else:
            self._track_release(self._lxd(lambda: api.stop(self._vmid, force=True)), "stop")

    def _submit_restore(self) -> None:
        api = self.service().provider().api
        operation = self._lxd(lambda: api.restore_snapshot(self._vmid, self._restore))
        logger.debug("Restoring %s to its snapshot %s", self._vmid, self._restore)
        self._restore = ""
        self._track_release(operation, "restore")

    def _release_operation_done(self) -> bool:
        """
        False while the tracked stop or restore runs. A failed one fails the release. One that LXD
        no longer knows (expired, or LXD restarted) is taken as done.
        """
        if not self._operation:
            return True
        api = self.service().provider().api
        try:
            operation = self._lxd(lambda: api.get_operation(self._operation))
        except lxd_exceptions.LXDNotFoundError:
            operation = lxd_types.Operation(id=self._operation)
        if operation.is_running():
            return False
        self._operation = ""
        if operation.status is lxd_types.OperationStatus.FAILURE:
            # While a restore waits, the tracked operation is the stop before it
            what = "stop" if self._restore else "restore"
            raise self._restore_error(f"the {what} failed: {operation.err}")
        return True

    @typing.override
    def op_delete(self) -> None:
        """
        Release: with snapshots, stop and restore first; the checker frees the machine. Without
        a machine (an errored user service, whose error() already freed it, destroyed again)
        there is nothing to do in LXD.
        """
        if self._vmid and self.service().use_snapshots.as_bool():
            self.service().mark_unrestored(self._vmid)
            self._free_pending = True
            self._pending = submission.submit(types.services.Operation.DELETE, self._begin_restore)
            return
        super().op_delete()

    @typing.override
    def op_deleted_checker(self) -> types.states.TaskState:
        if not self._free_pending:
            return types.states.TaskState.FINISHED
        if submission.resubmit(self._pending, types.services.Operation.DELETE, self._begin_restore):
            self._pending = ""
            return types.states.TaskState.RUNNING
        if not self._release_operation_done():
            return types.states.TaskState.RUNNING
        if self._restore:  # Stopped: restore now
            self._submit_restore()
            return types.states.TaskState.RUNNING
        self._free_pending = False
        self.service().mark_restored(self._vmid)
        self.service().remove_and_free(self._vmid)
        return types.states.TaskState.FINISHED

    def recover_snapshot(self, snapshot: str) -> None:
        """
        The core's snapshot_recovery() hook. In the release queue (SNAPSHOT_RECOVER) the restore
        was already done before freeing (op_delete). From error(), outside the queue: a machine
        whose release could not restore it is excluded (LXDServiceFixed.remove_and_free): the
        manual action is logged. Otherwise (an error while assigning) the
        machine was freed: a stopped instance is restored (not followed); a running one is not
        stopped under a possible new user, only reported.
        """
        if self._current_op() == types.services.Operation.SNAPSHOT_RECOVER:
            return
        if self.service().is_unrestored(self._vmid):
            self.do_log(types.log.LogLevel.ERROR, self.service().unrestored_message(self._vmid))
            return
        api = self.service().provider().api
        try:
            if snapshot not in api.snapshot_names(self._vmid):
                return
            if api.get_state(self._vmid).status.is_stopped():
                api.restore_snapshot(self._vmid, snapshot)
                logger.debug("Restoring %s to its snapshot %s after an error", self._vmid, snapshot)
            else:
                self._warn(f"running after an error: not restored to {snapshot}")
        except lxd_exceptions.LXDError as e:
            self._warn(f"could not restore the snapshot {snapshot} after an error: {e}")
