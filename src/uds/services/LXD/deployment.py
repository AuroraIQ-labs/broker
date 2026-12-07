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

import logging
import typing

from django.utils.translation import gettext

from uds.core import exceptions
from uds.core import types
from uds.core.services.generics.dynamic.userservice import DynamicUserService
from uds.core.util import autoserializable

from .lxd import client
from .lxd import exceptions as lxd_exceptions
from .lxd import types as lxd_types
from . import submission

# Not imported at runtime, just for type checking
if typing.TYPE_CHECKING:
    from .publication import LXDPublication
    from .service import LXDService

logger: logging.Logger = logging.getLogger(__name__)


class LXDUserService(DynamicUserService, autoserializable.AutoSerializable):
    """
    One desktop: an LXD instance created from the publication's image.

    LXD operations run in the background on the server: executors submit them and store the
    operation id, checkers poll it. Nothing blocks a broker worker while LXD unpacks an image, and
    the operation survives a broker restart (the id is serialized with the user service).

    The instance is created as get_vmname(); _vmid is set only once the creation checker has
    verified that the instance under that name is this user service's clone (owns()).
    """

    _operation = autoserializable.StringField(default="")  # LXD operation in progress, if any
    _pending = autoserializable.StringField(default="")  # Not submitted yet (submission.py)
    # Checks of a cancelled creation's clone: fires one check before the core's own counter, so
    # that the provider's error, naming the instance, wins over the core's generic "Max checks"
    _verify_checks = autoserializable.IntegerField(default=0)

    @typing.override
    def service(self) -> "LXDService":
        return typing.cast("LXDService", super().service())

    @typing.override
    def publication(self) -> "LXDPublication":
        pub = super().publication()
        if pub is None:
            raise exceptions.services.generics.NotFoundError("No publication for this element!")
        return typing.cast("LXDPublication", pub)

    def track_operation(self, operation: lxd_types.Operation) -> None:
        """
        Remembers a background operation, polled by the current checker.
        """
        self._operation = operation.id if operation.is_running() else ""

    def _finished_operation(self) -> lxd_types.Operation | None:
        """
        None while no operation is tracked or the tracked one is still running (check
        self._operation), else the finished operation. An operation LXD no longer knows (LXD
        restarted, or expired) is reported as finished with an unknown status.
        """
        if not self._operation:
            return None
        try:
            operation = self.service().provider().api.get_operation(self._operation)
        except lxd_exceptions.LXDNotFoundError:
            operation = lxd_types.Operation(id=self._operation)
        if operation.is_running():
            return None
        self._operation = ""
        return operation

    def owns(self, instance: lxd_types.Instance) -> bool:
        """
        True if "instance" is this user service's clone: it carries our pinned MAC and this
        service's owner tag (CLONE_OWNER_KEY). An instance that merely has our name or our MAC
        (another broker's, a hand-made one) is not ours.
        """
        mac = self._mac.lower()  # Not get_unique_id(): it would allocate a MAC when there is none
        if not mac or mac not in instance.macs():
            return False
        return instance.config.get(client.CLONE_OWNER_KEY) == self.service().get_uuid()

    def may_delete(self, vmid: str) -> bool:
        """
        Guard of LXDService.delete(), through which the core removes instances, its error()
        included. True for another name (a duplicate found by find_duplicates, which only returns
        this service's clones) or for our clone, verified again now: it may have been deleted
        outside UDS and its name taken by another instance since. If LXD cannot answer, the
        verification made when _vmid was set decides (_vmid is only ever a verified clone).
        """
        if vmid != self._vmid:
            return True
        try:
            instance = self.service().provider().api.get_instance(vmid)
        except lxd_exceptions.LXDNotFoundError:
            logger.info("Instance %s does not exist, nothing to delete", vmid)
            return False
        except lxd_exceptions.LXDError as e:
            logger.warning(
                "Cannot check instance %s (verified at creation), deleting it: %s",
                vmid,
                e,
            )
            return True
        if not self.owns(instance):
            logger.warning("Instance %s is not this user service's clone: not deleted", vmid)
            return False
        return True

    def _quota_error(self, message: str) -> lxd_exceptions.LXDQuotaError:
        """
        The error of a creation refused by the project limits, naming the limit when LXD does.
        """
        limit, project = client.quota_details(message)
        project = project or self.service().provider().lxd_project.value.strip()
        if limit:
            text = gettext(
                "The LXD project quota does not allow a new instance: "
                "{limit} reached in project {project} ({message})"
            ).format(limit=limit, project=project, message=message)
        else:
            text = gettext(
                "The LXD quota of project {project} does not allow a new instance ({message})"
            ).format(project=project, message=message)
        return lxd_exceptions.LXDQuotaError(text)

    def _name_taken_error(
        self,
        name: str,
        message: str = "",
    ) -> lxd_exceptions.LXDAlreadyExistsError:
        if message:
            text = gettext(
                "LXD instance {name} already exists, not this user service's clone ({message})",
            ).format(name=name, message=message)
        else:
            text = gettext(
                "LXD instance {name} already exists and is not this user service's clone",
            ).format(name=name)
        return lxd_exceptions.LXDAlreadyExistsError(text, 409)

    def _submit_creation(self) -> None:
        """
        Submits the creation of the instance get_vmname(). A quota refusal fails the creation.
        """
        name = self.get_vmname()
        try:
            operation = self.service().create_instance(
                name, self.publication().get_template_id(), self.get_unique_id()
            )
        except lxd_exceptions.LXDQuotaError as e:
            raise self._quota_error(str(e)) from None
        self.track_operation(operation)
        logger.debug("LXD creation of %s submitted (operation %s)", name, self._operation or "sync")

    @typing.override
    def op_create(self) -> None:
        """
        Submits the creation. A transient error is left to op_create_checker, which submits again.
        """
        self._operation = ""
        try:
            self._submit_creation()
        except lxd_exceptions.LXDAlreadyExistsError as e:
            raise self._name_taken_error(self.get_vmname(), str(e)) from None
        except exceptions.services.generics.RetryableError as e:
            # Not raised (see submission.py): the checker finds no instance and submits again
            logger.debug(
                "LXD creation of %s not submitted (%s), resubmitted by the checker",
                self._name,
                e,
            )

    def _destroy_pending(self) -> bool:
        """
        True if destroy() or cancel() queued the removal behind the current operation.
        """
        return types.services.Operation.DESTROY_VALIDATOR in self._queue

    def _creation_failed(self, name: str, message: str) -> typing.NoReturn:
        """
        A failed creation operation is an error of the user service. What it left in LXD, if it is
        our clone, becomes _vmid: the core's error() removes it (or keeps it, "keep on error").
        """
        if client.is_quota_message(message):
            raise self._quota_error(message)
        try:
            if self.owns(self.service().provider().api.get_instance(name)):
                self._vmid = name
        except lxd_exceptions.LXDNotFoundError:
            pass
        reason = message or "failed"
        raise lxd_exceptions.LXDError(f"LXD could not create the instance {name}: {reason}")

    @typing.override
    def op_create_checker(self) -> types.states.TaskState:
        operation = self._finished_operation()
        if self._operation:
            return types.states.TaskState.RUNNING
        api = self.service().provider().api
        name = self.get_vmname()
        unconfirmed = operation is None or not operation.is_success()
        if self._destroy_pending():
            if unconfirmed and api.running_operations_on(name):
                return types.states.TaskState.RUNNING  # LXD may still create it: wait
            # Cancelled: the destroy validator removes whatever the creation left
            return types.states.TaskState.FINISHED
        if operation is not None and operation.status is lxd_types.OperationStatus.FAILURE:
            # Whatever else runs on the name: LXD said this creation failed
            self._creation_failed(name, operation.err)
        if unconfirmed and api.running_operations_on(name):
            # No operation followed (the answer to the submission was lost, or LXD forgot it) but
            # LXD still works on the instance: not created yet
            return types.states.TaskState.RUNNING
        try:
            instance = api.get_instance(name)
        except lxd_exceptions.LXDNotFoundError:
            # The submission did not go through (transient error) or LXD lost it: submit again
            try:
                self._submit_creation()
            except lxd_exceptions.LXDAlreadyExistsError:
                pass  # Created meanwhile: verified on the next check
            return types.states.TaskState.RUNNING
        if not self.owns(instance):
            raise self._name_taken_error(name)
        self._vmid = name
        return types.states.TaskState.FINISHED

    @typing.override
    def op_create_completed(self) -> None:
        """
        Nothing to ask LXD: the MAC was pinned at INITIALIZE (the core would read it from LXD
        only if it were missing).
        """

    # START, STOP and SHUTDOWN (SUSPEND is a SHUTDOWN): the core's executors, through
    # submission.submit(); their checkers submit again what could not be submitted
    @typing.override
    def op_start(self) -> None:
        self._pending = submission.submit(types.services.Operation.START, super().op_start)

    @typing.override
    def op_stop(self) -> None:
        self._pending = submission.submit(types.services.Operation.STOP, super().op_stop)

    @typing.override
    def op_shutdown(self) -> None:
        self._pending = submission.submit(types.services.Operation.SHUTDOWN, super().op_shutdown)

    @typing.override
    def op_stop_checker(self) -> types.states.TaskState:
        if submission.resubmit(self._pending, types.services.Operation.STOP, super().op_stop):
            self._pending = ""
            return types.states.TaskState.RUNNING
        return super().op_stop_checker()

    @typing.override
    def op_shutdown_checker(self) -> types.states.TaskState:
        shutdown = types.services.Operation.SHUTDOWN
        if submission.resubmit(self._pending, shutdown, super().op_shutdown):
            self._pending = ""
            return types.states.TaskState.RUNNING
        return super().op_shutdown_checker()

    @typing.override
    def op_start_checker(self) -> types.states.TaskState:
        if submission.resubmit(self._pending, types.services.Operation.START, super().op_start):
            self._pending = ""
            return types.states.TaskState.RUNNING
        operation = self._finished_operation()
        if self._operation:
            return types.states.TaskState.RUNNING
        if operation is not None and operation.status is lxd_types.OperationStatus.FAILURE:
            raise lxd_exceptions.LXDError(f"LXD could not start {self._vmid}: {operation.err}")
        return super().op_start_checker()

    @typing.override
    def op_destroy_validator(self) -> None:
        """
        Only this user service's clone is ever removed; an instance already gone (never created,
        or deleted outside UDS) needs no removal.

        _vmid is set only for a verified clone (owns(): its MAC and service tag): it is checked
        again here (its name may have been taken by another instance since); if LXD cannot answer
        now, it is kept: the deletion checks it again (may_delete(), then the deferred deleter's
        owner tag check in LXDService.execute_delete). No RetryableError leaves this executor
        (see submission.py).

        A user service cancelled during its creation has no _vmid: its clone, if LXD created one,
        has its generated name, verified by op_destroy_validator_checker before anything is
        removed.
        """
        if self._vmid:
            try:
                instance = self.service().provider().api.get_instance(self._vmid)
            except lxd_exceptions.LXDNotFoundError:
                logger.info("Instance %s does not exist, nothing to remove", self._vmid)
                self._vmid = ""
            except exceptions.services.generics.RetryableError as e:
                logger.debug(
                    "Cannot check %s now (%s): verified at creation, removed",
                    self._vmid,
                    e,
                )
            else:
                if not self.owns(instance):
                    # Ours was deleted outside UDS and its name taken by another instance since
                    logger.warning(
                        "Instance %s is not this user service's clone, not removed",
                        self._vmid,
                    )
                    self._vmid = ""
        elif self._name and self._mac:
            self._verify_checks = 0
            return  # Verified by the checker
        super().op_destroy_validator()

    @typing.override
    def op_destroy_validator_checker(self) -> types.states.TaskState:
        """
        A cancelled creation: its generated name becomes _vmid only once owns() verified it (MAC
        and service tag). An unverified name is never removed: once the creation is cancelled and
        the user service gone, the name is free for the next user service of the service, whose
        clone has the same service tag. While LXD cannot answer, the check is made again
        (RetryableError: RUNNING); at the last check the user service fails, naming the instance
        that may be left in LXD.
        """
        if self._vmid:
            return types.states.TaskState.FINISHED
        name = self.get_vmname()
        self._verify_checks += 1
        try:
            instance = self.service().provider().api.get_instance(name)
        except lxd_exceptions.LXDNotFoundError:
            instance = None
        except exceptions.services.generics.RetryableError as e:
            if self._verify_checks < self.max_state_checks:
                raise
            raise lxd_exceptions.LXDError(
                f"Could not verify {name} ({e}): {name} may be left in LXD; remove it if it "
                f"carries MAC {self._mac} and {client.CLONE_OWNER_KEY}={self.service().get_uuid()}"
            ) from None
        if instance is not None and self.owns(instance):
            logger.debug("Removing instance %s of a cancelled creation", name)
            self._vmid = name
        else:  # Nothing of ours to remove: the validator is popped, then FINISH
            self._set_queue(
                [types.services.Operation.DESTROY_VALIDATOR, types.services.Operation.FINISH],
            )
        return types.states.TaskState.FINISHED
