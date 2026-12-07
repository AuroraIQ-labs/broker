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

from uds.core import exceptions
from uds.core import types
from uds.core.services.generics.dynamic.publication import DynamicPublication
from uds.core.util import autoserializable

from .lxd import exceptions as lxd_exceptions
from .lxd import types as lxd_types
from . import submission

# Not imported at runtime, just for type checking
if typing.TYPE_CHECKING:
    from .service import LXDService

logger: logging.Logger = logging.getLogger(__name__)


class LXDPublication(DynamicPublication, autoserializable.AutoSerializable):
    """
    Publishes the service's (stopped) template instance as a project-local LXD image; _vmid holds
    the image fingerprint, which get_template_id() hands to the user services.

    The image carries this publication's UUID (client.IMAGE_OWNER_KEY): only an image with it is
    ever taken as this publication's, or deleted. An image is immutable and independent of its
    source: the template instance can be edited or deleted without affecting desktops created from
    a publication.
    """

    suggested_delay = 20

    _operation = autoserializable.StringField(default="")  # LXD publish operation in progress
    _pending = autoserializable.StringField(default="")  # Not submitted yet (submission.py)

    @typing.override
    def service(self) -> "LXDService":
        return typing.cast("LXDService", super().service())

    def _publish(self) -> None:
        if not self.get_uuid():  # Its image could never be told from another's
            raise lxd_exceptions.LXDError(f"Publication {self._name} has no UUID: not published")
        template = self.service().base_machine.value
        api = self.service().provider().api
        if not api.get_state(template).status.is_stopped():
            # LXD refuses to publish a running VM, and a running container would be copied mid-write
            raise lxd_exceptions.LXDError(
                f"The template instance {template} must be stopped to be published",
            )
        operation = api.publish_image(template, f"UDS publication {self._name}", self.get_uuid())
        self._operation = operation.id
        logger.debug(
            "LXD publication %s of %s submitted (operation %s)",
            self._name,
            template,
            operation.id,
        )

    @typing.override
    def op_create(self) -> None:
        """
        Submits the publication. A transient error is not raised (see submission.py): the checker
        finds no image and no operation, and submits again.
        """
        self._operation = ""
        try:
            self._publish()
        except exceptions.services.generics.RetryableError as e:
            logger.debug(
                "LXD publication %s not submitted (%s), resubmitted by the checker",
                self._name,
                e,
            )

    @typing.override
    def op_create_checker(self) -> types.states.TaskState:
        api = self.service().provider().api
        if self._operation:
            try:
                operation = api.get_operation(self._operation)
            except lxd_exceptions.LXDNotFoundError:
                # LXD restarted or expired the operation: look for the image itself below
                operation = lxd_types.Operation(id=self._operation)
            if operation.is_running():
                return types.states.TaskState.RUNNING
            self._operation = ""
            if operation.status is lxd_types.OperationStatus.FAILURE:
                raise lxd_exceptions.LXDError(
                    f"LXD could not publish the template: {operation.err}",
                )
            fingerprint = str(operation.metadata.get("fingerprint") or "")
            if not fingerprint:
                fingerprint = api.find_image(self.get_uuid())
            if not fingerprint:
                raise lxd_exceptions.LXDError(
                    "LXD publication finished but its image cannot be found",
                )
        else:
            # The submission did not go through, or its answer was lost. A running operation on the
            # template may be our publish, or someone else's: wait for its end. Then our image
            # tells (looked for after the operations: a publish ending meanwhile left it)
            if api.running_operations_on(self.service().base_machine.value):
                return types.states.TaskState.RUNNING
            fingerprint = api.find_image(self.get_uuid())
            if not fingerprint:
                self._publish()
                return types.states.TaskState.RUNNING
        self._vmid = fingerprint
        logger.debug("LXD publication %s is image %s", self._name, self._vmid[:12])
        return types.states.TaskState.FINISHED

    @typing.override
    def op_delete(self) -> None:
        """
        Removes the image. Not the inherited service().delete(), which deletes instances.
        """
        self._pending = submission.submit(types.services.Operation.DELETE, self._delete_image)

    def _delete_image(self) -> None:
        if self._vmid and not self.service().delete_image(self, self._vmid):
            self._vmid = ""  # Not ours: nothing to wait for

    @typing.override
    def op_delete_checker(self) -> types.states.TaskState:
        if submission.resubmit(self._pending, types.services.Operation.DELETE, self._delete_image):
            self._pending = ""
            return types.states.TaskState.RUNNING
        if self._vmid and self.service().provider().api.image_exists(self._vmid):
            return types.states.TaskState.RUNNING
        return types.states.TaskState.FINISHED
