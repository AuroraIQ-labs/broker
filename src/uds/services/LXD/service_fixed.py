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
import contextlib
import logging
import typing

from django.utils.translation import gettext_noop as _

from uds.core import exceptions
from uds.core import types
from uds.core.services.generics.fixed.service import FixedService
from uds.core.ui import gui

from .deployment_fixed import LXDUserServiceFixed
from .lxd import client
from .lxd import exceptions as lxd_exceptions

# Not imported at runtime, just for type checking
if typing.TYPE_CHECKING:
    from uds import models
    from uds.core import services
    from uds.core.services.generics.fixed.userservice import FixedUserService

    from .provider import LXDProvider

logger: logging.Logger = logging.getLogger(__name__)


class LXDServiceFixed(FixedService):  # pylint: disable=too-many-public-methods
    """
    Existing LXD instances (containers or virtual machines) assigned to users. Instances are started
    on assignment and kept when released. With "Use snapshots", as Proxmox: the first assignment
    takes a snapshot ("uds-snapshot") if there is none, and every release stops the instance and
    restores it before freeing it, so the next user starts from that state (the actor included,
    see LXDUserServiceFixed). The snapshot is never deleted by UDS: take it from a clean machine
    (or delete it outside UDS to have a new one taken).

    A machine whose release could not restore it is freed but excluded (remove_and_free): never
    handed out again (get_and_assign, enumerate_assignables, assign_from_assignables) until an
    administrator restores it, removes it from the machines and saves (its mark is dropped, at the
    next use of the service, as it is no longer in the saved machines), then adds it back. A user
    service hard-removed by the core's stuck cleaner mid-release leaves its machine assigned and
    marked, as for any upstream fixed service; the pool's log has the core's ERROR.
    """

    type_name = _("LXD Fixed Machines")
    type_type = "LXDFixedService"
    type_description = _("Existing LXD instances assigned to users")
    icon_file = "service.png"

    publication_type = None
    user_service_type = LXDUserServiceFixed

    allowed_protocols = types.transports.Protocol.generic_vdi(types.transports.Protocol.SPICE)
    services_type_provided = types.services.ServiceType.VDI

    SNAPSHOT_NAME: typing.Final[str] = "uds-snapshot"

    token = FixedService.token
    machines = FixedService.machines
    randomize = FixedService.randomize
    maintain_on_error = FixedService.maintain_on_error
    use_snapshots = FixedService.use_snapshots

    prov_uuid = gui.HiddenField()

    @typing.override
    def provider(self) -> "LXDProvider":
        return typing.cast("LXDProvider", super().provider())

    @typing.override
    def init_gui(self) -> None:
        self.prov_uuid.value = self.provider().get_uuid()
        try:
            self.machines.set_choices(
                [
                    gui.choice_item(i.name, f"{i.name} ({i.type.value})")
                    for i in sorted(self.provider().api.list_instances(), key=lambda i: i.name)
                    if i.description != client.CLONE_DESCRIPTION
                ]
            )
        except lxd_exceptions.LXDError as e:
            logger.warning("Cannot read LXD instances for %s: %s", self.provider().get_uuid(), e)

    @typing.override
    def is_available(self) -> bool:
        return self.provider().is_available()

    @typing.override
    def is_ready(self, vmid: str) -> bool:
        return self.provider().api.get_state(vmid).status.is_running()

    @typing.override
    def enumerate_assignables(self) -> collections.abc.Iterable[types.ui.ChoiceItem]:
        existing = {i.name for i in self.provider().api.list_instances()}
        excluded = self.excluded()
        with self._assigned_access() as assigned:
            return [
                gui.choice_item(name, name)
                for name in self.machines.as_list()
                if name not in assigned and name not in excluded and name in existing
            ]

    @typing.override
    def assign_from_assignables(
        self,
        assignable_id: str,
        user: "models.User",
        userservice_instance: "services.UserService",
    ) -> types.states.TaskState:
        if assignable_id in self.excluded():
            return typing.cast("FixedUserService", userservice_instance).error(
                self.unrestored_message(assignable_id),
            )
        return super().assign_from_assignables(assignable_id, user, userservice_instance)

    @typing.override
    def get_and_assign(self) -> str:
        try:
            existing = {i.name for i in self.provider().api.list_instances()}
        except lxd_exceptions.LXDError as e:
            raise exceptions.services.generics.FatalError(
                f"Cannot list LXD instances: {e}",
            ) from None
        excluded = self.excluded()
        if excluded:  # Also shows a machine added back before its mark was dropped
            logger.warning(
                "Excluded (not restored to their snapshot): %s",
                ", ".join(sorted(excluded)),
            )
        with self._assigned_access() as assigned:
            for name in self.sorted_assignables_list():
                if name not in assigned and name not in excluded and name in existing:
                    assigned.add(name)
                    return name
        message = "All the machines of the service are assigned or missing"
        if excluded:
            names = ", ".join(sorted(excluded))
            message += f", or excluded because they were not restored to their snapshot: {names}"
        raise exceptions.services.generics.FatalError(message)

    @typing.override
    def get_mac(self, vmid: str) -> str:
        """
        "" while LXD cannot answer: the core's op_create, which asks, is an executor (see
        submission.py); the user service asks again from its SNAPSHOT_CREATE checker.
        """
        try:
            return self.provider().api.get_instance(vmid).mac()
        except exceptions.services.generics.RetryableError as e:
            logger.debug("MAC of %s not read now: %s", vmid, e)
            return ""

    # Machines released without their snapshot restore (LXDUserServiceFixed)
    @contextlib.contextmanager
    def _unrestored_access(self) -> collections.abc.Generator[set[str]]:
        # The same pattern as the core's "vms" key (FixedService._assigned_access): the storage
        # offers no atomic creation of a missing key, so the first two concurrent writers of a
        # new key could both start from an empty set
        with self.storage.as_dict(atomic=True) as data:
            unrestored: set[str] = data.get("unrestored", set())
            initial = unrestored.copy()
            yield unrestored
            if unrestored != initial:
                data["unrestored"] = unrestored

    def mark_unrestored(self, vmid: str) -> None:
        """
        "vmid" is being released: excluded if freed before it is restored.
        """
        with self._unrestored_access() as unrestored:
            unrestored.add(vmid)

    def mark_restored(self, vmid: str) -> None:
        """
        "vmid" was restored (or has no snapshot to restore): it may be handed out again.
        """
        with self._unrestored_access() as unrestored:
            unrestored.discard(vmid)

    def is_unrestored(self, vmid: str) -> bool:
        """
        True if "vmid" was released and not restored yet.
        """
        with self._unrestored_access() as unrestored:
            return vmid in unrestored

    def excluded(self) -> set[str]:
        """
        Machines never to be handed out: marked unrestored. A mark whose machine is no longer in
        the saved machines (the administrator removed it) is dropped. A machine still being
        released is assigned, so the core keeps it in the machines meanwhile.
        """
        machines = set(self.machines.as_list())
        with self._unrestored_access() as unrestored:
            unrestored.intersection_update(machines)
            return set(unrestored)

    def unrestored_message(self, vmid: str) -> str:
        """
        The ERROR naming a machine left unrestored and the manual action.
        """
        return (
            f"{vmid} was not restored to its snapshot {self.SNAPSHOT_NAME} and is out of "
            "circulation: restore the snapshot in LXD, remove the machine from the service's "
            "machines and save, then add it back once the service has assigned a machine or "
            "listed its assignable machines"
        )

    @typing.override
    def remove_and_free(self, vmid: str) -> types.states.TaskState:
        """
        Frees the machine, as the core does. One whose release did not restore its snapshot (the
        core frees from error() too) stays excluded: the next user would get the previous user's
        disk. The ERROR goes to the service's log; the user service logs it too
        (LXDUserServiceFixed.recover_snapshot).
        """
        state = super().remove_and_free(vmid)
        if vmid and self.is_unrestored(vmid):
            message = self.unrestored_message(vmid)
            logger.error("%s", message)
            self.do_log(types.log.LogLevel.ERROR, message)
        return state

    @typing.override
    def get_ip(self, vmid: str) -> str:
        return self.provider().api.get_state(vmid).ipv4()

    @typing.override
    def get_name(self, vmid: str) -> str:
        return vmid  # The LXD instance name is its identity

    @typing.override
    def snapshot_creation(self, userservice_instance: "FixedUserService") -> None:
        if self.use_snapshots.as_bool():
            typing.cast(LXDUserServiceFixed, userservice_instance).create_snapshot(
                self.SNAPSHOT_NAME,
            )

    @typing.override
    def snapshot_recovery(self, userservice_instance: "FixedUserService") -> None:
        if self.use_snapshots.as_bool():
            typing.cast(LXDUserServiceFixed, userservice_instance).recover_snapshot(
                self.SNAPSHOT_NAME,
            )
