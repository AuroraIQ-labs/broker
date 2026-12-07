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
import re
import typing

from django.utils.translation import gettext
from django.utils.translation import gettext_noop as _

from uds.core import exceptions
from uds.core import types
from uds.core.services.generics.dynamic.service import DynamicService
from uds.core.services.generics.dynamic.userservice import DynamicUserService
from uds.core.ui import gui
from uds.core.util import fields
from uds.core.util import validators

from .deployment import LXDUserService
from .lxd import client
from .lxd import exceptions as lxd_exceptions
from .lxd import types as lxd_types
from .publication import LXDPublication

# Not imported at runtime, just for type checking
if typing.TYPE_CHECKING:
    from uds.core.services.generics.dynamic.publication import DynamicPublication

    from .provider import LXDProvider

logger: logging.Logger = logging.getLogger(__name__)


class LXDService(DynamicService):  # pylint: disable=too-many-public-methods
    """
    Desktops cloned from a published LXD image (containers or virtual machines).

    The publication publishes a stopped template instance as a project-local image; every user
    service is an instance created from that image with a MAC pinned from the service's MAC range
    (the MAC is the user service's unique id, matched by the actor).
    """

    type_name = _("LXD Linked Clone")
    type_type = "LXDLinkedService"
    type_description = _("Containers or virtual machines created from a published LXD image")
    icon_file = "service.png"

    uses_cache = True  # Cache are running instances awaiting to be assigned
    cache_tooltip = _("Number of desired instances to keep running waiting for an user")
    uses_cache_l2 = False  # No suspend-to-disk worth using on LXD
    needs_osmanager = True
    can_reset = False
    # execute_delete() stops the instance itself, once it knows it is a clone of this service
    must_stop_before_deletion = False

    publication_type = LXDPublication
    user_service_type = LXDUserService

    allowed_protocols = types.transports.Protocol.generic_vdi(types.transports.Protocol.SPICE)
    services_type_provided = types.services.ServiceType.VDI

    base_machine = gui.ChoiceField(
        label=_("Template instance"),
        order=10,
        tooltip=_("Stopped LXD instance published as the image of this service"),
        required=True,
        tab=types.ui.Tab.MACHINE,
    )
    instance_type = gui.ChoiceField(
        label=_("Instance type"),
        order=11,
        tooltip=_("Containers start in seconds but cannot run Windows; virtual machines can"),
        choices=[
            gui.choice_item(lxd_types.InstanceType.CONTAINER.value, _("Container")),
            gui.choice_item(lxd_types.InstanceType.VIRTUAL_MACHINE.value, _("Virtual machine")),
        ],
        default=lxd_types.InstanceType.CONTAINER.value,
        tab=types.ui.Tab.MACHINE,
    )
    profiles = gui.MultiChoiceField(
        label=_("Profiles"),
        order=12,
        tooltip=_("LXD profiles applied to each instance (sizing, network, storage)"),
        required=True,
        tab=types.ui.Tab.MACHINE,
    )
    # Locally administered: outside the 00:16:3e range LXD draws random MACs from
    macs_range = fields.macs_range_field(default="02:16:3E:00:00:00-02:16:3E:FF:FF:FF", order=13)

    basename = DynamicService.basename
    lenname = DynamicService.lenname
    remove_duplicates = DynamicService.remove_duplicates
    maintain_on_error = DynamicService.maintain_on_error
    try_soft_shutdown = DynamicService.try_soft_shutdown
    put_back_to_cache = fields.put_back_to_cache_field(
        order=105,
        tab=types.ui.Tab.ADVANCED,
        has_snapshot=False,
    )

    prov_uuid = gui.HiddenField()

    @typing.override
    def provider(self) -> "LXDProvider":
        return typing.cast("LXDProvider", super().provider())

    @typing.override
    def initialize(self, values: "types.core.ValuesType") -> None:
        super().initialize(values)
        if not values:
            return
        self.basename.value = validators.validate_basename(
            self.basename.value,
            length=self.lenname.as_int(),
        )
        self.macs_range.value = validators.validate_mac_range(self.macs_range.value)
        if not self.profiles.value:
            raise exceptions.ui.ValidationError(
                gettext("At least one LXD profile must be selected"),
            )

    @typing.override
    def init_gui(self) -> None:
        self.prov_uuid.value = self.provider().get_uuid()
        try:
            api = self.provider().api
            self.base_machine.set_choices(
                [
                    gui.choice_item(i.name, f"{i.name} ({i.type.value})")
                    for i in sorted(api.list_instances(), key=lambda i: i.name)
                    if i.description != client.CLONE_DESCRIPTION
                ]
            )
            self.profiles.set_choices([gui.choice_item(p, p) for p in sorted(api.list_profiles())])
        except lxd_exceptions.LXDError as e:
            # An unreachable server must not make the form impossible to open
            logger.warning("Cannot read LXD choices for %s: %s", self.provider().get_uuid(), e)

    @typing.override
    def is_available(self) -> bool:
        return self.provider().is_available()

    @typing.override
    def sanitized_name(self, name: str) -> str:
        """
        LXD instance names are DNS labels: letters, digits and "-", at most 63 characters, no
        leading or trailing "-". Lower-cased, because they also are guest host names. "UDS_vdi000"
        -> "uds-vdi000".
        """
        name = re.sub(r"[^a-z0-9-]", "-", name.lower())
        name = re.sub(r"-{2,}", "-", name)
        return name[:63].strip("-")

    # Instance creation, used by the user service
    def nic_devices(self, mac: str) -> dict[str, dict[str, str]]:
        """
        Per-instance override of the first NIC defined by the selected profiles, with the MAC
        pinned. The profile's device is copied (not just {"hwaddr": mac}): an override replaces the
        device, and a project with restricted.devices.nic=managed refuses a NIC without its
        "network".
        """
        api = self.provider().api
        for profile in self.profiles.as_list():
            for name, device in sorted(api.get_profile_devices(profile).items()):
                if device.get("type") == "nic":
                    return {name: device | {"hwaddr": mac}}
        return {}

    def create_instance(self, name: str, image: str, mac: str) -> lxd_types.Operation:
        """
        Submits the creation of instance "name" from image "image", with its MAC pinned.
        """
        devices = self.nic_devices(mac)
        if not devices:
            # The pinned MAC is what identifies a clone as this user service's (deployment.owns)
            raise lxd_exceptions.LXDError(
                f"None of the profiles {', '.join(self.profiles.as_list())} defines a network "
                "interface (nic): the clones need one to carry their MAC address"
            )
        return self.provider().api.create_instance(
            name,
            image=image,
            instance_type=lxd_types.InstanceType(self.instance_type.value),
            profiles=self.profiles.as_list(),
            devices=devices,
            owner=self.get_uuid(),
        )

    def delete_image(self, publication: "LXDPublication", fingerprint: str) -> bool:
        """
        Deletes the image of "publication". False, and nothing deleted, if the image does not carry
        the publication's UUID (client.IMAGE_OWNER_KEY); True once deleted or if already gone.
        """
        api = self.provider().api
        try:
            owner = api.get_image(fingerprint).properties.get(client.IMAGE_OWNER_KEY)
            if owner != publication.get_uuid():
                logger.warning(
                    "Image %s is not of publication %s, not deleted",
                    fingerprint,
                    publication.get_uuid(),
                )
                return False
            api.delete_image(fingerprint)
        except lxd_exceptions.LXDNotFoundError:
            pass
        return True

    # DynamicService
    @typing.override
    def get_ip(
        self,
        caller_instance: "DynamicUserService | DynamicPublication | None",
        vmid: str,
    ) -> str:
        """
        From the instance state (containers, VMs with lxd-agent) or, for VMs without agent
        (Windows), from the leases of the managed network, matched on the pinned MAC. The instance,
        its owner tag and its state come in one request; the leases only for an agentless VM.
        """
        api = self.provider().api
        full = api.get_instance_full(vmid)
        if isinstance(caller_instance, LXDUserService) and not caller_instance.owns(full.instance):
            raise lxd_exceptions.LXDNotFoundError(f"{vmid} is not this user service's clone")
        ip = full.state.ipv4()
        if not ip and full.instance.type is lxd_types.InstanceType.VIRTUAL_MACHINE:
            nic = full.instance.first_nic()[1]
            mac = nic.get("hwaddr", "").lower()
            if nic.get("network") and mac:
                ip = next(
                    (
                        lease.address
                        for lease in api.list_leases(nic["network"])
                        if lease.hwaddr == mac and "." in lease.address
                    ),
                    "",
                )
        if not ip:
            raise lxd_exceptions.LXDError(f"No IPv4 address yet for {vmid}")
        return ip

    @typing.override
    def get_mac(
        self,
        caller_instance: "DynamicUserService | DynamicPublication | None",
        vmid: str,
        *,
        for_unique_id: bool = False,
    ) -> str:
        """
        For a new unique id (or no instance yet): a MAC from the service range, pinned at creation,
        from the user service's own generator (released with the user service). Otherwise the MAC
        LXD has for the instance (no guest agent needed).
        """
        if for_unique_id or not vmid:
            if isinstance(caller_instance, DynamicUserService):
                return caller_instance.mac_generator().get(self.macs_range.value)
            return self.mac_generator().get(self.macs_range.value)
        mac = self.provider().api.get_instance(vmid).mac()
        if not mac:
            raise lxd_exceptions.LXDError(f"Cannot read the MAC address of {vmid}")
        return mac

    def is_our_clone(self, instance: lxd_types.Instance) -> bool:
        """
        Tagged (client.CLONE_OWNER_KEY) by this service.
        """
        return instance.config.get(client.CLONE_OWNER_KEY) == self.get_uuid()

    def _foreign(
        self,
        caller_instance: "DynamicUserService | DynamicPublication | None",
        vmid: str,
    ) -> bool:
        """
        True for a call without a caller (the deferred deleter) on an instance that is not a clone
        of this service: while a deletion waited, ours may have been deleted outside UDS and its
        name taken by another broker's instance. User services check their instance in their
        destroy validator; publications act on their template.
        """
        if caller_instance is not None:
            return False
        try:
            return not self.is_our_clone(self.provider().api.get_instance(vmid))
        except lxd_exceptions.LXDNotFoundError:
            return False

    def _check_owner(
        self,
        caller_instance: "DynamicUserService | DynamicPublication | None",
        vmid: str,
    ) -> None:
        """
        A user service never starts an instance that is not its clone: ours may have been deleted
        outside UDS and its name taken by another broker's instance. "Not found" makes the core
        fail the user service; its deletion is guarded too (may_delete).
        """
        if isinstance(caller_instance, LXDUserService) and not caller_instance.owns(
            self.provider().api.get_instance(vmid)
        ):
            raise lxd_exceptions.LXDNotFoundError(f"{vmid} is not this user service's clone")

    @typing.override
    def is_running(
        self,
        caller_instance: "DynamicUserService | DynamicPublication | None",
        vmid: str,
    ) -> bool:
        try:
            if self._foreign(caller_instance, vmid):
                return False
            return self.provider().api.get_state(vmid).status.is_running()
        except lxd_exceptions.LXDNotFoundError:  # Gone (e.g. deleted outside UDS): not running
            return False

    @typing.override
    def start(
        self,
        caller_instance: "DynamicUserService | DynamicPublication | None",
        vmid: str,
    ) -> None:
        self._check_owner(caller_instance, vmid)
        state = self.provider().api.get_state(vmid)
        if state.status is lxd_types.InstanceStatus.ERROR:
            # LXD refuses to start it; a VM in Error has a QEMU process whose monitor does not
            # answer
            raise exceptions.services.generics.FatalError(f"Instance {vmid} is in LXD status Error")
        if not state.status.is_running():
            operation = self.provider().api.start(vmid)
            if isinstance(caller_instance, LXDUserService):
                caller_instance.track_operation(operation)

    @typing.override
    def stop(
        self,
        caller_instance: "DynamicUserService | DynamicPublication | None",
        vmid: str,
    ) -> None:
        try:
            if self._foreign(caller_instance, vmid):
                logger.warning("%s is not a clone of this service, not stopped", vmid)
                return
            if not self.provider().api.get_state(vmid).status.is_stopped():
                self.provider().api.stop(vmid, force=True)
        except lxd_exceptions.LXDNotFoundError:  # Gone: nothing to stop
            pass

    @typing.override
    def shutdown(
        self,
        caller_instance: "DynamicUserService | DynamicPublication | None",
        vmid: str,
    ) -> None:
        try:
            if self._foreign(caller_instance, vmid):
                logger.warning("%s is not a clone of this service, not shut down", vmid)
                return
            if self.provider().api.get_state(vmid).status.is_running():
                self.provider().api.stop(vmid, force=False)
        except lxd_exceptions.LXDNotFoundError:  # Gone: nothing to shut down
            pass

    @typing.override
    def delete(
        self,
        caller_instance: "DynamicUserService | DynamicPublication | None",
        vmid: str,
    ) -> None:
        """
        A publication's "vmid" is an image fingerprint (the core calls this on a publication error):
        delete the image, not an instance. A user service's instance is verified first (may_delete);
        everything else goes to the deferred deleter.
        """
        if isinstance(caller_instance, LXDPublication):
            try:
                self.delete_image(caller_instance, vmid)
            except lxd_exceptions.LXDError as e:
                logger.warning(
                    "Image %s of a failed publication is left in LXD, remove it: %s",
                    vmid,
                    e,
                )
            return
        if isinstance(caller_instance, LXDUserService) and not caller_instance.may_delete(vmid):
            return  # may_delete() logged why
        super().delete(caller_instance, vmid)

    @typing.override
    def execute_delete(self, vmid: str) -> None:
        """
        Called by the deferred deleter, without caller. LXDNotFoundError (gone) ends the deletion;
        other errors keep their class: retryable ones (unreachable, busy, being stopped) are
        retried, fatal ones (LXDAuthError) a bounded number of times. An instance that is not a
        clone of this service (ours deleted outside UDS, its name taken since) is logged and left
        alone.
        """
        api = self.provider().api
        instance = api.get_instance(vmid)
        if not self.is_our_clone(instance):
            logger.warning("%s is not a clone of this service, not deleted", vmid)
            return
        if api.running_operations_on(vmid):
            raise lxd_exceptions.LXDBusyError(f"Instance {vmid} has an LXD operation in progress")
        if not api.get_state(vmid).status.is_stopped():
            api.stop(vmid, force=True)
            raise lxd_exceptions.LXDBusyError(f"Instance {vmid} is being stopped before deletion")
        api.delete_instance(vmid)

    @typing.override
    def is_deleted(self, vmid: str) -> bool:
        """
        Gone, or its name now held by an instance that is not a clone of this service: nothing of
        ours is left to wait for.
        """
        try:
            instance = self.provider().api.get_instance(vmid)
        except lxd_exceptions.LXDNotFoundError:
            return True
        return not self.is_our_clone(instance)

    @typing.override
    def find_duplicates(self, name: str, mac: str) -> collections.abc.Iterable[str]:
        """
        Only clones of this service (CLONE_OWNER_KEY = this service's UUID), by name or by MAC:
        whatever is returned is deleted. Another broker's or another service's instance, or a
        hand-made one, is never a duplicate, even with our name or MAC; a creation whose name is
        held by one fails (AlreadyExistsError).
        """
        name, mac = name.lower(), mac.lower()
        for instance in self.provider().api.list_instances():
            if not self.is_our_clone(instance):
                continue
            if instance.name == name or (mac and mac in instance.macs()):
                yield instance.name
