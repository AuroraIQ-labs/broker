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

import dataclasses
import enum
import typing


def as_dict(value: typing.Any) -> dict[str, typing.Any]:
    """
    "value" if it is a JSON object, else an empty dict.
    """
    return typing.cast(dict[str, typing.Any], value) if isinstance(value, dict) else {}


def as_list(value: typing.Any) -> list[typing.Any]:
    """
    "value" if it is a JSON array, else an empty list.
    """
    return typing.cast(list[typing.Any], value) if isinstance(value, list) else []


def as_str_dict(value: typing.Any) -> dict[str, str]:
    """
    A JSON object of scalars (LXD config, device definitions) as strings.
    """
    return {k: str(v) for k, v in as_dict(value).items()}


def last_path_item(url: str) -> str:
    """
    "/1.0/instances/<name>?project=<p>" -> "<name>".
    """
    return url.split("?")[0].rstrip("/").split("/")[-1]


class InstanceStatus(enum.StrEnum):
    """
    Values of "status" in an LXD instance or instance state object.
    """

    RUNNING = "Running"
    STOPPED = "Stopped"
    STARTING = "Starting"
    STOPPING = "Stopping"
    FROZEN = "Frozen"
    ERROR = "Error"
    UNKNOWN = "Unknown"

    @staticmethod
    def from_str(value: str) -> "InstanceStatus":
        """
        The status for "value", UNKNOWN for anything LXD may add in the future.
        """
        try:
            return InstanceStatus(value)
        except ValueError:
            return InstanceStatus.UNKNOWN

    def is_running(self) -> bool:
        """
        True only for Running.
        """
        return self is InstanceStatus.RUNNING

    def is_stopped(self) -> bool:
        """
        True only for Stopped.
        """
        return self is InstanceStatus.STOPPED


class InstanceType(enum.StrEnum):
    """
    Values of "type" of an LXD instance.
    """

    CONTAINER = "container"
    VIRTUAL_MACHINE = "virtual-machine"

    @staticmethod
    def from_str(value: str) -> "InstanceType":
        """
        The type for "value"; CONTAINER for an empty or unknown one (listing must not fail).
        """
        try:
            return InstanceType(value)
        except ValueError:
            return InstanceType.CONTAINER


@dataclasses.dataclass
class Instance:
    """
    An LXD instance (GET /1.0/instances/<name>, or one element of ?recursion=1).
    "devices" are the expanded devices (profiles merged with the instance's own).
    """

    name: str = ""
    status: InstanceStatus = InstanceStatus.UNKNOWN
    type: InstanceType = InstanceType.CONTAINER
    description: str = ""
    profiles: list[str] = dataclasses.field(default_factory=list[str])
    config: dict[str, str] = dataclasses.field(default_factory=dict[str, str])
    devices: dict[str, dict[str, str]] = dataclasses.field(
        default_factory=dict[str, dict[str, str]],
    )
    created_at: str = ""
    location: str = ""

    @staticmethod
    def from_dict(data: dict[str, typing.Any]) -> "Instance":
        """
        Builds the instance from the LXD JSON object.
        """
        devices = as_dict(data.get("expanded_devices") or data.get("devices"))
        return Instance(
            name=str(data.get("name") or ""),
            status=InstanceStatus.from_str(str(data.get("status") or "")),
            type=InstanceType.from_str(str(data.get("type") or "")),
            description=str(data.get("description") or ""),
            profiles=[str(p) for p in as_list(data.get("profiles"))],
            config=as_str_dict(data.get("config")),
            devices={name: as_str_dict(device) for name, device in devices.items()},
            created_at=str(data.get("created_at") or ""),
            location=str(data.get("location") or ""),
        )

    def first_nic(self) -> tuple[str, dict[str, str]]:
        """
        Name and expanded definition of the first NIC (by device name). The MAC is the pinned
        "hwaddr" or, if none was pinned, the one LXD generated (volatile.<nic>.hwaddr).
        """
        for name, device in sorted(self.devices.items()):
            if device.get("type") == "nic":
                nic = dict(device)
                if not nic.get("hwaddr"):
                    nic["hwaddr"] = self.config.get(f"volatile.{name}.hwaddr", "")
                return name, nic
        return "", {}

    def mac(self) -> str:
        """
        MAC of the first NIC, lower case, "" if none.
        """
        return self.first_nic()[1].get("hwaddr", "").lower()

    def macs(self) -> set[str]:
        """
        Every MAC known for the instance (pinned and generated), lower case.
        """
        macs = {
            value.lower()
            for key, value in self.config.items()
            if key.startswith("volatile.") and key.endswith(".hwaddr")
        }
        macs |= {
            device["hwaddr"].lower()
            for device in self.devices.values()
            if device.get("type") == "nic" and device.get("hwaddr")
        }
        return {mac for mac in macs if mac}


@dataclasses.dataclass
class InstanceState:
    """
    GET /1.0/instances/<name>/state. "addresses" are the global IPv4 addresses by interface,
    loopback excluded.
    """

    status: InstanceStatus = InstanceStatus.UNKNOWN
    addresses: dict[str, list[str]] = dataclasses.field(default_factory=dict[str, list[str]])

    @staticmethod
    def from_dict(data: dict[str, typing.Any]) -> "InstanceState":
        """
        Builds the state from the LXD JSON object.
        """
        addresses: dict[str, list[str]] = {}
        for iface, info in as_dict(data.get("network")).items():
            if iface == "lo":
                continue
            entries = [as_dict(a) for a in as_list(as_dict(info).get("addresses"))]
            addresses[iface] = [
                str(a["address"])
                for a in entries
                if a.get("family") == "inet" and a.get("scope") == "global" and a.get("address")
            ]
        return InstanceState(
            status=InstanceStatus.from_str(str(data.get("status") or "")),
            addresses=addresses,
        )

    def ipv4(self) -> str:
        """
        First global IPv4 address, or "" if the instance reports none yet.
        """
        for iface in sorted(self.addresses):
            if self.addresses[iface]:
                return self.addresses[iface][0]
        return ""


@dataclasses.dataclass
class InstanceFull:
    """
    GET /1.0/instances/<name>?recursion=1: the instance with its state and snapshot names.
    """

    instance: Instance = dataclasses.field(default_factory=Instance)
    state: InstanceState = dataclasses.field(default_factory=InstanceState)
    snapshots: list[str] = dataclasses.field(default_factory=list[str])

    @staticmethod
    def from_dict(data: dict[str, typing.Any]) -> "InstanceFull":
        """
        Builds it from the LXD JSON object.
        """
        snapshots = (as_dict(s) for s in as_list(data.get("snapshots")))
        return InstanceFull(
            instance=Instance.from_dict(data),
            state=InstanceState.from_dict(as_dict(data.get("state"))),
            snapshots=[str(s["name"]) for s in snapshots if s.get("name")],
        )


class OperationStatus(enum.StrEnum):
    """
    Values of "status" of an LXD background operation.
    """

    PENDING = "Pending"
    RUNNING = "Running"
    CANCELLING = "Cancelling"
    SUCCESS = "Success"
    FAILURE = "Failure"
    CANCELLED = "Cancelled"
    UNKNOWN = "Unknown"

    @staticmethod
    def from_str(value: str) -> "OperationStatus":
        """
        The status for "value", UNKNOWN for anything else.
        """
        try:
            return OperationStatus(value)
        except ValueError:
            return OperationStatus.UNKNOWN


@dataclasses.dataclass
class Operation:
    """
    An LXD background operation (/1.0/operations/<id>). "metadata" is the operation's own
    metadata (for an image publication it holds the fingerprint).
    """

    id: str = ""
    status: OperationStatus = OperationStatus.UNKNOWN
    err: str = ""
    metadata: dict[str, typing.Any] = dataclasses.field(default_factory=dict[str, typing.Any])
    instances: list[str] = dataclasses.field(default_factory=list[str])

    @staticmethod
    def from_dict(data: dict[str, typing.Any]) -> "Operation":
        """
        Builds the operation from the LXD JSON object.
        """
        resources = as_dict(data.get("resources"))
        return Operation(
            id=str(data.get("id") or ""),
            status=OperationStatus.from_str(str(data.get("status") or "")),
            err=str(data.get("err") or ""),
            metadata=as_dict(data.get("metadata")),
            instances=[last_path_item(str(r)) for r in as_list(resources.get("instances"))],
        )

    def is_running(self) -> bool:
        """
        Not finished yet (pending, running or being cancelled).
        """
        return self.status in (
            OperationStatus.PENDING,
            OperationStatus.RUNNING,
            OperationStatus.CANCELLING,
        )

    def is_success(self) -> bool:
        """
        Finished successfully.
        """
        return self.status is OperationStatus.SUCCESS


@dataclasses.dataclass
class Lease:
    """
    One DHCP lease of a managed network (GET /1.0/networks/<name>/leases).
    """

    hostname: str = ""
    hwaddr: str = ""
    address: str = ""

    @staticmethod
    def from_dict(data: dict[str, typing.Any]) -> "Lease":
        """
        Builds the lease from the LXD JSON object.
        """
        return Lease(
            hostname=str(data.get("hostname") or ""),
            hwaddr=str(data.get("hwaddr") or "").lower(),
            address=str(data.get("address") or ""),
        )


@dataclasses.dataclass
class Image:
    """
    A project image (GET /1.0/images/<fingerprint>).
    """

    fingerprint: str = ""
    properties: dict[str, str] = dataclasses.field(default_factory=dict[str, str])

    @staticmethod
    def from_dict(data: dict[str, typing.Any]) -> "Image":
        """
        Builds the image from the LXD JSON object.
        """
        return Image(
            fingerprint=str(data.get("fingerprint") or ""),
            properties=as_str_dict(data.get("properties")),
        )
