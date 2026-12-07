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

# Test helpers set up private state; FakeLXD mirrors the documented LXDClient methods (same
# signatures, unused arguments included)
# pylint: disable=protected-access,missing-function-docstring,unused-argument
# pylint: disable=too-many-instance-attributes

import collections.abc
import contextlib
import copy
import dataclasses
import datetime
import ipaddress
import typing
import uuid
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from uds.core import environment
from uds.core import types
from uds.services.LXD import deployment
from uds.services.LXD import deployment_fixed
from uds.services.LXD import provider
from uds.services.LXD import publication
from uds.services.LXD import service
from uds.services.LXD import service_fixed
from uds.services.LXD.lxd import client
from uds.services.LXD.lxd import exceptions as lxd_exceptions
from uds.services.LXD.lxd import types as lxd_types


def make_cert(
    common_name: str,
    *,
    sans: tuple[str, ...] = (),
    issuer: tuple[str, str] | None = None,
    ca: bool = False,
    rsa_key: bool = False,
) -> tuple[str, str]:
    """
    Test certificate generated at run time (never stored): (key PEM, certificate PEM).
    ECDSA P-256 (like lxc's own client certificates) unless "rsa_key". "sans" are DNS names or IP
    addresses; "issuer" is the (key, certificate) PEM pair signing it, self-signed if None.
    """
    key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if rsa_key
        else ec.generate_private_key(ec.SECP256R1())
    )
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    signing_key: typing.Any = key
    issuer_name = name
    if issuer:
        signing_key = serialization.load_pem_private_key(issuer[0].encode(), password=None)
        issuer_name = x509.load_pem_x509_certificate(issuer[1].encode()).subject
    now = datetime.datetime.now(datetime.UTC)
    alt_names: list[x509.GeneralName] = []
    for san in sans:
        try:
            alt_names.append(x509.IPAddress(ipaddress.ip_address(san)))
        except ValueError:
            alt_names.append(x509.DNSName(san))
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        ).add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    if alt_names:
        builder = builder.add_extension(x509.SubjectAlternativeName(alt_names), critical=False)
    if issuer:
        issuer_cert = x509.load_pem_x509_certificate(issuer[1].encode())
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                typing.cast(ec.EllipticCurvePublicKey, issuer_cert.public_key())
            ),
            critical=False,
        )
    certificate = builder.sign(signing_key, hashes.SHA256())
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    return key_pem, certificate.public_bytes(serialization.Encoding.PEM).decode()


# Fake identities, generated per test run (never stored); 192.0.2.0/24 is TEST-NET-1
CLIENT_KEY, CLIENT_CERT = make_cert("uds.example.com")
QUOTA_MESSAGE: typing.Final[str] = (
    "Failed checking if instance creation allowed: "
    'Reached maximum aggregate value "1000GiB" for "limits.disk" in project "uds-test"'
)
FINGERPRINT: typing.Final[str] = ":".join(["AB"] * 32)

PROVIDER_VALUES_DICT: typing.Final[dict[str, typing.Any]] = {
    "endpoint": "https://lxd.example.com:8443",
    "lxd_project": "uds-test",
    "client_cert": CLIENT_CERT,
    "client_key": CLIENT_KEY,
    "verify_ssl": True,
    "ca_certificate": "",
    "server_fingerprint": FINGERPRINT,
    "target_member": "",
    "concurrent_creation_limit": 10,
    "concurrent_removal_limit": 5,
    "timeout": 10,
}

SERVICE_VALUES_DICT: typing.Final[dict[str, typing.Any]] = {
    "base_machine": "tpl-ubuntu",
    "instance_type": "container",
    "profiles": ["default"],
    "macs_range": "02:16:3e:10:00:00-02:16:3e:10:ff:ff",
    "basename": "vdi",
    "lenname": 3,
    "remove_duplicates": False,
    "maintain_on_error": False,
    "try_soft_shutdown": False,
    "put_back_to_cache": "no",
}

SERVICE_FIXED_VALUES_DICT: typing.Final[dict[str, typing.Any]] = {
    "token": "",
    "machines": ["fixed-1", "fixed-2"],
    "randomize": False,
    "maintain_on_error": False,
    "use_snapshots": False,
}

DEF_PROFILES: typing.Final[dict[str, dict[str, dict[str, str]]]] = {
    "default": {
        "eth0": {"type": "nic", "network": "uds-net", "name": "eth0"},
        "root": {"type": "disk", "path": "/", "pool": "default"},
    },
    "uds-small": {"root": {"type": "disk", "path": "/", "pool": "default", "size": "8GiB"}},
}


def _instance(
    name: str,
    status: lxd_types.InstanceStatus,
    description: str = "",
    mac: str = "",
    owner: str = "",
) -> lxd_types.Instance:
    config = {"volatile.eth0.hwaddr": mac} if mac else {}
    if owner:
        config[client.CLONE_OWNER_KEY] = owner
    return lxd_types.Instance(
        name=name,
        status=status,
        description=description,
        profiles=["default"],
        config=config,
        devices=copy.deepcopy(DEF_PROFILES["default"]),
        created_at="2026-01-01T00:00:00+00:00",
    )


DEF_INSTANCES: typing.Final[list[lxd_types.Instance]] = [
    _instance("tpl-ubuntu", lxd_types.InstanceStatus.STOPPED, "template", "00:16:3e:aa:00:01"),
    _instance("fixed-1", lxd_types.InstanceStatus.STOPPED, "", "00:16:3e:aa:00:02"),
    _instance("fixed-2", lxd_types.InstanceStatus.RUNNING, "", "00:16:3e:aa:00:03"),
]


@dataclasses.dataclass
class FakeLXD:
    """
    In-memory LXD server for the provider tests: same methods as LXDClient (checked by
    test_client.TestFake), operations included.

    Knobs: "quota_refusals" next creations are refused by the project limits; "failing_creations"
    next creation operations fail (leaving a partial instance if "leave_partial"); "polls" is how
    many times an operation answers Running before finishing; "down" makes every call fail with a
    connection error. "images" are the properties of each image, by fingerprint.
    """

    instances: dict[str, lxd_types.Instance] = dataclasses.field(
        default_factory=dict[str, lxd_types.Instance],
    )
    addresses: dict[str, str] = dataclasses.field(default_factory=dict[str, str])
    images: dict[str, dict[str, str]] = dataclasses.field(
        default_factory=dict[str, dict[str, str]],
    )
    operations: dict[str, lxd_types.Operation] = dataclasses.field(
        default_factory=dict[str, lxd_types.Operation]
    )
    leases: list[lxd_types.Lease] = dataclasses.field(default_factory=list[lxd_types.Lease])
    # Snapshots: instance -> snapshot names; "disks" is what the instance's disk holds, so that a
    # restore can be observed (a snapshot keeps a copy of it)
    snapshots: dict[str, dict[str, str]] = dataclasses.field(
        default_factory=dict[str, dict[str, str]],
    )
    disks: dict[str, str] = dataclasses.field(default_factory=dict[str, str])
    async_stops: bool = False  # Stops answer with a background operation (as LXD does)
    quota_refusals: int = 0
    failing_creations: int = 0
    leave_partial: bool = False
    polls: int = 1
    down: bool = False
    tls_mode: client.TLSMode = client.TLSMode.PINNED
    _pending: dict[str, typing.Any] = dataclasses.field(default_factory=dict[str, typing.Any])
    _counter: int = 0

    def __post_init__(self) -> None:
        for instance in copy.deepcopy(DEF_INSTANCES):
            self.instances[instance.name] = instance

    def _check(self) -> None:
        if self.down:
            raise lxd_exceptions.LXDConnectionError(
                "Cannot reach LXD at https://lxd.example.com:8443",
            )

    def _operation(
        self,
        name: str,
        finish: collections.abc.Callable[[], str],
    ) -> lxd_types.Operation:
        self._counter += 1
        operation = lxd_types.Operation(
            id=f"op-{self._counter}", status=lxd_types.OperationStatus.RUNNING, instances=[name]
        )
        self.operations[operation.id] = operation
        self._pending[operation.id] = [self.polls, finish]
        return copy.deepcopy(operation)

    def _missing(self, name: str) -> typing.NoReturn:
        raise lxd_exceptions.LXDNotFoundError("Instance not found", 404)

    # Client API
    def close(self) -> None:
        pass

    def cache_key(self) -> str:
        return "fake-lxd"

    def test(self) -> str:
        self._check()
        return "LXD 6.10.2 (fake)"

    def list_instances(self) -> list[lxd_types.Instance]:
        self._check()
        return copy.deepcopy(list(self.instances.values()))

    def get_instance(self, name: str) -> lxd_types.Instance:
        self._check()
        if name not in self.instances:
            self._missing(name)
        return copy.deepcopy(self.instances[name])

    def get_instance_full(self, name: str) -> lxd_types.InstanceFull:
        return lxd_types.InstanceFull(
            instance=self.get_instance(name),
            state=self.get_state(name),
            snapshots=list(self.snapshots.get(name, {})),
        )

    def get_state(self, name: str) -> lxd_types.InstanceState:
        instance = self.get_instance(name)
        address = self.addresses.get(name, "")
        return lxd_types.InstanceState(
            status=instance.status,
            addresses={"eth0": [address] if address else []},
        )

    def create_instance(
        self,
        name: str,
        *,
        image: str,
        instance_type: lxd_types.InstanceType,
        profiles: list[str],
        devices: dict[str, dict[str, str]],
        owner: str,
    ) -> lxd_types.Operation:
        self._check()
        if self.quota_refusals:
            self.quota_refusals -= 1
            raise lxd_exceptions.LXDQuotaError(
                QUOTA_MESSAGE,
                403,
            )
        if name in self.instances:
            raise lxd_exceptions.LXDAlreadyExistsError(f"Instance {name!r} already exists", 409)

        mac = next(iter(devices.values()), dict[str, str]()).get("hwaddr", "")

        def finish() -> str:
            if self.failing_creations:
                self.failing_creations -= 1
                if self.leave_partial:  # LXD keeps the requested config and devices
                    self.instances[name] = _instance(
                        name, lxd_types.InstanceStatus.STOPPED, client.CLONE_DESCRIPTION, mac, owner
                    )
                return "Failed creating instance from image: unpack failed"
            created = _instance(name, lxd_types.InstanceStatus.STOPPED, client.CLONE_DESCRIPTION)
            created.type = instance_type
            created.profiles = profiles
            created.devices = copy.deepcopy(devices) | {"root": DEF_PROFILES["default"]["root"]}
            created.config = {"volatile.eth0.hwaddr": mac} if mac else {}
            created.config[client.CLONE_OWNER_KEY] = owner
            self.instances[name] = created
            return ""

        return self._operation(name, finish)

    def start(self, name: str) -> lxd_types.Operation:
        self.get_instance(name)

        def finish() -> str:
            self.instances[name].status = lxd_types.InstanceStatus.RUNNING
            self.addresses[name] = "192.0.2.100"
            return ""

        return self._operation(name, finish)

    def stop(self, name: str, *, force: bool = True) -> lxd_types.Operation:
        self.get_instance(name)
        if not self.async_stops:
            self.instances[name].status = lxd_types.InstanceStatus.STOPPED
            return lxd_types.Operation(status=lxd_types.OperationStatus.SUCCESS)

        def finish() -> str:
            self.instances[name].status = lxd_types.InstanceStatus.STOPPED
            return ""

        return self._operation(name, finish)

    def delete_instance(self, name: str) -> lxd_types.Operation:
        instance = self.get_instance(name)
        if instance.status is not lxd_types.InstanceStatus.STOPPED:
            raise lxd_exceptions.LXDError("Instance is running", 400)
        del self.instances[name]
        return lxd_types.Operation(status=lxd_types.OperationStatus.SUCCESS)

    def snapshot_names(self, name: str) -> list[str]:
        return self.get_instance_full(name).snapshots

    def create_snapshot(self, name: str, snapshot: str) -> lxd_types.Operation:
        self.get_instance(name)

        def finish() -> str:
            self.snapshots.setdefault(name, {})[snapshot] = self.disks.get(name, "")
            return ""

        return self._operation(name, finish)

    def restore_snapshot(self, name: str, snapshot: str) -> lxd_types.Operation:
        self.get_instance(name)

        def finish() -> str:
            if not self.instances[name].status.is_stopped():  # As LXD to a restricted certificate
                return 'Changing "volatile.eth0.host_name" is forbidden'
            self.disks[name] = self.snapshots[name][snapshot]
            return ""

        return self._operation(name, finish)

    def list_profiles(self) -> list[str]:
        self._check()
        return list(DEF_PROFILES)

    def get_profile_devices(self, name: str) -> dict[str, dict[str, str]]:
        self._check()
        return copy.deepcopy(DEF_PROFILES[name])

    def list_leases(self, network: str) -> list[lxd_types.Lease]:
        self._check()
        return copy.deepcopy(self.leases)

    def publish_image(self, source: str, description: str, owner: str) -> lxd_types.Operation:
        self.get_instance(source)
        self._counter += 1
        fingerprint = f"{self._counter:064x}"

        def finish() -> str:
            self.images[fingerprint] = {"description": description, client.IMAGE_OWNER_KEY: owner}
            return ""

        operation = self._operation(source, finish)
        self._pending[operation.id].append(fingerprint)
        return operation

    def find_image(self, owner: str) -> str:
        self._check()
        images = self.images.items()
        return next((fp for fp, p in images if p.get(client.IMAGE_OWNER_KEY) == owner), "")

    def get_image(self, fingerprint: str) -> lxd_types.Image:
        self._check()
        if fingerprint not in self.images:
            raise lxd_exceptions.LXDNotFoundError("Image not found", 404)
        return lxd_types.Image(fingerprint, dict(self.images[fingerprint]))

    def image_exists(self, fingerprint: str) -> bool:
        self._check()
        return fingerprint in self.images

    def delete_image(self, fingerprint: str) -> lxd_types.Operation:
        self._check()
        if fingerprint not in self.images:
            raise lxd_exceptions.LXDNotFoundError("Image not found", 404)
        del self.images[fingerprint]
        return lxd_types.Operation(status=lxd_types.OperationStatus.SUCCESS)

    def get_operation(self, operation_id: str) -> lxd_types.Operation:
        self._check()
        if operation_id not in self.operations:
            raise lxd_exceptions.LXDNotFoundError("Operation not found", 404)
        operation = self.operations[operation_id]
        pending = self._pending.get(operation_id)
        if pending is not None:
            if pending[0] > 0:
                pending[0] -= 1
            else:
                del self._pending[operation_id]
                error = pending[1]()
                failed = lxd_types.OperationStatus.FAILURE
                operation.status = failed if error else lxd_types.OperationStatus.SUCCESS
                operation.err = error
                if len(pending) > 2:
                    operation.metadata = {"fingerprint": pending[2]}
        return copy.deepcopy(operation)

    def running_operations_on(self, name: str) -> list[lxd_types.Operation]:
        self._check()
        for op_id in [i for i in self._pending if name in self.operations[i].instances]:
            self.get_operation(op_id)  # Time passes for whoever waits on the instance
        return [
            copy.deepcopy(op)
            for op_id, op in self.operations.items()
            if op_id in self._pending and name in op.instances
        ]

    def complete_all(self) -> None:
        """
        Finishes every pending operation now (as if LXD had kept working while the broker waited).
        """
        for operation_id in list(self._pending):
            self._pending[operation_id][0] = 0
            self.get_operation(operation_id)

    def forget_operations(self) -> None:
        """
        Simulates an LXD restart: running operations are lost (their effect is applied first).
        """
        self.complete_all()
        self.operations.clear()


def choice_ids(field: typing.Any) -> list[str | int]:
    """
    Ids of the choices set on a choice field (init_gui).
    """
    return [c.id for c in typing.cast(list[types.ui.ChoiceItem], field._field_info.choices)]


def create_client_mock(fake: FakeLXD | None = None) -> mock.MagicMock:
    """
    MagicMock wrapping a FakeLXD: real behaviour, recorded calls, only LXDClient's attributes. The
    fake is api._fake.
    """
    fake = fake or FakeLXD()
    api = mock.MagicMock(spec=client.LXDClient, wraps=fake)
    api.tls_mode = fake.tls_mode
    api._fake = fake
    return api


class Outage:
    """
    Counts the provider's LXD API calls (on the api mock: one per LXDClient method called) and
    fails calls first .. first + length - 1 with a connection error, as an LXD outage would.
    """

    METHODS: typing.Final[list[str]] = [
        name
        for name, value in vars(client.LXDClient).items()
        if callable(value) and not name.startswith("_") and name not in ("close", "cache_key")
    ]

    def __init__(self, api: mock.MagicMock) -> None:
        self.calls = 0
        self.first = 0
        self.length = 0
        fake = api._fake
        for name in self.METHODS:
            setattr(api, name, mock.MagicMock(side_effect=self._counted(getattr(fake, name))))

    def _counted(
        self,
        method: collections.abc.Callable[..., typing.Any],
    ) -> collections.abc.Callable[..., typing.Any]:
        def call(*args: typing.Any, **kwargs: typing.Any) -> typing.Any:
            self.calls += 1
            if self.first <= self.calls < self.first + self.length:
                raise lxd_exceptions.LXDConnectionError(f"Outage injected at call {self.calls}")
            return method(*args, **kwargs)

        return call

    def at(self, call: int, length: int = 1) -> None:
        """
        The call-th next call (1 for the next one) and the following length - 1 calls fail.
        """
        self.first = self.calls + call
        self.length = length


def sweep_outages(
    test: typing.Any,
    fresh: collections.abc.Callable[[], Outage],
    flow: collections.abc.Callable[[Outage, int, int], None],
) -> None:
    """
    Runs "flow" once to count its LXD calls, then once per call with an outage starting there
    (one failing call, then three in a row), each on a "fresh" setup, in a subTest of "test".
    """
    outage = fresh()
    flow(outage, 0, 0)
    calls = outage.calls
    test.assertGreater(calls, 2)
    for length in (1, 3):
        for call in range(1, calls + 1):
            with test.subTest(call=call, length=length):
                flow(fresh(), call, length)


def patched_setup() -> tuple[provider.LXDProvider, "FakeLXD", mock.MagicMock]:
    """
    (provider with a fake api, the FakeLXD behind it, the api mock): what most tests start from.
    """
    prov = create_patched_provider()
    return prov, fake_of(prov), typing.cast(mock.MagicMock, prov.api)


def create_patched_provider(**kwargs: typing.Any) -> provider.LXDProvider:
    """
    A provider whose api is a create_client_mock().
    """
    prov = create_provider(**kwargs)
    prov._cached_api = typing.cast(client.LXDClient, create_client_mock())
    return prov


@contextlib.contextmanager
def patched_provider(
    **kwargs: typing.Any,
) -> collections.abc.Generator[provider.LXDProvider, None, None]:
    """
    create_patched_provider() as a context manager.
    """
    yield create_patched_provider(**kwargs)


def fake_of(prov: provider.LXDProvider) -> FakeLXD:
    """
    The FakeLXD behind a patched provider.
    """
    return typing.cast(FakeLXD, typing.cast(mock.MagicMock, prov.api)._fake)


def create_provider(**kwargs: typing.Any) -> provider.LXDProvider:
    values = PROVIDER_VALUES_DICT.copy()
    values.update(kwargs)
    uuid_ = str(uuid.uuid4())
    return provider.LXDProvider(
        environment=environment.Environment.private_environment(uuid_), values=values, uuid=uuid_
    )


def create_service(
    prov: provider.LXDProvider | None = None,
    **kwargs: typing.Any,
) -> service.LXDService:
    values = SERVICE_VALUES_DICT.copy()
    values.update(kwargs)
    uuid_ = str(uuid.uuid4())
    if prov is None:
        prov = create_patched_provider()
    return service.LXDService(
        environment=environment.Environment.private_environment(uuid_),
        provider=prov,
        values=values,
        uuid=uuid_,
    )


def create_publication(srv: service.LXDService | None = None) -> publication.LXDPublication:
    uuid_ = str(uuid.uuid4())
    pub = publication.LXDPublication(
        environment=environment.Environment.private_environment(uuid_),
        service=srv or create_service(),
        revision=1,
        servicepool_name="pool",
        uuid=uuid_,
    )
    pub._name = "UDS-Pub-pool-v1"
    return pub


def create_userservice(
    srv: service.LXDService | None = None, image: str = "f" * 64
) -> deployment.LXDUserService:
    srv = srv or create_service()
    pub = create_publication(srv)
    pub._vmid = image
    uuid_ = str(uuid.uuid4())
    return deployment.LXDUserService(
        environment=environment.Environment.private_environment(uuid_),
        service=srv,
        publication=pub,
        uuid=uuid_,
    )


def create_service_fixed(
    prov: provider.LXDProvider | None = None, **kwargs: typing.Any
) -> service_fixed.LXDServiceFixed:
    values = SERVICE_FIXED_VALUES_DICT.copy()
    values.update(kwargs)
    uuid_ = str(uuid.uuid4())
    if prov is None:
        prov = create_patched_provider()
    return service_fixed.LXDServiceFixed(
        environment=environment.Environment.private_environment(uuid_),
        provider=prov,
        values=values,
        uuid=uuid_,
    )


def create_userservice_fixed(
    srv: service_fixed.LXDServiceFixed | None = None,
) -> deployment_fixed.LXDUserServiceFixed:
    uuid_ = str(uuid.uuid4())
    return deployment_fixed.LXDUserServiceFixed(
        environment=environment.Environment.private_environment(uuid_),
        service=srv or create_service_fixed(),
        uuid=uuid_,
    )
