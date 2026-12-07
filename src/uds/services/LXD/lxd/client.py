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
import hashlib
import logging
import os
import re
import shutil
import ssl
import tempfile
import typing
import urllib.parse

import requests
import requests.adapters
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from uds.core import consts
from uds.core.util import security

from . import exceptions
from . import types

logger: logging.Logger = logging.getLogger(__name__)

# Description of every instance this provider creates (hidden from the template and machine choices)
CLONE_DESCRIPTION: typing.Final[str] = "UDS linked clone"
# Instance config key holding the UUID of the UDS service that created a clone. Several brokers or
# services can share a project (and, by mistake, a MAC range): only this tells whose clone it is.
# Limitation: a broker restored from another one's database has the same service UUIDs, and so
# takes that broker's clones (and images, IMAGE_OWNER_KEY) as its own.
CLONE_OWNER_KEY: typing.Final[str] = "user.uds.service"
# Image property holding the UUID of the UDS publication that published an image. Publication names
# repeat across brokers and pools ("UDS-Pub-<pool>-v<revision>"): only this tells whose image it is.
IMAGE_OWNER_KEY: typing.Final[str] = "uds.publication"

# Texts of LXD errors that have no specific status code
_QUOTA_MARKERS: typing.Final[tuple[str, ...]] = ("maximum aggregate value", "reached maximum")
_BUSY_MARKERS: typing.Final[tuple[str, ...]] = ("is busy",)
# 'Reached maximum aggregate value "1000GiB" for "limits.disk" in project "uds"'
_QUOTA_LIMIT_RE: typing.Final[re.Pattern[str]] = re.compile(r'"(limits\.[\w.-]+)"')
_QUOTA_PROJECT_RE: typing.Final[re.Pattern[str]] = re.compile(r'in project "([^"]*)"')


class TLSMode(enum.StrEnum):
    """
    How the server certificate is verified. Precedence: PINNED > CUSTOM_CA > SYSTEM > INSECURE.
    """

    PINNED = "pinned"  # exact server certificate, by SHA-256 fingerprint
    CUSTOM_CA = "custom_ca"  # chain and hostname, against the given CA certificate(s) only
    SYSTEM = "system"  # chain and hostname, against the system trust store
    INSECURE = "insecure"  # no verification at all

    @staticmethod
    def select(*, verify_ssl: bool, ca_certificate: str, server_fingerprint: str) -> "TLSMode":
        """
        The mode for a provider configuration (see the class docstring for the precedence).
        """
        if server_fingerprint.strip():
            return TLSMode.PINNED
        if not verify_ssl:
            return TLSMode.INSECURE
        if ca_certificate.strip():
            return TLSMode.CUSTOM_CA
        return TLSMode.SYSTEM

    def verifies_chain(self) -> bool:
        """
        True if the TLS library checks the chain and host name (the pin is checked by urllib3).
        """
        return self in (TLSMode.CUSTOM_CA, TLSMode.SYSTEM)


def normalize_fingerprint(fingerprint: str) -> str:
    """
    "AB:cd:..." or "ab cd ..." -> 64 lower-case hex digits.
    Raises ValueError if the result is not a SHA-256 fingerprint.
    """
    value = re.sub(r"[\s:]", "", fingerprint).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("the server fingerprint must be a SHA-256 hash (64 hexadecimal digits)")
    return value


def is_quota_message(message: str) -> bool:
    """
    True if an LXD error text is a project limit refusal.
    """
    lower = message.lower()
    return any(marker in lower for marker in _QUOTA_MARKERS)


def quota_details(message: str) -> tuple[str, str]:
    """
    (limit, project) named by an LXD quota refusal, "" for what it does not name.
    'Reached maximum number of instances in project "p"' is limits.instances.
    """
    limit = _QUOTA_LIMIT_RE.search(message)
    project = _QUOTA_PROJECT_RE.search(message)
    if limit is None and "number of instances" in message.lower():
        return "limits.instances", project[1] if project else ""
    return (limit[1] if limit else "", project[1] if project else "")


def _segment(value: str) -> str:
    """
    "value" quoted as one URL path segment: a "/", "?" or "#" in a name cannot change the endpoint.
    "", "." and ".." are refused: quoting leaves them, and URL normalisation would remove them.
    """
    if value in ("", ".", ".."):
        raise exceptions.LXDError(f"Invalid LXD object name: {value!r}")
    return urllib.parse.quote(value, safe="")


def certificate_matches_key(cert: str, key: str) -> bool:
    """
    True if "cert" and the unencrypted "key" (both PEM) are a pair.
    """
    # Not security.check_certificate_matches_private_key(): it is RSA only, and LXD's own client
    # certificates are ECDSA
    spki = serialization.PublicFormat.SubjectPublicKeyInfo
    der = serialization.Encoding.DER
    try:
        cert_public = x509.load_pem_x509_certificate(cert.encode()).public_key()
        key_public = serialization.load_pem_private_key(key.encode(), password=None).public_key()
    except (ValueError, TypeError):
        return False
    return cert_public.public_bytes(der, spki) == key_public.public_bytes(der, spki)


def _is_certificate_error(message: str) -> bool:
    """
    True if a TLS failure is about certificates (verification, pin, rejected client certificate),
    False for transport failures during the handshake.
    """
    message = message.lower()
    return "certificate" in message or "fingerprint" in message or "hostname mismatch" in message


def _write_private(directory: str, name: str, content: str) -> str:
    path = os.path.join(directory, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(content)
    return path


def create_ssl_context(
    *, mode: TLSMode, client_cert: str, client_key: str, ca_certificate: str = ""
) -> ssl.SSLContext:
    """
    Builds the client TLS context: server verification according to "mode" and the client identity.

    The key is loaded into the context and is never left on disk: ssl only loads a certificate
    chain from files, so cert and key are written to a fresh 0700 directory (files 0600,
    O_EXCL|O_NOFOLLOW) that is removed as soon as they are loaded.
    """
    if mode is TLSMode.CUSTOM_CA:
        # Trust only the given CA(s). create_client_sslcontext() would add them to the system
        # store, so build an empty-store context with the same protocol bounds.
        bounds = security.create_client_sslcontext(verify=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # CERT_REQUIRED + host name check
        context.minimum_version = bounds.minimum_version
        context.maximum_version = bounds.maximum_version
        context.load_verify_locations(cadata=ca_certificate.strip())
    else:
        # PINNED and INSECURE disable chain/host name checks here; PINNED is enforced by urllib3
        # (assert_fingerprint) on every connection, see _LXDAdapter
        context = security.create_client_sslcontext(verify=mode is TLSMode.SYSTEM)
    # On a RAM file system when there is one: nothing is left on a disk even if the process dies
    # before the directory is removed
    ram = "/dev/shm"  # nosec: private 0700 directory, files O_EXCL|O_NOFOLLOW, removed below
    directory = tempfile.mkdtemp(prefix="uds-lxd-", dir=ram if os.access(ram, os.W_OK) else None)
    try:
        cert_path = _write_private(directory, "client.crt", client_cert.strip() + "\n")
        key_path = _write_private(directory, "client.key", client_key.strip() + "\n")
        context.load_cert_chain(cert_path, key_path)
    finally:
        shutil.rmtree(directory, ignore_errors=True)
    return context


class _LXDAdapter(requests.adapters.HTTPAdapter):
    """
    Transport adapter whose TLS behaviour is defined by our SSLContext and fingerprint pin.
    Not security.secure_requests_session(): it takes neither a client certificate nor a pin.

    cert_verify() is disabled: requests would otherwise load its own CA bundle (certifi) into the
    connection when verifying, widening a CA-only trust store. The session's "verify" flag still
    selects CERT_REQUIRED or CERT_NONE, matching the context.
    """

    def __init__(self, ssl_context: ssl.SSLContext, fingerprint: str) -> None:
        self._ssl_context = ssl_context
        self._fingerprint = fingerprint
        super().__init__()

    @typing.override
    def init_poolmanager(self, *args: typing.Any, **kwargs: typing.Any) -> None:
        kwargs["ssl_context"] = self._ssl_context
        if self._fingerprint:
            kwargs["assert_fingerprint"] = self._fingerprint
        super().init_poolmanager(*args, **kwargs)  # pyright: ignore[reportUnknownMemberType]

    @typing.override
    def cert_verify(self, conn: typing.Any, url: str, verify: bool | str, cert: typing.Any) -> None:
        """
        Nothing to do: verification is fully configured by the pool manager arguments.
        """


@dataclasses.dataclass
class LXDClient:
    """
    Small LXD REST API client, scoped to one project.

    Every request carries "?project=<project>" (no method can address another project, even if
    the certificate were allowed to). Mutating calls return the LXD background operation without
    waiting for it: the user service checkers poll get_operation().
    """

    endpoint: str
    project: str
    client_cert: str
    client_key: str = dataclasses.field(repr=False)
    verify_ssl: bool = True
    ca_certificate: str = ""
    server_fingerprint: str = ""
    target: str = ""  # cluster member for new instances, "" lets LXD choose
    timeout: int = 30  # seconds, for every request

    _session: requests.Session | None = dataclasses.field(default=None, init=False, repr=False)

    @property
    def tls_mode(self) -> TLSMode:
        """
        How this client verifies the server.
        """
        return TLSMode.select(
            verify_ssl=self.verify_ssl,
            ca_certificate=self.ca_certificate,
            server_fingerprint=self.server_fingerprint,
        )

    @property
    def session(self) -> requests.Session:
        """
        The HTTPS session, created on first use with the TLS context of the configuration.
        Raises LXDAuthError if the TLS configuration (client certificate, key, CA, pin) is invalid.
        """
        if self._session is None:
            mode = self.tls_mode
            if mode is TLSMode.INSECURE:
                logger.warning(
                    "LXD %s: server certificate verification is DISABLED (Verify SSL off, no pin)",
                    self.endpoint,
                )
            try:
                context = create_ssl_context(
                    mode=mode,
                    client_cert=self.client_cert,
                    client_key=self.client_key,
                    ca_certificate=self.ca_certificate,
                )
                pin = ""
                if mode is TLSMode.PINNED:
                    pin = normalize_fingerprint(self.server_fingerprint)
            except (ssl.SSLError, ValueError) as e:  # Unloadable PEM, CA or fingerprint
                raise exceptions.LXDAuthError(f"Invalid TLS configuration for LXD: {e}") from None
            session = requests.Session()
            session.verify = mode.verifies_chain()
            # REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE would replace "verify" with a bundle path, which
            # urllib3 then adds to the context: the trust must come from this configuration only
            session.trust_env = False
            session.mount("https://", _LXDAdapter(context, pin))
            session.headers.update({"User-Agent": consts.system.USER_AGENT})
            self._session = session
        return self._session

    def close(self) -> None:
        """
        Closes the HTTPS session (its pooled connections); the next request opens a new one.
        """
        if self._session is not None:
            self._session.close()
            self._session = None

    def cache_key(self) -> str:
        """
        Key for cached results of this client: changes with the endpoint, project or identity.
        """
        identity = f"{self.endpoint}\x00{self.project}\x00{self.client_cert}\x00{self.target}"
        return hashlib.sha256(identity.encode()).hexdigest()

    # Transport
    def _url(self, path: str, params: dict[str, str] | None = None) -> str:
        query = {"project": self.project} | (params or {})
        return f"{self.endpoint.rstrip('/')}{path}?{urllib.parse.urlencode(query)}"

    @staticmethod
    def _raise_for(status_code: int, message: str) -> typing.NoReturn:
        if is_quota_message(message):
            raise exceptions.LXDQuotaError(message, status_code)
        if any(marker in message.lower() for marker in _BUSY_MARKERS):
            raise exceptions.LXDBusyError(message, status_code)
        if status_code in (401, 403):
            raise exceptions.LXDAuthError(message, status_code)
        if status_code == 404:
            raise exceptions.LXDNotFoundError(message, status_code)
        if status_code == 409:
            raise exceptions.LXDAlreadyExistsError(message, status_code)
        if status_code in (429, 502, 503, 504):
            raise exceptions.LXDConnectionError(message, status_code)
        raise exceptions.LXDError(message, status_code)

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, typing.Any] | None = None,
        params: dict[str, str] | None = None,
    ) -> dict[str, typing.Any]:
        """
        Performs a request and returns the decoded LXD response envelope.
        """
        session = self.session  # Outside the try: its own errors are about the configuration
        try:
            response = session.request(
                method,
                self._url(path, params),
                json=body,
                timeout=self.timeout,
            )
        except requests.exceptions.SSLError as e:
            if not _is_certificate_error(str(e)):  # A reset during the handshake: transient
                raise exceptions.LXDConnectionError(
                    f"TLS connection to LXD at {self.endpoint} failed: {e}",
                ) from None
            # A certificate problem does not fix itself: fail now, do not retry for a day
            raise exceptions.LXDAuthError(
                f"TLS error talking to LXD at {self.endpoint}: {e}",
            ) from None
        except (
            requests.exceptions.InvalidURL,
            requests.exceptions.InvalidHeader,
            requests.exceptions.InvalidJSONError,
        ) as e:  # The request itself cannot be sent: retrying does not help
            raise exceptions.LXDError(f"Invalid request to LXD at {self.endpoint}: {e}") from None
        except requests.exceptions.RequestException as e:
            raise exceptions.LXDConnectionError(
                f"Cannot reach LXD at {self.endpoint}: {e}",
            ) from None
        try:
            data = types.as_dict(response.json())
        except ValueError:
            self._raise_for(
                response.status_code,
                f"Invalid LXD answer (HTTP {response.status_code})",
            )
        if response.status_code >= 400 or data.get("type") == "error":
            try:
                status_code = int(data.get("error_code") or response.status_code)
            except (TypeError, ValueError):  # Malformed error body: the HTTP status tells
                status_code = response.status_code
            self._raise_for(
                status_code,
                str(data.get("error") or f"HTTP {response.status_code}"),
            )
        return data

    def _get(self, path: str, params: dict[str, str] | None = None) -> typing.Any:
        return self._request("GET", path, params=params).get("metadata")

    def _async(
        self,
        method: str,
        path: str,
        body: dict[str, typing.Any] | None = None,
        params: dict[str, str] | None = None,
    ) -> types.Operation:
        data = self._request(method, path, body=body, params=params)
        if data.get("type") != "async":
            return types.Operation(status=types.OperationStatus.SUCCESS)  # Done synchronously
        return types.Operation.from_dict(types.as_dict(data.get("metadata")))

    # Server
    def test(self) -> str:
        """
        Checks that the server trusts our certificate and that the project is visible.
        Returns a short description of the server. Raises on failure.
        """
        server = types.as_dict(self._get("/1.0"))
        if server.get("auth") != "trusted":
            raise exceptions.LXDAuthError("The client certificate is not trusted by the LXD server")
        self._get(f"/1.0/projects/{_segment(self.project)}")
        environment = types.as_dict(server.get("environment"))
        version = environment.get("server_version", "?")
        return f"LXD {version} ({environment.get('server_name', '?')})"

    # Instances
    def list_instances(self) -> list[types.Instance]:
        """
        All the instances of the project, with their expanded configuration.
        """
        instances = types.as_list(self._get("/1.0/instances", {"recursion": "1"}))
        return [types.Instance.from_dict(types.as_dict(i)) for i in instances]

    def get_instance(self, name: str) -> types.Instance:
        """
        Raises LXDNotFoundError if the instance does not exist.
        """
        instance = self._get(f"/1.0/instances/{_segment(name)}")
        return types.Instance.from_dict(types.as_dict(instance))

    def get_instance_full(self, name: str) -> types.InstanceFull:
        """
        The instance with its state and snapshots, in one request (recursion=1).
        Raises LXDNotFoundError if the instance does not exist.
        """
        data = self._get(f"/1.0/instances/{_segment(name)}", {"recursion": "1"})
        return types.InstanceFull.from_dict(types.as_dict(data))

    def get_state(self, name: str) -> types.InstanceState:
        """
        Raises LXDNotFoundError if the instance does not exist.
        """
        state = self._get(f"/1.0/instances/{_segment(name)}/state")
        return types.InstanceState.from_dict(types.as_dict(state))

    def create_instance(
        self,
        name: str,
        *,
        image: str,
        instance_type: types.InstanceType,
        profiles: list[str],
        devices: dict[str, dict[str, str]],
        owner: str,
    ) -> types.Operation:
        """
        Creates (does not start) an instance from a project-local image fingerprint, marked with
        CLONE_DESCRIPTION and owned (CLONE_OWNER_KEY) by "owner".
        """
        body: dict[str, typing.Any] = {
            "name": name,
            "type": instance_type.value,
            "description": CLONE_DESCRIPTION,
            "config": {CLONE_OWNER_KEY: owner},
            "profiles": profiles,
            "devices": devices,
            "source": {"type": "image", "fingerprint": image},
        }
        target = {"target": self.target} if self.target else None
        return self._async("POST", "/1.0/instances", body, target)

    def _change_state(self, name: str, action: str, *, force: bool = False) -> types.Operation:
        body = {"action": action, "force": force, "timeout": 30}
        return self._async("PUT", f"/1.0/instances/{_segment(name)}/state", body)

    def start(self, name: str) -> types.Operation:
        """
        Starts the instance (background operation).
        """
        return self._change_state(name, "start")

    def stop(self, name: str, *, force: bool = True) -> types.Operation:
        """
        Stops the instance; without "force", asks the guest to shut down (30 s) first.
        """
        return self._change_state(name, "stop", force=force)

    # Snapshots (fixed machines). The names are read through the instance (recursion=1): a
    # restricted certificate may be refused the /instances/<name>/snapshots endpoints while it can
    # create and restore snapshots, see
    # https://documentation.ubuntu.com/lxd/en/latest/explanation/authorization/#restricted-tls-certificates
    def snapshot_names(self, name: str) -> list[str]:
        """
        Names of the snapshots of the instance. Raises LXDNotFoundError if it does not exist.
        """
        return self.get_instance_full(name).snapshots

    def create_snapshot(self, name: str, snapshot: str) -> types.Operation:
        """
        Takes a stateless snapshot of the instance (background operation).
        """
        body = {"name": snapshot, "stateful": False}
        return self._async("POST", f"/1.0/instances/{_segment(name)}/snapshots", body)

    def restore_snapshot(self, name: str, snapshot: str) -> types.Operation:
        """
        Restores a snapshot (background operation). The instance must be stopped: LXD refuses to
        restore a running container to a restricted certificate.
        """
        return self._async("PUT", f"/1.0/instances/{_segment(name)}", {"restore": snapshot})

    def delete_instance(self, name: str) -> types.Operation:
        """
        Deletes a stopped instance (background operation).
        """
        return self._async("DELETE", f"/1.0/instances/{_segment(name)}")

    # Profiles and networks
    def list_profiles(self) -> list[str]:
        """
        Names of the profiles of the project.
        """
        return [types.last_path_item(str(url)) for url in types.as_list(self._get("/1.0/profiles"))]

    def get_profile_devices(self, name: str) -> dict[str, dict[str, str]]:
        """
        Devices defined by a profile.
        """
        profile = types.as_dict(self._get(f"/1.0/profiles/{_segment(name)}"))
        devices = types.as_dict(profile.get("devices"))
        return {device: types.as_str_dict(value) for device, value in devices.items()}

    def list_leases(self, network: str) -> list[types.Lease]:
        """
        DHCP leases of a managed network of the project.
        """
        leases = types.as_list(self._get(f"/1.0/networks/{_segment(network)}/leases"))
        return [types.Lease.from_dict(types.as_dict(lease)) for lease in leases]

    # Images
    def publish_image(self, source: str, description: str, owner: str) -> types.Operation:
        """
        Publishes a stopped instance as a project-local image (lxc publish), owned
        (IMAGE_OWNER_KEY) by "owner". The fingerprint is in the metadata of the finished operation.
        """
        body: dict[str, typing.Any] = {
            "source": {"type": "instance", "name": source},
            "properties": {"description": description, IMAGE_OWNER_KEY: owner},
            "public": False,
            # Same storage pool: nothing gained by compressing (a Windows image takes minutes)
            "compression_algorithm": "none",
        }
        return self._async("POST", "/1.0/images", body)

    def find_image(self, owner: str) -> str:
        """
        Fingerprint of the project image owned (IMAGE_OWNER_KEY) by "owner", or "" (always "" for
        an empty "owner": an untagged image is nobody's).
        """
        if not owner:
            return ""
        for image in types.as_list(self._get("/1.0/images", {"recursion": "1"})):
            data = types.as_dict(image)
            if types.as_dict(data.get("properties")).get(IMAGE_OWNER_KEY) == owner:
                return str(data.get("fingerprint") or "")
        return ""

    def get_image(self, fingerprint: str) -> types.Image:
        """
        Raises LXDNotFoundError if the project has no such image.
        """
        image = self._get(f"/1.0/images/{_segment(fingerprint)}")
        return types.Image.from_dict(types.as_dict(image))

    def image_exists(self, fingerprint: str) -> bool:
        """
        True if the project has the image.
        """
        try:
            self.get_image(fingerprint)
        except exceptions.LXDNotFoundError:
            return False
        return True

    def delete_image(self, fingerprint: str) -> types.Operation:
        """
        Deletes an image (background operation).
        """
        return self._async("DELETE", f"/1.0/images/{_segment(fingerprint)}")

    # Operations
    def get_operation(self, operation_id: str) -> types.Operation:
        """
        Raises LXDNotFoundError if LXD no longer knows the operation (expired, or LXD restarted).
        """
        operation = self._get(f"/1.0/operations/{_segment(operation_id)}")
        return types.Operation.from_dict(types.as_dict(operation))

    def running_operations_on(self, name: str) -> list[types.Operation]:
        """
        Background operations of the project still running on instance "name".
        """
        by_status = types.as_dict(self._get("/1.0/operations", {"recursion": "1"}))
        operations = [
            types.Operation.from_dict(types.as_dict(operation))
            for group in by_status.values()
            for operation in types.as_list(group)
        ]
        return [op for op in operations if op.is_running() and name in op.instances]
