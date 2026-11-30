#
# Copyright (c) 2026 Virtual Cable S.L.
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
#    * Neither the name of Virtual Cable S.L. nor the names of its contributors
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
Author: Adolfo Gómez, dkmaster at dkmon dot com
Author: Andres Schumann, aschumann at virtualcable dot es

Checks derived from live database state (models).

Grouped here because they all inspect stored configuration rows
(authenticators, user services, ...) rather than ``django.conf.settings``
or the admin-editable global config.
"""

import collections.abc
import typing

from django.db.models import Q
from django.utils.translation import gettext as _
from django.utils.translation import gettext_noop

from uds import models
from uds.core import consts, types
from uds.core.checks import AutomaticCheck, CheckOutcome
from uds.core.ui import gui

if typing.TYPE_CHECKING:
    from uds.core import auths


class SamlAssertionsSignedCheck(AutomaticCheck):
    """SAML authenticators not requiring signed assertions/messages."""

    id: typing.ClassVar[str] = "saml-assertions-signed"
    category: typing.ClassVar[types.checks.CheckCategory] = types.checks.CheckCategory.SECURITY
    description: typing.ClassVar[str] = gettext_noop(
        "Verifies that every SAML authenticator requires signed assertions or signed messages. "
        "Without a signature, a forged response could be accepted if the IdP is misconfigured. "
        "Enable one of the two options in the listed authenticators."
    )

    @typing.override
    def run(self) -> CheckOutcome:
        # Imported here to avoid loading authenticator modules (and their optional
        # dependencies) unless this check actually runs.
        from uds.auths.SAML import SAMLAuthenticator

        authenticator: models.Authenticator
        unsigned: list[str] = []
        found = False
        for authenticator in models.Authenticator.objects.all():
            if authenticator.get_type() is not SAMLAuthenticator:
                continue
            found = True
            instance = typing.cast("SAMLAuthenticator", authenticator.get_instance())
            if not (instance.want_assertions_signed.as_bool() or instance.want_messages_signed.as_bool()):
                unsigned.append(authenticator.name)

        if unsigned:
            return (
                types.checks.CheckSeverity.MEDIUM,
                False,
                _(
                    "SAML assertions are not required to be signed on: {unsigned}."
                    " Unsigned assertions can be forged against a misconfigured IdP."
                ).format(unsigned=", ".join(unsigned)),
                unsigned,
            )
        if found:
            return (
                types.checks.CheckSeverity.MEDIUM,
                True,
                _("All SAML authenticators require signed assertions or messages."),
            )
        return (
            types.checks.CheckSeverity.MEDIUM,
            True,
            _("No SAML authenticators configured."),
        )


class OldTokenUsedByActorCheck(AutomaticCheck):
    """User services still authenticating with the legacy uuid token flow."""

    id: typing.ClassVar[str] = "old-token-used-by-actor"
    category: typing.ClassVar[types.checks.CheckCategory] = types.checks.CheckCategory.SECURITY
    description: typing.ClassVar[str] = gettext_noop(
        "Looks for machines whose actor still authenticates with the old token, the one based on "
        "the user service id. Re-initialize the actor on the machines of the listed service pools "
        "so they move to the new token."
    )

    @typing.override
    def run(self) -> CheckOutcome:
        # A user service is considered "still using the legacy flow" when its token
        # has never been rotated (INVALID_TOKEN_PREFIX) AND the actor has
        # actually reported a version (i.e. an actor connected to it), which means it
        # is still authenticating with the old uuid-based token.
        legacy_actor_services = models.UserService.objects.filter(
            uuid__in=models.Properties.objects.filter(
                owner_type="userservice",
                key="actor_version",
            )
            .exclude(value="0.0.0")
            .values("owner_id"),
        ).filter(Q(token_hash__startswith=consts.auth.INVALID_TOKEN_PREFIX))

        affected_pools = (
            models.ServicePool.objects.filter(userServices__in=legacy_actor_services)
            .distinct()
            .order_by("name")
        )

        if affected_pools:
            affected = ", ".join(pool.name for pool in affected_pools)
            return (
                types.checks.CheckSeverity.MEDIUM,
                False,
                _(
                    "Service pools with actors still using the legacy uuid token flow: {affected}."
                    " Re-initialize affected actors to rotate them to the new token."
                ).format(affected=affected),
                [pool.name for pool in affected_pools],
            )
        return (
            types.checks.CheckSeverity.MEDIUM,
            True,
            _("No user services are using the legacy uuid actor token flow."),
        )


class NoMfaConfiguredCheck(AutomaticCheck):
    """Authenticators without MFA assigned."""

    id: typing.ClassVar[str] = "no-mfa-configured"
    category: typing.ClassVar[types.checks.CheckCategory] = types.checks.CheckCategory.SECURITY
    description: typing.ClassVar[str] = gettext_noop(
        "Verifies that at least one authenticator has multi-factor authentication (MFA) assigned; "
        "it only fails when none has. The details list the authenticators without MFA. Assign an "
        "MFA to the authenticators your users log in with."
    )

    @typing.override
    def run(self) -> CheckOutcome:
        # Informational by design: many environments deliberately run without
        # MFA (e.g. IP authenticators for large student populations), so this
        # is an inventory hint, not a weakness by itself.
        authenticators = list(models.Authenticator.objects.all())
        if not authenticators:
            return (
                types.checks.CheckSeverity.INFO,
                True,
                _("No authenticators configured (nothing to enforce MFA on)."),
            )
        without_mfa = [a.name for a in authenticators if a.mfa is None]
        if len(without_mfa) == len(authenticators):
            return (
                types.checks.CheckSeverity.INFO,
                False,
                _(
                    "No authenticator has MFA configured: {names}. Assign at least one MFA per authenticator."
                ).format(names=", ".join(without_mfa)),
                without_mfa,
            )
        return (
            types.checks.CheckSeverity.INFO,
            True,
            _("MFA coverage: {with_mfa}/{total} authenticators have MFA assigned.").format(
                with_mfa=len(authenticators) - len(without_mfa),
                total=len(authenticators),
            ),
            without_mfa,
        )


class IPAuthProxyUnrestrictedCheck(AutomaticCheck):
    """IP authenticators accepting forwarded ips from any peer."""

    id: typing.ClassVar[str] = "ipauth-proxy-unrestricted"
    category: typing.ClassVar[types.checks.CheckCategory] = types.checks.CheckCategory.SECURITY
    description: typing.ClassVar[str] = gettext_noop(
        "Verifies that IP authenticators with 'Accept proxy' enabled restrict the networks from which "
        "forwarded addresses are accepted. Without that restriction, any client can claim any ip "
        "(X-Forwarded-For header) and authenticate as it. Configure the trusted proxy networks on the "
        "listed authenticators."
    )

    @typing.override
    def run(self) -> CheckOutcome:
        from uds.auths.IP.authenticator import IPAuth

        problematic: list[str] = []
        found = False
        authenticator: models.Authenticator
        for authenticator in models.Authenticator.objects.all():
            if authenticator.get_type() is not IPAuth:
                continue
            found = True
            instance = typing.cast("IPAuth", authenticator.get_instance())
            trusted_networks = instance.trusted_proxies.value.strip()
            if instance.accepts_proxy.as_bool() and (not trusted_networks or trusted_networks == "*"):
                problematic.append(authenticator.name)

        if problematic:
            return (
                types.checks.CheckSeverity.HIGH,
                False,
                _(
                    "IP authenticators accepting forwarded addresses from any peer: {names}."
                    " Any client can claim any ip (X-Forwarded-For header) and authenticate as it."
                ).format(names=", ".join(problematic)),
                problematic,
            )
        if found:
            return (
                types.checks.CheckSeverity.HIGH,
                True,
                _("IP authenticators restrict forwarded addresses to the configured trusted proxies."),
            )
        return (
            types.checks.CheckSeverity.MEDIUM,
            True,
            _("No IP authenticators configured."),
        )


class ServerCertificatesExpiringCheck(AutomaticCheck):
    """Server certificates expired or expiring within 30 days."""

    id: typing.ClassVar[str] = "server-certificates-expiring"
    category: typing.ClassVar[types.checks.CheckCategory] = types.checks.CheckCategory.SECURITY
    description: typing.ClassVar[str] = gettext_noop(
        "Reads the certificates of the registered servers and warns when one has expired, expires "
        "within 30 days or cannot be read. Connections to a server with an expired certificate "
        "fail. Renew the certificate of the listed servers."
    )

    @typing.override
    def run(self) -> CheckOutcome:
        # Imported here to avoid pulling cryptography into the check module's
        # import-time surface unless this check actually runs.
        import datetime as _dt
        from cryptography import x509 as _x509

        now = _dt.datetime.now(_dt.UTC)
        horizon = now + _dt.timedelta(days=30)
        expired: list[str] = []
        expiring: list[str] = []

        qs = models.Server.objects.exclude(certificate="").exclude(certificate__isnull=True)
        for server in qs:
            cert_pem = server.certificate or ""
            if not cert_pem:
                continue
            # cryptography >= 42 returns not_valid_after_utc (tz-aware); older
            # versions return not_valid_after (naive). Handle both.
            try:
                cert = _x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
            except Exception:
                expired.append(
                    f"{server.hostname or server.register_username or server.properties.get('token_hint', server.uuid[:8])} (unparseable)"
                )
                continue
            try:
                expires_at = cert.not_valid_after_utc  # type: ignore[attr-defined]
            except AttributeError:
                expires_at = cert.not_valid_after
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=_dt.UTC)
            label = (
                server.hostname
                or server.register_username
                or server.properties.get("token_hint", server.uuid[:8])
            )
            if expires_at < now:
                expired.append(f"{label} (expired {expires_at.date()})")
            elif expires_at < horizon:
                expiring.append(f"{label} (expires {expires_at.date()})")

        if expired:
            return (
                types.checks.CheckSeverity.HIGH,
                False,
                _(
                    "{n} server certificate(s) have expired: {names}. Renew and rotate the affected servers."
                ).format(n=len(expired), names=", ".join(expired)),
                expired + expiring,
            )
        if expiring:
            return (
                types.checks.CheckSeverity.MEDIUM,
                False,
                _("{n} server certificate(s) expire within 30 days: {names}.").format(
                    n=len(expiring), names=", ".join(expiring)
                ),
                expiring,
            )
        return (
            types.checks.CheckSeverity.HIGH,
            True,
            _("No server certificates expire within the next 30 days."),
        )


class RestrainedServicePoolsCheck(AutomaticCheck):
    """Service pools currently in restrained state."""

    id: typing.ClassVar[str] = "restrained-service-pools"
    # Restraint is an operational symptom, not an exploitable weakness
    category: typing.ClassVar[types.checks.CheckCategory] = types.checks.CheckCategory.HEALTH
    description: typing.ClassVar[str] = gettext_noop(
        "Lists the service pools that UDS has restrained because too many of their machines "
        "failed in a short time. A restrained pool stops creating machines. Check the logs of the "
        "pool and its provider to find the cause."
    )

    @typing.override
    def run(self) -> CheckOutcome:
        from uds.core.types.states import State

        # ServicePool.restraineds_queryset is the canonical source (already used
        # by ``/system/overview``). Restraint usually means repeated failures
        # in RESTRAINT_TIME, which can be a symptom of broken images or
        # tampering.
        restrained = (
            models.ServicePool.restraineds_queryset()
            .filter(state=State.RESTRAINED)
            .values_list("name", flat=True)
        )
        names = sorted(set(restrained))
        if names:
            return (
                types.checks.CheckSeverity.INFO,
                False,
                _("{n} service pool(s) are currently restrained: {names}.").format(
                    n=len(names), names=", ".join(names)
                ),
                names,
            )
        return (
            types.checks.CheckSeverity.INFO,
            True,
            _("No service pools are currently restrained."),
        )


class AuthenticatorSslVerificationDisabledCheck(AutomaticCheck):
    """Authenticators that talk TLS without verifying the certificate of the other end."""

    id: typing.ClassVar[str] = "authenticator-ssl-verification-disabled"
    category: typing.ClassVar[types.checks.CheckCategory] = types.checks.CheckCategory.SECURITY
    description: typing.ClassVar[str] = gettext_noop(
        "Looks for LDAP authenticators that use SSL without verifying the server certificate, and "
        "SAML authenticators that download the IdP metadata over HTTPS without verifying it. "
        "Anyone able to intercept that traffic can impersonate the directory or the identity "
        "provider. Enable the verification and install the CA if it is an internal one."
    )

    @typing.override
    def run(self) -> CheckOutcome:
        # Imported here to avoid loading authenticator modules (and their optional
        # dependencies) unless this check actually runs.
        from uds.auths.RegexLdap import RegexLdap
        from uds.auths.SAML import SAMLAuthenticator
        from uds.auths.SimpleLDAP import SimpleLDAPAuthenticator

        # Registry of the TLS channels used by authenticators, so verifying
        # them is data-driven: register one (authenticator type, gate, field)
        # triple per channel and the loop below loads and checks every one.
        #   - auth_type: the Authenticator subclass this requirement applies to
        #   - applies: instance -> whether this TLS channel is actually used
        #     (the verification field is only relevant then)
        #   - verify_field: name of the boolean gui field that must be enabled
        #   - protects: what the verified channel protects (for messages)
        ssl_requirements: typing.Final[
            list[tuple[type[auths.Authenticator], collections.abc.Callable[[typing.Any], bool], str, str]]
        ] = [
            (
                SimpleLDAPAuthenticator,
                lambda instance: typing.cast("SimpleLDAPAuthenticator", instance).use_ssl.as_bool(),
                "verify_ssl",
                "the LDAP directory connection",
            ),
            (
                RegexLdap,
                lambda instance: typing.cast("RegexLdap", instance).use_ssl.as_bool(),
                "verify_ssl",
                "the LDAP directory connection",
            ),
            (
                SAMLAuthenticator,
                lambda instance: typing.cast("SAMLAuthenticator", instance).idp_metadata.value.startswith(
                    "https://"
                ),
                "verify_ssl",
                "the IdP metadata fetch",
            ),
        ]

        unverified: list[str] = []
        for authenticator in models.Authenticator.objects.all():
            auth_type = authenticator.get_type()
            for req_type, applies, verify_field, _protects in ssl_requirements:
                if auth_type is not req_type:
                    continue
                instance = authenticator.get_instance()
                if not applies(instance):
                    continue
                if not getattr(instance, verify_field).as_bool():
                    unverified.append(authenticator.name)

        if unverified:
            return (
                types.checks.CheckSeverity.MEDIUM,
                False,
                _(
                    "TLS certificate verification is disabled on: {names}."
                    " Anyone able to intercept the traffic can impersonate the directory or the identity provider."
                    " Enable the verification and install the CA if it is an internal one."
                ).format(names=", ".join(unverified)),
                unverified,
            )
        return (
            types.checks.CheckSeverity.MEDIUM,
            True,
            _("All authenticators using TLS verify the certificate of the other end."),
        )


_TRANSPORT_REACHABILITY_SWITCHES: typing.Final[tuple[str, ...]] = ("allow_ip_check",)


def _reachability_switch_is_off(transport: models.Transport, switch_name: str) -> bool:
    transport_type = transport.get_type()
    if not isinstance(getattr(transport_type, switch_name), gui.CheckBoxField):
        return False
    # Not get_instance(): it saves legacy data back to the database, and a check must only read.
    instance = transport_type(transport.get_environment(), None)
    instance.deserialize(transport.data)
    return not getattr(instance, switch_name).as_bool()


class TransportConnectivityCheckDisabledCheck(AutomaticCheck):
    """Transports that skip the pre-connection reachability check."""

    id: typing.ClassVar[str] = "transport-connectivity-check-disabled"
    category: typing.ClassVar[types.checks.CheckCategory] = types.checks.CheckCategory.SECURITY
    description: typing.ClassVar[str] = gettext_noop(
        "Looks for transports with the connectivity check disabled (degraded mode). UDS then skips the "
        "reachability test that the transport would otherwise run, and the "
        "pre-connect may not arrive. Enable it again unless the broker cannot reach the "
        "transport endpoints of the machines. Transports whose stored setting raises an error when read "
        "are listed too."
    )

    @typing.override
    def run(self) -> CheckOutcome:
        disabled: list[models.Transport] = []
        unreadable: list[models.Transport] = []
        for transport in models.Transport.objects.all().order_by("name"):
            try:
                if any(
                    _reachability_switch_is_off(transport, switch)
                    for switch in _TRANSPORT_REACHABILITY_SWITCHES
                ):
                    disabled.append(transport)
            except Exception:  # Stored data can be corrupt: report that row, keep scanning the others.
                unreadable.append(transport)

        details = [f"{transport.name} ({transport.uuid})" for transport in disabled] + [
            f"{transport.name} ({transport.uuid}): setting could not be read" for transport in unreadable
        ]
        if disabled:
            return (
                types.checks.CheckSeverity.MEDIUM,
                False,
                _(
                    "Connectivity check is disabled on: {names}. Disabling it can degrade the system: "
                    "connections are handed out without the reachability test that the transport "
                    "would otherwise run, and the pre-connect may not arrive."
                ).format(names=", ".join(transport.name for transport in disabled)),
                details,
            )
        if unreadable:
            return (
                types.checks.CheckSeverity.INFO,
                False,
                _("Could not read the connectivity check setting of: {names}.").format(
                    names=", ".join(transport.name for transport in unreadable)
                ),
                details,
            )
        return (
            types.checks.CheckSeverity.MEDIUM,
            True,
            _("No transport has the connectivity check disabled."),
        )
