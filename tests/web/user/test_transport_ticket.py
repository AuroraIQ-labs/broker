"""
Tests for the transport-ticket update endpoint ownership binding.
"""

import json
import pickle
import typing

from django.urls import reverse

from uds import models

from ...fixtures import services as services_fixtures
from ...utils.web import test


class TransportTicketUpdateTest(test.WEBTestCase):
    """Only the ticket owner may update a standard transport ticket."""

    @typing.override
    def setUp(self) -> None:
        super().setUp()
        self.owner = self.plain_users[0]
        self.attacker = self.plain_users[1]

    def _make_ticket(self) -> str:
        data = {
            "service": "A0000000-0000-0000-0000-000000000000",
            "transport": "T0000000-0000-0000-0000-000000000000",
            "user": self.owner.uuid,
            "password": b"original-encrypted",
        }
        return models.TicketStore.create(data)

    def _update(self, ticket_id: str, scrambler: str) -> "typing.Any":
        return self.client.post(
            reverse(
                "webapi.transport.update_transport_ticket",
                kwargs={"ticket_id": ticket_id, "scrambler": scrambler},
            ),
            data=json.dumps({"username": "attacker-user", "password": "attacker-pass", "domain": "EVIL"}),
            content_type="application/json",
        )

    def test_other_user_cannot_update_standard_ticket(self) -> None:
        ticket_id = self._make_ticket()
        self.login(user=self.attacker, as_admin=False)

        response = self._update(ticket_id, "a" * 32)
        self.assertEqual(response.status_code, 200, response.content)

        stored = models.TicketStore.objects.get(uuid=ticket_id)
        data = pickle.loads(stored.data)  # server-generated ticket data
        self.assertNotIn("username", data)
        self.assertNotIn("domain", data)
        self.assertEqual(data["user"], self.owner.uuid)

    def test_owner_can_update_standard_ticket(self) -> None:
        ticket_id = self._make_ticket()
        self.login(user=self.owner, as_admin=False)

        response = self._update(ticket_id, "a" * 32)
        self.assertEqual(response.status_code, 200, response.content)

        stored = models.TicketStore.objects.get(uuid=ticket_id)
        data = pickle.loads(stored.data)  # server-generated ticket data
        self.assertEqual(data.get("username"), "attacker-user")
        self.assertEqual(data.get("domain"), "EVIL")


class SsoCredentialTicketUpdateTest(test.WEBTestCase):
    """
    SSO credential tokens (convert_to_credential_token) carry no ``user`` key:
    their row owner is the userservice uuid, and only the user assigned to
    that user service may update them (finding 13).
    """

    @typing.override
    def setUp(self) -> None:
        super().setUp()
        self.owner = self.plain_users[0]
        self.attacker = self.plain_users[1]
        provider = services_fixtures.create_db_provider()
        self.userservice = services_fixtures.create_db_one_assigned_userservice(
            provider, self.owner, self.owner.groups.all(), "managed"
        )

    def _make_credential_ticket(self) -> str:
        from uds.core.managers import crypto

        key = crypto.CryptoManager.manager().random_string(32, punctuation=False)
        data = {
            "username": crypto.CryptoManager.manager().encrypt_field_b64("user", key, 1),
            "password": crypto.CryptoManager.manager().encrypt_field_b64("pass", key, 2),
            "domain": crypto.CryptoManager.manager().encrypt_field_b64("", key, 3),
        }
        return models.TicketStore.create(data=data, owner=self.userservice.uuid, validity=120)

    def _update(self, ticket_id: str, scrambler: str) -> "typing.Any":
        return self.client.post(
            reverse(
                "webapi.transport.update_transport_ticket",
                kwargs={"ticket_id": ticket_id, "scrambler": scrambler},
            ),
            data=json.dumps({"username": "new-user", "password": "new-pass"}),
            content_type="application/json",
        )

    def test_assigned_user_can_update_credential_ticket(self) -> None:
        ticket_id = self._make_credential_ticket()
        self.login(user=self.owner, as_admin=False)
        response = self._update(ticket_id, "b" * 32)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertIn(b"OK", response.content)

    def test_other_user_cannot_update_credential_ticket(self) -> None:
        ticket_id = self._make_credential_ticket()
        self.login(user=self.attacker, as_admin=False)
        response = self._update(ticket_id, "b" * 32)
        self.assertEqual(response.status_code, 200, response.content)
        # Refused: the stored data must not contain the attacker's values.
        data = models.TicketStore.get(ticket_id, owner=self.userservice.uuid)
        self.assertNotIn("new-user", str(data))
