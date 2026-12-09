#
# Copyright (c) 2026 Virtual Cable S.L.U.
# All rights reserved.
#
"""
Author: Janier Rodríguez, jrodriguez at virtualcable dot es
"""

import typing

from uds import models
from uds.core import types
from uds.core.util import objtype, permissions

from tests.fixtures import services as services_fixtures

from ..utils import rest


class ListingPermissionsTest(rest.test.RESTTestCase):
    @typing.override
    def setUp(self) -> None:
        super().setUp()
        transports = [services_fixtures.create_db_transport() for i in range(3)]
        self.hidden, self.visible = transports[0], transports[-1]
        permissions.add_user_permission(self.staffs[0], self.visible, types.permissions.PermissionType.READ)
        self.login(self.staffs[0], as_admin=False)

    def test_total_count_only_counts_readable_items(self) -> None:
        response = self.client.rest_get("transports/overview")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual([item["id"] for item in response.json()], [self.visible.uuid])
        self.assertEqual(response.headers["X-Total-Count"], "1")

    def test_first_page_is_filled_with_readable_items(self) -> None:
        response = self.client.rest_get("transports/overview?$top=1&$orderby=name")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual([item["id"] for item in response.json()], [self.visible.uuid])

    def test_position_of_unreadable_item_is_not_found(self) -> None:
        self.assertEqual(self.client.rest_get(f"transports/position/{self.hidden.uuid}").json(), -1)
        self.assertEqual(self.client.rest_get(f"transports/position/{self.visible.uuid}").json(), 0)

    def test_type_wide_grant_lists_every_item(self) -> None:
        models.Permissions.add_permission(
            user=self.staffs[0],
            object_type=objtype.ObjectType.TRANSPORT,
            permission=types.permissions.PermissionType.READ,
        )
        response = self.client.rest_get("transports/overview")
        self.assertEqual(response.headers["X-Total-Count"], str(models.Transport.objects.count()))

    def test_admin_lists_every_item(self) -> None:
        self.login()
        response = self.client.rest_get("transports/overview")
        self.assertEqual(response.headers["X-Total-Count"], str(models.Transport.objects.count()))
