#
# Copyright (c) 2026 Virtual Cable S.L.U.
# All rights reserved.
#
"""Tests for TunnelTicketRemote format validation."""

from uds.core.types.tickets import TunnelTicketRemote

from ...utils.test import UDSTestCase


class TunnelTicketRemoteValidationTest(UDSTestCase):
    """Format-only validation of tunnel remote destinations."""

    def test_valid_ips_and_hosts_accepted(self) -> None:
        for host in ("192.168.1.10", "2001:db8::1", "myhost", "example.com"):
            with self.subTest(host=host):
                remote = TunnelTicketRemote(host, 1234)
                self.assertEqual(remote.host, host)

    def test_empty_host_allowed(self) -> None:
        # Empty means "fill with the userservice known ip" at creation time
        remote = TunnelTicketRemote("", 1234)
        self.assertEqual(remote.host, "")

    def test_invalid_hosts_rejected(self) -> None:
        for host in (
            "x" * 300,  # oversized single label
            "http://evil.com/x",  # url, not a host
            "bad host",  # space
            "host|inj",  # metacharacter
        ):
            with self.subTest(host=host), self.assertRaises(ValueError):
                TunnelTicketRemote(host, 1234)

    def test_invalid_ports_rejected(self) -> None:
        for port in (-1, 65536, 999999):
            with self.subTest(port=port), self.assertRaises(ValueError):
                TunnelTicketRemote("192.168.1.10", port)

    def test_port_zero_allowed(self) -> None:
        # from_dict uses port 0 as "unset" for old-format tickets
        remote = TunnelTicketRemote("192.168.1.10", 0)
        self.assertEqual(remote.port, 0)
