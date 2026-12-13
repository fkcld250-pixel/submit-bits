import unittest

from scripts.ci_vpn_admin_status import embedded_ca, normalize_clients


class VPNAdminStatusTests(unittest.TestCase):
    def test_extract_embedded_ca(self):
        config = "client\n<ca>\nCERTIFICATE DATA\n</ca>\nremote test"
        self.assertEqual(embedded_ca(config), "CERTIFICATE DATA\n")
        self.assertIsNone(embedded_ca("client\nremote test"))

    def test_normalize_clients_and_compare_scan(self):
        status = {
            "vpn_clients": [
                {
                    "username": "alice",
                    "real_address": "203.0.113.8:1234",
                    "virtual_ipv4_address": "10.8.0.2",
                    "daemon_id": "openvpn_1",
                    "client_id": 2,
                    "connected_since": "2026-12-13T00:00:00Z",
                },
                {"username": "bad-address", "virtual_ipv4_address": "not-an-ip"},
            ]
        }
        clients = normalize_clients(status, {"10.8.0.2"})
        self.assertEqual(clients[0]["virtual_ipv4_address"], "10.8.0.2")
        self.assertTrue(clients[0]["responds_in_route_scan"])
        self.assertIsNone(clients[1]["virtual_ipv4_address"])
        self.assertFalse(clients[1]["responds_in_route_scan"])


if __name__ == "__main__":
    unittest.main()
