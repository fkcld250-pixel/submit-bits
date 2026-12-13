import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.request import Request

from scripts import ci_vpn_admin_status as admin

HEADER = '<tr><th>Common Name</th><th>Real Address</th><th>VPN Address</th><th>Bytes Sent Received</th><th>Connection Duration</th><th>Block</th></tr>'
ROW = '<tr><td>alice &amp; laptop</td><td>203.0.113.8:1234</td><td>192.168.3.8</td><td>1KB<br />2KB</td><td>1 day, 0:20:30</td><td><button>Block</button></td></tr>'


def table(rows=ROW):
    return '<table id="box-current-users-table"><thead>' + HEADER + '</thead><tbody>' + rows + '</tbody></table>'


class VPNAdminStatusTests(unittest.TestCase):
    def test_extract_embedded_ca(self):
        config = 'client\n<ca>\nCERTIFICATE DATA\n</ca>\nremote test'
        self.assertEqual(admin.embedded_ca(config), 'CERTIFICATE DATA\n')
        self.assertIsNone(admin.embedded_ca('client\nremote test'))

    def test_current_users_table(self):
        clients = admin.parse_current_users(table())
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0]['commonname'], 'alice & laptop')
        self.assertEqual(clients[0]['virtual_ipv4_address'], '192.168.3.8')
        self.assertEqual(clients[0]['bytes_sent_received'], '1KB 2KB')
        self.assertEqual(clients[0]['connection_duration'], '1 day, 0:20:30')

    def test_empty_recognized_table_is_valid(self):
        self.assertEqual(admin.parse_current_users(table('')), [])

    def test_login_or_unrelated_page_is_not_empty_success(self):
        for html in ('<html>Admin Login</html>', '<table><tr><td>x</td></tr></table>', table().replace('VPN Address', 'Something Else')):
            with self.subTest(html=html), self.assertRaises(ValueError):
                admin.parse_current_users(html)

    def test_malformed_row_fails(self):
        for row in (ROW.replace('192.168.3.8', 'invalid'), '<tr><td>Only one field</td></tr>'):
            with self.assertRaises(ValueError):
                admin.parse_current_users(table(row))

    def test_redirect_origin(self):
        handler = admin.SameOriginRedirect()
        req = Request(admin.ADMIN_BASE)
        self.assertIsNotNone(handler.redirect_request(req, None, 302, '', {}, '/admin/status_overview'))
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, '', {}, 'https://other.invalid/admin/')

    def test_missing_credentials_is_failure_and_report_is_private(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict('os.environ', {}, clear=True):
            out = Path(temp)
            status, count, matches = admin.run(out, out / 'hosts.txt')
            self.assertEqual((status, count, matches), ('missing_admin_secret', 0, 0))
            self.assertEqual((out / 'vpn-admin-status.json').stat().st_mode & 0o777, 0o600)

    def test_success_and_reconcile(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict('os.environ', {'VPN_ADMIN_USERNAME': 'test', 'VPN_ADMIN_PASSWORD': 'secret'}):
            out = Path(temp)
            scan = out / 'hosts.txt'
            with patch.object(admin, 'fetch_clients', return_value=admin.parse_current_users(table())):
                self.assertEqual(admin.run(out, scan, insecure=True), ('ok', 1, 0))
            scan.write_text('Active hosts detected:\n192.168.3.8\n192.168.3.9\n')
            self.assertEqual(admin.reconcile(out, scan), ('ok', 1, 1))
            result = json.loads((out / 'vpn-admin-status.json').read_text())
            self.assertFalse(result['tls_verified'])
            self.assertTrue(result['vpn_clients'][0]['responds_in_route_scan'])
            self.assertEqual(result['scan_host_count'], 2)
            self.assertNotIn('secret', (out / 'vpn-admin-status.json').read_text())

    def test_main_returns_nonzero_on_query_failure(self):
        args = ['ci_vpn_admin_status.py', '--output-dir', '/tmp/unused', '--scan-report', '/tmp/unused/hosts']
        with patch('sys.argv', args), patch.object(admin, 'run', return_value=('connection_error', 0, 0)):
            self.assertEqual(admin.main(), 1)


if __name__ == '__main__':
    unittest.main()
