"""Read the Access Server Admin Web UI from the temporary CI runner.

Credentials and session cookies stay in memory. Only the login form is submitted.
The Current Users table is read without changing VPN settings or connections.
"""
from __future__ import annotations

import argparse
import datetime as dt
from html.parser import HTMLParser
from http.cookiejar import CookieJar
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPCookieProcessor, HTTPSHandler, build_opener

ADMIN_BASE = "https://115.191.30.253:943/admin/"


class SameOriginRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urljoin(req.full_url, newurl)
        origin = urlsplit(ADMIN_BASE)
        dest = urlsplit(target)
        if (dest.scheme, dest.netloc) != (origin.scheme, origin.netloc):
            raise ValueError("unexpected cross-origin redirect")
        return super().redirect_request(req, fp, code, msg, headers, target)


def embedded_ca(config: str) -> str | None:
    match = re.search(r"(?ms)^<ca>\s*\n(.*?)^</ca>\s*$", config)
    return match.group(1).strip() + "\n" if match else None


def make_context(config: str, insecure: bool = False) -> ssl.SSLContext:
    if insecure:
        return ssl._create_unverified_context()
    context = ssl.create_default_context()
    ca = embedded_ca(config)
    if ca:
        context.load_verify_locations(cadata=ca)
    return context


class CurrentUsersParser(HTMLParser):
    """Parse the observed Access Server 2.14 Current Users table only."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.in_table = False
        self.found_table = False
        self.in_cell = False
        self.cell: list[str] = []
        self.row: list[str] = []
        self.rows: list[list[str]] = []

    def handle_starttag(self, tag, attrs):
        if tag == "table" and dict(attrs).get("id") == "box-current-users-table":
            self.in_table = self.found_table = True
        if not self.in_table:
            return
        if tag == "tr":
            self.row = []
        elif tag in ("td", "th"):
            self.cell = []
            self.in_cell = True
        elif tag == "br" and self.in_cell:
            self.cell.append(" ")

    def handle_data(self, data):
        if self.in_table and self.in_cell:
            self.cell.append(data)

    def handle_endtag(self, tag):
        if not self.in_table:
            return
        if tag in ("td", "th") and self.in_cell:
            self.row.append(" ".join("".join(self.cell).split()))
            self.in_cell = False
        elif tag == "tr" and self.row:
            self.rows.append(self.row)
        elif tag == "table":
            self.in_table = False


def parse_current_users(html: str) -> list[dict]:
    parser = CurrentUsersParser()
    parser.feed(html)
    if not parser.found_table or not parser.rows:
        raise ValueError("Current Users table missing, possibly login failed")
    expected = ["Common Name", "Real Address", "VPN Address", "Bytes Sent Received", "Connection Duration", "Block"]
    if parser.rows[0] != expected:
        raise ValueError("unexpected Current Users table headers")
    clients = []
    for row in parser.rows[1:]:
        if len(row) != 6:
            raise ValueError("unexpected Current Users row")
        address = str(ipaddress.IPv4Address(row[2]))
        clients.append({
            "username": row[0],
            "commonname": row[0],
            "real_address": row[1],
            "virtual_ipv4_address": address,
            "bytes_sent_received": row[3],
            "connection_duration": row[4],
        })
    return clients


def fetch_clients(username: str, password: str, context: ssl.SSLContext) -> list[dict]:
    opener = build_opener(SameOriginRedirect, HTTPCookieProcessor(CookieJar()), HTTPSHandler(context=context))
    with opener.open(ADMIN_BASE, timeout=25) as response:
        login_page = response.read().decode("utf-8")
    if 'action="__login__"' not in login_page:
        raise ValueError("expected Admin Login form missing")
    body = urlencode({"username": username, "password": password}).encode()
    with opener.open(ADMIN_BASE + "__login__", data=body, timeout=25) as response:
        page = response.read().decode("utf-8")
    if 'action="__login__"' in page:
        raise ValueError("administrator login rejected")
    with opener.open(ADMIN_BASE + "current_users", timeout=25) as response:
        return parse_current_users(response.read().decode("utf-8"))


def read_scan_hosts(path: Path) -> set[str]:
    hosts: set[str] = set()
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return hosts
    for line in text.splitlines():
        try:
            hosts.add(str(ipaddress.ip_address(line.strip())))
        except ValueError:
            continue
    return hosts


def write_reports(output_dir: Path, scan_report: Path | None, result: dict) -> tuple[str, int, int]:
    scan_hosts = read_scan_hosts(scan_report) if scan_report else set()
    clients = result["vpn_clients"]
    matched = 0
    if scan_report is not None:
        for client in clients:
            client["responds_in_route_scan"] = client["virtual_ipv4_address"] in scan_hosts
        matched = sum(client["responds_in_route_scan"] for client in clients)
        result["scan_host_count"] = len(scan_hosts)
        result["scan_report_exists"] = scan_report.exists()
    lines = [
        "VPN administrator status",
        f"Management query status: {result['status']}",
        f"Snapshot UTC: {result['checked_at_utc']}",
        f"TLS certificate verified: {result['tls_verified']}",
        f"VPN connections reported: {len(clients)}",
    ]
    if scan_report is not None:
        lines.extend([
            f"Client virtual IPs also responding to route scan: {matched}",
            f"VPN route-scan responsive hosts: {len(scan_hosts)}",
        ])
    lines.extend(["", "VPN connections from the read-only Current Users snapshot:"])
    for client in clients:
        line = "- user={username} virtual_ip={virtual_ipv4_address} real_address={real_address} duration={connection_duration}".format(**client)
        if scan_report is not None:
            line += " scan_match={responds_in_route_scan}".format(**client)
        lines.append(line)
    if result["status"] != "ok":
        lines.append("No connection inventory was obtained. Check the management query status.")
    if scan_report is not None:
        lines.append("A missing scan response does not establish that a device is offline.")
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, text in (
        ("vpn-admin-status.json", json.dumps(result, ensure_ascii=False, indent=2) + "\n"),
        ("vpn-admin-comparison.txt" if scan_report is not None else "vpn-admin-status.txt", "\n".join(lines) + "\n"),
    ):
        path = output_dir / name
        # Open with restrictive permissions before writing connection metadata.
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as stream:
            os.chmod(path, 0o600)
            stream.write(text)
    summary = f"VPN admin status: {result['status']}; connections: {len(clients)}"
    if scan_report is not None:
        summary += f"; scan matches: {matched}"
    print(summary + ".")
    return result["status"], len(clients), matched


def run(output_dir: Path, scan_report: Path | None = None, insecure: bool = False) -> tuple[str, int, int]:
    result = {
        "checked_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": "not_attempted",
        "tls_verified": not insecure,
        "source": ADMIN_BASE + "current_users",
        "vpn_clients": [],
    }
    username = os.environ.get("VPN_ADMIN_USERNAME", "")
    password = os.environ.get("VPN_ADMIN_PASSWORD", "")
    try:
        if not username or not password:
            result["status"] = "missing_admin_secret"
        else:
            context = make_context(os.environ.get("JYD_OPENVPN_CONFIG", ""), insecure)
            result["vpn_clients"] = fetch_clients(username, password, context)
            result["status"] = "ok"
    except ssl.SSLCertVerificationError:
        result["status"] = "tls_certificate_verification_failed"
    except HTTPError as exc:
        result["status"] = f"http_{exc.code}"
    except (URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, ssl.SSLCertVerificationError):
            result["status"] = "tls_certificate_verification_failed"
        elif isinstance(reason, TimeoutError):
            result["status"] = "request_timeout"
        else:
            result["status"] = "connection_error"
    except ValueError:
        result["status"] = "invalid_admin_page_or_login_failed"
    return write_reports(output_dir, scan_report, result)


def reconcile(output_dir: Path, scan_report: Path | None) -> tuple[str, int, int]:
    result = json.loads((output_dir / "vpn-admin-status.json").read_text(encoding="utf-8"))
    return write_reports(output_dir, scan_report, result)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--scan-report", type=Path, help="Optional existing scan report for comparison")
    parser.add_argument("--reconcile-only", action="store_true")
    parser.add_argument("--insecure", action="store_true", help="Allow the lab server's self-signed web certificate")
    args = parser.parse_args()
    if args.reconcile_only and args.scan_report is None:
        parser.error("--reconcile-only requires --scan-report")
    if args.reconcile_only:
        status, clients, matches = reconcile(args.output_dir, args.scan_report)
    else:
        status, clients, matches = run(args.output_dir, args.scan_report, args.insecure)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as stream:
            stream.write(f"admin_status={status}\nclient_count={clients}\nscan_matches={matches}\n")
    return 0 if status == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
