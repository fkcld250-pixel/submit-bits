"""Read-only VPN client inventory for the ephemeral GitHub Actions debug runner.

Credentials are read only from the process environment. TLS certificate and IP
SAN validation are mandatory; the VPN profile's embedded CA is added as an
additional trust anchor when present. The API token is held in memory only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import sys
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

API_BASE = "https://115.191.30.253:943/api"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward credentials or an admin token to a redirect target.
        return None


def embedded_ca(config: str) -> str | None:
    match = re.search(r"(?ms)^<ca>\s*\n(.*?)^</ca>\s*$", config)
    return match.group(1).strip() + "\n" if match else None


def make_context(config: str) -> ssl.SSLContext:
    context = ssl.create_default_context()
    ca = embedded_ca(config)
    if ca:
        context.load_verify_locations(cadata=ca)
    return context


def fetch_json(url: str, *, context: ssl.SSLContext, method: str = "GET", payload: dict | None = None, token: str | None = None) -> dict:
    headers = {"Accept": "application/json"}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    if token:
        headers["X-OpenVPN-As-AuthToken"] = token
    request = Request(url, data=body, headers=headers, method=method)
    opener = build_opener(NoRedirect, HTTPSHandler(context=context))
    with opener.open(request, timeout=25) as response:
        value = json.load(response)
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def normalize_clients(status: dict, scan_hosts: set[str]) -> list[dict]:
    raw_clients = next((status[key] for key in ("vpn_clients", "connected_clients", "vpn_sessions", "sessions", "clients") if key in status), [])
    if isinstance(raw_clients, dict):
        raw_clients = list(raw_clients.values())
    if not isinstance(raw_clients, list):
        return []
    clients = []
    for row in raw_clients:
        if not isinstance(row, dict):
            continue
        v4 = row.get("virtual_ipv4_address")
        try:
            v4 = str(ipaddress.ip_address(v4)) if v4 else None
        except ValueError:
            v4 = None
        clients.append({
            "username": row.get("username"),
            "commonname": row.get("commonname"),
            "real_address": row.get("real_address"),
            "virtual_ipv4_address": v4,
            "connected_since": row.get("connected_since"),
            "datachannel_cipher": row.get("datachannel_cipher"),
            "daemon_id": row.get("daemon_id"),
            "client_id": row.get("client_id"),
            "responds_in_route_scan": bool(v4 and v4 in scan_hosts),
        })
    return clients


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


def run(output_dir: Path, scan_report: Path) -> tuple[str, int, int]:
    output_dir.mkdir(parents=True, exist_ok=True)
    status_file = output_dir / "vpn-admin-status.json"
    comparison_file = output_dir / "vpn-admin-comparison.txt"
    username = os.environ.get("VPN_ADMIN_USERNAME", "")
    password = os.environ.get("VPN_ADMIN_PASSWORD", "")
    config = os.environ.get("JYD_OPENVPN_CONFIG", "")
    scan_hosts = read_scan_hosts(scan_report)
    result: dict = {
        "checked_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": "not_attempted",
        "vpn_clients": [],
    }
    client_count = matched_count = 0
    try:
        if not username or not password:
            result["status"] = "missing_admin_secret"
        else:
            context = make_context(config)
            login = fetch_json(
                API_BASE + "/auth/login/userpassword",
                context=context,
                method="POST",
                payload={"username": username, "password": password},
            )
            token = login.get("auth_token")
            if not isinstance(token, str) or not token:
                result["status"] = "login_response_missing_token"
            else:
                status = None
                attempted_paths = ["/vpn/status"]
                try:
                    status = fetch_json(API_BASE + "/vpn/status", context=context, token=token)
                except HTTPError as exc:
                    if exc.code != 404:
                        raise
                    # Access Server/API versions expose different status paths.
                    # Consult the server's own OpenAPI document; never brute-force paths.
                    spec = None
                    for spec_url in (API_BASE + "/openapi.json", "https://115.191.30.253:943/openapi.json"):
                        try:
                            spec = fetch_json(spec_url, context=context)
                            break
                        except (HTTPError, URLError, TimeoutError, ValueError):
                            continue
                    if spec:
                        candidates = []
                        for path, operations in spec.get("paths", {}).items():
                            get_op = operations.get("get") if isinstance(operations, dict) else None
                            if not isinstance(get_op, dict):
                                continue
                            text = " ".join((path, str(get_op.get("summary", "")), str(get_op.get("operationId", "")))).lower()
                            if not any(word in text for word in ("vpn", "session", "connected", "client")):
                                continue
                            if not any(word in text for word in ("status", "session", "client", "connected")):
                                continue
                            candidates.append((path, get_op))
                        candidates.sort(key=lambda item: (0 if "vpn" in item[0].lower() else 1, item[0]))
                        result["documented_status_paths"] = [path for path, _ in candidates]
                        for path, _ in candidates:
                            attempted_paths.append(path)
                            try:
                                status = fetch_json("https://115.191.30.253:943" + path, context=context, token=token)
                                break
                            except HTTPError as candidate_error:
                                if candidate_error.code not in (404, 405):
                                    raise
                    if status is None:
                        raise HTTPError(API_BASE + "/vpn/status", 404, "no documented status endpoint succeeded", {}, None)
                clients = normalize_clients(status, scan_hosts)
                client_count = len(clients)
                matched_count = sum(client["responds_in_route_scan"] for client in clients)
                result.update(status="ok", vpn_clients=clients, status_endpoint=attempted_paths[-1])
    except ssl.SSLCertVerificationError:
        # Do not retry with verification disabled; no credentials are sent if
        # the TLS certificate cannot be validated.
        result["status"] = "tls_certificate_verification_failed"
    except HTTPError as exc:
        result["status"] = f"http_{exc.code}"
    except (URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", None)
        if isinstance(reason, ssl.SSLCertVerificationError):
            result["status"] = "tls_certificate_verification_failed"
        elif isinstance(reason, TimeoutError):
            result["status"] = "request_timeout"
        else:
            result["status"] = "connection_error"
    except (ValueError, json.JSONDecodeError):
        result["status"] = "invalid_api_response"

    status_file.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(status_file, 0o600)
    lines = [
        "VPN administrator status comparison",
        f"API status: {result['status']}",
        f"VPN clients reported: {client_count}",
        f"Client virtual IPs also responding to route scan: {matched_count}",
        f"VPN route-scan responsive hosts: {len(scan_hosts)}",
        "",
        "VPN clients (the API status is a read-only snapshot):",
    ]
    for client in result["vpn_clients"]:
        lines.append(
            "- user={username} commonname={commonname} virtual_ip={virtual_ipv4_address} "
            "real_address={real_address} connected_since={connected_since} "
            "cipher={datachannel_cipher} scan_match={responds_in_route_scan}".format(**client)
        )
    if result["status"] != "ok":
        lines.extend(["", "No client inventory was obtained. See API status above."])
    comparison_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(comparison_file, 0o600)
    print(f"VPN admin API status: {result['status']}; connected clients: {client_count}; scan matches: {matched_count}.")
    return result["status"], client_count, matched_count


def reconcile(output_dir: Path, scan_report: Path) -> tuple[str, int, int]:
    status_file = output_dir / "vpn-admin-status.json"
    comparison_file = output_dir / "vpn-admin-comparison.txt"
    result = json.loads(status_file.read_text(encoding="utf-8"))
    scan_hosts = read_scan_hosts(scan_report)
    clients = result.get("vpn_clients", [])
    for client in clients:
        address = client.get("virtual_ipv4_address")
        client["responds_in_route_scan"] = bool(address and address in scan_hosts)
    client_count = len(clients)
    matched_count = sum(bool(client.get("responds_in_route_scan")) for client in clients)
    result["vpn_clients"] = clients
    result["scan_host_count"] = len(scan_hosts)
    status_file.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(status_file, 0o600)
    lines = [
        "VPN administrator status comparison",
        f"API status: {result.get('status', 'unknown')}",
        f"VPN clients reported: {client_count}",
        f"Client virtual IPs also responding to route scan: {matched_count}",
        f"VPN route-scan responsive hosts: {len(scan_hosts)}",
        "",
        "VPN clients (the API status is a read-only snapshot):",
    ]
    for client in clients:
        lines.append(
            "- user={username} commonname={commonname} virtual_ip={virtual_ipv4_address} "
            "real_address={real_address} connected_since={connected_since} "
            "cipher={datachannel_cipher} scan_match={responds_in_route_scan}".format(**client)
        )
    if result.get("status") != "ok":
        paths = result.get("documented_status_paths", [])
        lines.extend(["", "No client inventory was obtained. See API status above."])
        if paths:
            lines.append("Documented candidate status paths: " + ", ".join(paths))
    comparison_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(comparison_file, 0o600)
    print(f"VPN admin comparison updated: {client_count} clients; {matched_count} scan matches.")
    return str(result.get("status", "unknown")), client_count, matched_count


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--scan-report", type=Path, required=True)
    parser.add_argument("--reconcile-only", action="store_true")
    args = parser.parse_args()
    if args.reconcile_only:
        status, clients, matches = reconcile(args.output_dir, args.scan_report)
    else:
        status, clients, matches = run(args.output_dir, args.scan_report)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as stream:
            stream.write(f"admin_status={status}\nclient_count={clients}\nscan_matches={matches}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
