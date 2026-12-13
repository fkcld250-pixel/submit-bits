from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import getpass
import json
from pathlib import Path
import sys
from threading import Lock

from .config import load_config
from .db import Database
from .errors import JydClientError, QuotaExceededError, RemoteCommandError
from .models import RunResult
from .runner import Runner
from .remote import RemoteSession
from .serial_debug import (
    capture_board_serial,
    default_output_path,
    find_board,
    inspect_pktmon,
)
from .serial_debug_all import (
    WinDumpHostCapture,
    group_boards_by_host,
    run_all_capture,
)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(args.config)

    try:
        if args.command == "login":
            password = args.password or getpass.getpass("Password: ")
            user = Database(cfg.mysql).authenticate(args.user, password)
            print(json.dumps({"ok": True, **_user_usage_dict(user)}, ensure_ascii=False))
            return 0
        if args.command == "set-user-usage":
            user = Database(cfg.mysql).set_user_usage(
                args.user,
                limit_times=args.limit_times,
                used_times=args.used_times,
            )
            print(json.dumps({"ok": True, **_user_usage_dict(user)}, ensure_ascii=False))
            return 0
        if args.command == "list-boards":
            boards = Database(cfg.mysql).list_boards()
            for board in boards:
                print(json.dumps(board.__dict__, ensure_ascii=False))
            return 0
        if args.command == "debug-serial":
            return _run_debug_serial(cfg, args)
        if args.command == "release":
            Database(cfg.mysql).release_board(args.fpga)
            print(json.dumps({"ok": True, "released": args.fpga}, ensure_ascii=False))
            return 0
        if args.command == "reset-boards":
            affected = Database(cfg.mysql).reset_all_boards_available()
            print(json.dumps({"ok": True, "status": "available", "affected": affected}, ensure_ascii=False))
            return 0
        if args.command == "run":
            _authenticate_if_requested(cfg, args, count_usage=False)
            _apply_serial_overrides(cfg, args)
            result = _run_one_counted_bitfile(cfg, args.bitfile, args)
            print(json.dumps(result.to_dict(), ensure_ascii=False))
            return 0 if result.led_pass and not result.error else 1
        if args.command == "serial":
            _authenticate_if_requested(cfg, args, count_usage=False)
            bit_path = Path(args.bitfile).expanduser()
            if not bit_path.exists():
                print(f"error: bitfile not found: {bit_path}", file=sys.stderr)
                return 2
            if not args.skip_login:
                _increment_usage_for_user(cfg, args.authenticated_user_id)
            Runner(cfg).interact_bitfile(
                bit_path,
                baud_rate=args.baud_rate,
                force_use=args.force_use or bool(args.fpga),
                fpga_name=args.fpga,
            )
            return 0
        if args.command == "capture":
            _authenticate_if_requested(cfg, args, count_usage=False)
            bit_path = Path(args.bitfile).expanduser()
            if not bit_path.exists():
                print(f"error: bitfile not found: {bit_path}", file=sys.stderr)
                return 2
            if not args.skip_login:
                _increment_usage_for_user(cfg, args.authenticated_user_id)
            captured = Runner(cfg).capture_bitfile(
                bit_path,
                baud_rate=args.baud_rate,
                first_byte_timeout=args.first_byte_timeout,
                duration=args.duration,
                force_use=args.force_use or bool(args.fpga),
                fpga_name=args.fpga,
            )
            print(f"\ncaptured {captured} serial payload byte(s)", file=sys.stderr)
            return 0
        if args.command == "stability":
            _authenticate_if_requested(cfg, args, count_usage=False)
            _apply_serial_overrides(cfg, args)
            return _run_stability_test(cfg, args)
        if args.command == "sweep-fpgas":
            _authenticate_if_requested(cfg, args, count_usage=False)
            _apply_serial_overrides(cfg, args)
            return _run_fpga_sweep(cfg, args)
        if args.command == "batch":
            _authenticate_if_requested(cfg, args, count_usage=False)
            _apply_serial_overrides(cfg, args)
            jobs = _batch_job_count(args)
            bitfiles = _collect_bitfiles(args.path, args.pattern)
            _log_batch_usage_hint(cfg, args, len(bitfiles))
            output = Path(args.output or cfg.local["results_jsonl"]).expanduser()
            failures = 0
            with output.open("a", encoding="utf-8") as f:
                with ThreadPoolExecutor(max_workers=jobs) as executor:
                    futures = {
                        executor.submit(_run_batch_bitfile, cfg, bitfile, args): bitfile
                        for bitfile in bitfiles
                    }
                    for future in as_completed(futures):
                        result = future.result()
                        line = json.dumps(result.to_dict(), ensure_ascii=False)
                        f.write(line + "\n")
                        f.flush()
                        print(line)
                        if not result.led_pass or result.error:
                            failures += 1
            return 1 if failures else 0
    except JydClientError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    parser.print_help()
    return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="jyd-client")
    parser.add_argument("--config", help="Path to config.toml")
    sub = parser.add_subparsers(dest="command", required=True)

    login = sub.add_parser("login", help="Validate contest account against server database")
    login.add_argument("--user", default="admin")
    login.add_argument("--password")

    set_usage = sub.add_parser("set-user-usage", help="Set a user's used_times and/or limit_times")
    set_usage.add_argument("--user", required=True, help="Username or numeric user_id")
    set_usage.add_argument("--limit-times", type=int)
    set_usage.add_argument("--used-times", type=int)

    sub.add_parser("list-boards", help="List FPGA boards from database")

    debug_serial = sub.add_parser(
        "debug-serial",
        help="Passively capture FPGA serial TCP streams with PktMon",
    )
    debug_target = debug_serial.add_mutually_exclusive_group(required=True)
    debug_target.add_argument("--fpga", help="FPGA resource fpga_name")
    debug_target.add_argument(
        "--all", action="store_true", help="Continuously capture every FPGA"
    )
    debug_serial.add_argument("--first-byte-timeout", type=float, default=60)
    debug_serial.add_argument("--duration", type=float, default=20)
    debug_serial.add_argument("--output-dir", default="serial-captures")
    debug_serial.add_argument(
        "--stdout-only",
        action="store_true",
        help="Do not save a local .bin capture file",
    )
    debug_serial.add_argument(
        "--keep-pcap",
        action="store_true",
        help="Keep the downloaded raw pcapng beside the decoded .bin file",
    )
    debug_serial.add_argument(
        "--approve-remote-capture",
        action="store_true",
        help="Approve temporary remote PktMon/filter/file operations without prompting",
    )
    debug_serial.add_argument(
        "--round-duration",
        type=float,
        default=300,
        help="All-FPGA pull and summary interval in seconds (default: 300)",
    )
    debug_stop = debug_serial.add_mutually_exclusive_group()
    debug_stop.add_argument("--rounds", type=int)
    debug_stop.add_argument("--total-duration", type=float)
    debug_serial.add_argument(
        "--pcap-limit-gib",
        type=float,
        default=1,
        help="Maximum local raw pcapng storage for this session (default: 1 GiB)",
    )

    release = sub.add_parser("release", help="Mark a board available")
    release.add_argument("--fpga", required=True)

    sub.add_parser("reset-boards", help="Force all FPGA boards to available")

    run = sub.add_parser("run", help="Program one bitstream and read result")
    add_auth_args(run)
    run.add_argument("bitfile")
    run.add_argument("--timeout", type=int)
    run.add_argument("--baud-rate", type=int)
    run.add_argument("--stable-seconds", type=float)
    add_board_selection_args(run)
    add_retry_args(run)
    add_hold_args(run)
    run.add_argument("--no-save-result", action="store_true")

    serial = sub.add_parser("serial", help="Program one bitstream and open a raw serial console")
    add_auth_args(serial)
    serial.add_argument("bitfile")
    serial.add_argument("--baud-rate", type=int)
    add_board_selection_args(serial)

    capture = sub.add_parser("capture", help="Program one bitstream and capture serial output")
    add_auth_args(capture)
    capture.add_argument("bitfile")
    capture.add_argument("--baud-rate", type=int)
    capture.add_argument("--first-byte-timeout", type=float, default=60)
    capture.add_argument("--duration", type=float, default=20)
    add_board_selection_args(capture)

    stability = sub.add_parser("stability", help="Run repeated forced tests on one FPGA resource")
    add_auth_args(stability)
    stability.add_argument("bitfile")
    stability.add_argument("--fpga", required=True, help="FPGA resource fpga_name to force for every run")
    stability.add_argument("--count", type=int, default=10, help="Number of logical test runs (default: 10)")
    stability.add_argument(
        "--max-retries",
        type=int,
        default=5,
        help="Maximum retries per logical test run after the first attempt (default: 5)",
    )
    stability.add_argument("--output-dir", default="stability")
    stability.add_argument("--timeout", type=int)
    stability.add_argument("--baud-rate", type=int)
    stability.add_argument("--stable-seconds", type=float)
    stability.add_argument("--no-save-result", action="store_true")
    stability.set_defaults(force_use=True, keep_in_use=True)

    sweep = sub.add_parser("sweep-fpgas", help="Test bitstreams on every FPGA resource with up to 3 workers")
    add_auth_args(sweep)
    sweep.add_argument("path", help="Bitstream file, directory, or text file list")
    sweep.add_argument("--pattern", default="*.bit")
    sweep.add_argument("--output", default="stability/all_fpgas.jsonl")
    sweep.add_argument("--timeout", type=int)
    sweep.add_argument("--baud-rate", type=int)
    sweep.add_argument("--stable-seconds", type=float)
    add_retry_args(sweep)
    sweep.add_argument("--no-save-result", action="store_true")

    batch = sub.add_parser("batch", help="Program all bitstreams in a directory or list file")
    add_auth_args(batch)
    batch.add_argument("path")
    batch.add_argument("--pattern", default="*.bit")
    batch.add_argument("--output")
    batch.add_argument("--timeout", type=int)
    batch.add_argument("--baud-rate", type=int)
    batch.add_argument("--stable-seconds", type=float)
    batch.add_argument("--jobs", type=int, default=3, help="Parallel batch jobs, 1-3 (default: 3)")
    add_board_selection_args(batch)
    add_retry_args(batch)
    add_hold_args(batch)
    batch.add_argument("--no-save-result", action="store_true")
    return parser


def add_auth_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--user", default="admin")
    parser.add_argument("--password")
    parser.add_argument("--skip-login", action="store_true", help="Skip contest account validation")


def add_retry_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--retry", action="store_true", help="Retry when a run fails due to timeout or Vivado programming error")
    parser.add_argument(
        "--max-retries",
        type=int,
        help="Maximum retries after the first attempt; implies --retry when greater than 0",
    )


def add_board_selection_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--force-use",
        action="store_true",
        help="Ignore board in_use status and allocate from all FPGA resources",
    )
    parser.add_argument(
        "--fpga",
        help="Force use a specific FPGA resource by fpga_name; implies --force-use",
    )


def add_hold_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--keep-in-use",
        action="store_true",
        help="Keep the FPGA board status as in_use after the command exits",
    )


def _authenticate_if_requested(cfg, args, *, count_usage: bool = False):
    if args.skip_login:
        print("skip-login: contest authentication skipped; usage count was not incremented", file=sys.stderr)
        return
    password = args.password or getpass.getpass("Password: ")
    user = Database(cfg.mysql).authenticate(args.user, password)
    args.authenticated_user_id = user.user_id
    args.authenticated_username = user.username
    args.authenticated_used_times = user.used_times
    args.authenticated_limit_times = user.limit_times
    if count_usage:
        return _increment_usage_for_user(cfg, user.user_id)
    return user


def _apply_serial_overrides(cfg, args) -> None:
    if getattr(args, "baud_rate", None):
        cfg.data["remote"]["serial_baud_rate"] = args.baud_rate
    if getattr(args, "stable_seconds", None) is not None:
        cfg.data["remote"]["serial_stable_seconds"] = args.stable_seconds


def _run_debug_serial(cfg, args) -> int:
    if args.all:
        return _run_debug_serial_all(cfg, args)
    if args.first_byte_timeout <= 0:
        raise JydClientError("--first-byte-timeout must be positive")
    if args.duration <= 0:
        raise JydClientError("--duration must be positive")

    board = find_board(Database(cfg.mysql).list_boards(), args.fpga)
    _warn_if_board_unused(board)

    with RemoteSession(board.ip, cfg.ssh, cfg.remote) as remote:
        state = inspect_pktmon(remote)
    if state.running:
        raise JydClientError(
            "PktMon is already running on the FPGA server; refusing to interfere"
        )
    if state.has_filters:
        raise JydClientError(
            "PktMon already has packet filters on the FPGA server; refusing to modify them"
        )

    _approve_debug_capture(board, args)
    output_path = None if args.stdout_only else default_output_path(
        args.output_dir, board.fpga_name
    )
    if args.keep_pcap and output_path is None:
        raise JydClientError("--keep-pcap cannot be combined with --stdout-only")
    pcap_output_path = output_path.with_suffix(".pcapng") if args.keep_pcap else None
    print(
        f"capturing {board.fpga_name} serial TCP port {board.serial_tcp_port} on "
        f"{board.ip} for up to {args.first_byte_timeout + args.duration:g}s",
        file=sys.stderr,
    )
    result = capture_board_serial(
        board,
        cfg.ssh,
        cfg.remote,
        first_byte_timeout=args.first_byte_timeout,
        duration=args.duration,
        output_path=output_path,
        pcap_output_path=pcap_output_path,
    )
    sys.stdout.buffer.write(result.payload)
    sys.stdout.buffer.flush()
    suffix = f"; saved to {result.output_path}" if result.output_path else ""
    if result.pcap_output_path:
        suffix += f"; raw capture {result.pcap_output_path}"
    print(
        f"\ncaptured {len(result.payload)} serial payload byte(s) from "
        f"{result.captured_packets} TCP packet(s){suffix}",
        file=sys.stderr,
    )
    return 0


def _run_debug_serial_all(cfg, args) -> int:
    if args.round_duration <= 0:
        raise JydClientError("--round-duration must be positive")
    if args.rounds is not None and args.rounds <= 0:
        raise JydClientError("--rounds must be positive")
    if args.total_duration is not None and args.total_duration <= 0:
        raise JydClientError("--total-duration must be positive")
    if args.pcap_limit_gib <= 0:
        raise JydClientError("--pcap-limit-gib must be positive")
    if args.stdout_only:
        raise JydClientError("--stdout-only is not supported with --all")
    if args.keep_pcap:
        print(
            "note: --all always retains raw pcapng files within the configured limit",
            file=sys.stderr,
        )
    boards = Database(cfg.mysql).list_boards()
    if not boards:
        raise JydClientError("no FPGA boards found")
    grouped = group_boards_by_host(boards)
    unused = [board.fpga_name for board in boards if str(board.status).lower() != "in_use"]
    if unused:
        print(
            f"warning: {len(unused)} target FPGA(s) have no active user and may "
            f"have no useful serial data: {', '.join(unused)}",
            file=sys.stderr,
        )

    reachable_hosts = set()
    for host, host_boards in grouped.items():
        remote = RemoteSession(host, cfg.ssh, cfg.remote)
        try:
            remote.__enter__()
        except RemoteCommandError as exc:
            names = ", ".join(board.fpga_name for board in host_boards)
            print(
                f"warning: skipping unreachable FPGA server {host} "
                f"({names}): {exc}",
                file=sys.stderr,
            )
            continue
        try:
            state = inspect_pktmon(remote)
            if state.running:
                raise JydClientError(
                    f"PktMon is already running on {host}; refusing to interfere"
                )
            if state.has_filters:
                raise JydClientError(
                    f"PktMon already has packet filters on {host}; refusing to modify them"
                )
            reachable_hosts.add(host)
        finally:
            remote.__exit__(None, None, None)
    if not reachable_hosts:
        raise JydClientError("no reachable FPGA servers")
    boards = [board for board in boards if board.ip in reachable_hosts]
    grouped = group_boards_by_host(boards)
    _approve_all_debug_capture(grouped, args)
    print(
        f"capturing {len(boards)} FPGA(s) on {len(grouped)} server(s); "
        f"summary interval {args.round_duration:g}s",
        file=sys.stderr,
    )
    result = run_all_capture(
        boards,
        cfg.ssh,
        cfg.remote,
        output_dir=args.output_dir,
        round_duration=args.round_duration,
        rounds=args.rounds,
        total_duration=args.total_duration,
        pcap_limit_bytes=int(args.pcap_limit_gib * 1024**3),
        status_provider=lambda: Database(cfg.mysql).list_boards(),
        summary_callback=lambda record: print(json.dumps(record, ensure_ascii=False)),
        host_capture_factory=WinDumpHostCapture,
    )
    print(
        f"capture finished after {result.rounds} round(s); "
        f"{result.total_payload_bytes} UART byte(s); saved to {result.session_dir}",
        file=sys.stderr,
    )
    return 130 if result.interrupted else 0


def _approve_debug_capture(board, args) -> None:
    if args.approve_remote_capture:
        return
    if not sys.stdin.isatty():
        raise JydClientError(
            "remote capture approval required; rerun with --approve-remote-capture"
        )
    print(
        "This will temporarily add a PktMon TCP-port filter, run the global "
        "PktMon capture, create/download/delete unique temporary capture files, "
        f"then remove the filter on {board.ip}. hub4com will not be changed.",
        file=sys.stderr,
    )
    answer = input("Type 'yes' to approve these remote operations: ").strip().lower()
    if answer != "yes":
        raise JydClientError("remote capture was not approved")


def _approve_all_debug_capture(grouped, args) -> None:
    if args.approve_remote_capture:
        return
    if not sys.stdin.isatty():
        raise JydClientError(
            "remote capture approval required; rerun with --approve-remote-capture"
        )
    hosts = ", ".join(f"{host} ({len(boards)} FPGA)" for host, boards in grouped.items())
    print(
        "This will run passive WinPcap captures on the FPGA network interfaces, "
        "rotate them at each summary interval, upload a checksum-verified "
        "portable WinDump executable, download/delete completed capture "
        f"files, and clean up on exit. Servers: {hosts}. hub4com will not be changed.",
        file=sys.stderr,
    )
    answer = input("Type 'yes' to approve these remote operations: ").strip().lower()
    if answer != "yes":
        raise JydClientError("remote capture was not approved")


def _warn_if_board_unused(board) -> None:
    if str(board.status or "").lower() == "in_use":
        return
    print(
        f"warning: target FPGA {board.fpga_name} has no active user "
        f"(status={board.status or 'unknown'}); serial data may be unavailable",
        file=sys.stderr,
    )


def _run_bitfile_with_retries(runner: Runner, bitfile: str | Path, args) -> object:
    result, _ = _run_bitfile_with_retry_info(runner, bitfile, args)
    return result


def _run_bitfile_with_retry_info(runner: Runner, bitfile: str | Path, args) -> tuple[object, int]:
    max_retries = _timeout_retry_count(args)
    attempt = 0
    retry_reason = ""
    while True:
        if attempt:
            print(
                f"retrying after {retry_reason}: attempt {attempt + 1}/{max_retries + 1} bitfile={bitfile}",
                file=sys.stderr,
            )
        result = runner.run_bitfile(
            bitfile,
            save_result=not args.no_save_result,
            timeout=args.timeout,
            force_use=getattr(args, "force_use", False) or bool(getattr(args, "fpga", None)),
            fpga_name=getattr(args, "fpga", None),
            release_board=not getattr(args, "keep_in_use", False),
        )
        retry_reason = _retry_failure_reason(result)
        if (result.led_pass and not result.error) or not retry_reason or attempt >= max_retries:
            return result, attempt + 1
        _release_retry_hold_if_needed(runner, result, args)
        attempt += 1


def _run_one_counted_bitfile(cfg, bitfile: str | Path, args) -> object:
    bit_path = Path(bitfile).expanduser()
    if not bit_path.exists():
        result = RunResult.start(str(bit_path))
        result.error = f"bitfile not found: {bit_path}"
        result.finish()
        return result
    usage = _count_usage_for_bitfile(cfg, bitfile, args)
    if usage.get("error"):
        return _quota_result(bitfile, usage)
    result = _run_bitfile_with_retries(Runner(cfg), bitfile, args)
    _attach_usage(result, usage)
    return result


def _run_batch_bitfile(cfg, bitfile: str | Path, args) -> object:
    return _run_one_counted_bitfile(cfg, bitfile, args)


def _count_usage_for_bitfile(cfg, bitfile: str | Path, args) -> dict[str, object]:
    if getattr(args, "skip_login", False):
        print(f"skip-login: usage count was not incremented for bitfile={bitfile}", file=sys.stderr)
        return {"usage_counted": False}
    user_id = getattr(args, "authenticated_user_id", None)
    if user_id is None:
        raise JydClientError("internal error: missing authenticated user_id")
    try:
        return _increment_usage_for_user(cfg, int(user_id))
    except QuotaExceededError as exc:
        user = Database(cfg.mysql).get_user_usage(int(user_id))
        return {
            "user_id": int(user_id),
            "usage_counted": False,
            "used_times_before": user.used_times,
            "limit_times": user.limit_times,
            "remaining_times_after": user.remaining_times,
            "error": str(exc),
        }


def _increment_usage_for_user(cfg, user_id: int) -> dict[str, object]:
    user = Database(cfg.mysql).increment_usage_count(user_id)
    used_after = user.used_times
    used_before = used_after - 1 if used_after is not None else None
    return {
        "user_id": user.user_id,
        "usage_counted": True,
        "used_times_before": used_before,
        "limit_times": user.limit_times,
        "remaining_times_after": user.remaining_times,
    }


def _attach_usage(result: object, usage: dict[str, object]) -> None:
    for key in ("user_id", "usage_counted", "used_times_before", "limit_times", "remaining_times_after"):
        if key in usage:
            setattr(result, key, usage[key])


def _quota_result(bitfile: str | Path, usage: dict[str, object]) -> RunResult:
    result = RunResult.start(str(Path(bitfile).expanduser()))
    _attach_usage(result, usage)
    result.error = str(usage["error"])
    result.finish()
    return result


def _log_batch_usage_hint(cfg, args, bitfile_count: int) -> None:
    if getattr(args, "skip_login", False):
        print(
            f"skip-login: batch has {bitfile_count} bitfile(s); usage count will not be incremented",
            file=sys.stderr,
        )
        return
    user_id = getattr(args, "authenticated_user_id", None)
    if user_id is None:
        return
    user = Database(cfg.mysql).get_user_usage(int(user_id))
    remaining = "unlimited" if user.remaining_times is None else str(user.remaining_times)
    print(
        f"user {user.username} usage before batch: used_times={user.used_times or 0} "
        f"limit_times={user.limit_times} remaining={remaining} bitfiles={bitfile_count}",
        file=sys.stderr,
    )


def _user_usage_dict(user) -> dict[str, object]:
    return {
        "user_id": user.user_id,
        "username": user.username,
        "used_times": user.used_times,
        "limit_times": user.limit_times,
        "remaining_times": user.remaining_times,
    }




def _release_retry_hold_if_needed(runner: Runner, result: object, args) -> None:
    if not getattr(args, "keep_in_use", False):
        return
    fpga_name = getattr(result, "fpga_name", None)
    if not fpga_name:
        return
    try:
        runner.db.release_board(fpga_name)
        print(f"released board {fpga_name} before retry", file=sys.stderr)
    except Exception as exc:
        print(f"failed to release board {fpga_name} before retry: {exc}", file=sys.stderr)


def _run_stability_test(cfg, args) -> int:
    if args.count <= 0:
        raise JydClientError("--count must be > 0")
    if args.max_retries < 0:
        raise JydClientError("--max-retries must be >= 0")

    output_dir = Path(args.output_dir).expanduser()
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / f"{args.fpga}.jsonl"
    runner = Runner(cfg)
    led_pass_count = 0
    completed = 0
    release_error = None

    try:
        with output_path.open("w", encoding="utf-8") as f:
            for index in range(1, args.count + 1):
                result, attempts = _run_one_stability_iteration(runner, args.bitfile, args, index)
                completed += 1
                if getattr(result, "led_pass", False):
                    led_pass_count += 1
                record = {
                    "recorded_at": datetime.now(timezone.utc).isoformat(),
                    "fpga_name": args.fpga,
                    "iteration": index,
                    "attempts": attempts,
                    "max_retries": args.max_retries,
                    "result": result.to_dict(),
                }
                line = json.dumps(record, ensure_ascii=False)
                f.write(line + "\n")
                f.flush()
                print(line)
    finally:
        try:
            Database(cfg.mysql).release_board(args.fpga)
            print(f"released board {args.fpga} after stability test", file=sys.stderr)
        except Exception as exc:
            release_error = exc
            print(f"failed to release board {args.fpga} after stability test: {exc}", file=sys.stderr)

    rate = led_pass_count / completed if completed else 0.0
    summary = {
        "fpga_name": args.fpga,
        "led_pass": led_pass_count,
        "total": completed,
        "led_pass_rate": rate,
        "output": str(output_path),
    }
    print(json.dumps(summary, ensure_ascii=False))
    if release_error is not None:
        return 1
    return 0 if led_pass_count == completed else 1


def _run_fpga_sweep(cfg, args) -> int:
    bitfiles = _collect_bitfiles(args.path, args.pattern)
    boards = Database(cfg.mysql).list_boards()
    if not boards:
        raise JydClientError("no FPGA boards found")

    output_path = Path(args.output).expanduser()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    led_pass_count = 0
    total = 0
    write_lock = Lock()
    worker_count = min(3, len(boards))

    with output_path.open("a", encoding="utf-8") as f:
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = {
                executor.submit(_run_fpga_sweep_board, cfg, args, board, bitfiles, f, write_lock): board
                for board in boards
            }
            for future in as_completed(futures):
                board_success, board_total = future.result()
                led_pass_count += board_success
                total += board_total

    summary = {
        "led_pass": led_pass_count,
        "total": total,
        "led_pass_rate": led_pass_count / total if total else 0.0,
        "output": str(output_path),
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if led_pass_count == total else 1


def _run_fpga_sweep_board(cfg, args, board, bitfiles: list[Path], output_file, write_lock: Lock) -> tuple[int, int]:
    runner = Runner(cfg)
    run_args = argparse.Namespace(**vars(args))
    run_args.fpga = board.fpga_name
    run_args.force_use = True
    run_args.keep_in_use = False
    led_pass_count = 0
    total = 0

    for bitfile in bitfiles:
        result, attempts = _run_bitfile_with_retry_info(runner, bitfile, run_args)
        total += 1
        if getattr(result, "led_pass", False) and not getattr(result, "error", None):
            led_pass_count += 1
        record = {
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "fpga_name": board.fpga_name,
            "bitfile": str(bitfile),
            "attempts": attempts,
            "result": result.to_dict(),
        }
        line = json.dumps(record, ensure_ascii=False)
        with write_lock:
            output_file.write(line + "\n")
            output_file.flush()
            print(line)

    return led_pass_count, total


def _run_one_stability_iteration(runner: Runner, bitfile: str | Path, args, index: int) -> tuple[object, int]:
    attempt = 0
    retry_reason = ""
    while True:
        if attempt:
            print(
                f"stability retry after {retry_reason}: iteration {index} "
                f"attempt {attempt + 1}/{args.max_retries + 1} bitfile={bitfile}",
                file=sys.stderr,
            )
        result = runner.run_bitfile(
            bitfile,
            save_result=not args.no_save_result,
            timeout=args.timeout,
            force_use=True,
            fpga_name=args.fpga,
            release_board=False,
        )
        if getattr(result, "led_pass", False):
            return result, attempt + 1
        retry_reason = _retry_failure_reason(result)
        if not retry_reason or attempt >= args.max_retries:
            return result, attempt + 1
        attempt += 1


def _batch_job_count(args) -> int:
    jobs = int(args.jobs)
    if jobs < 1 or jobs > 3:
        raise JydClientError("--jobs must be between 1 and 3")
    if getattr(args, "fpga", None) and jobs != 1:
        print("forcing --jobs 1 because --fpga targets a single FPGA resource", file=sys.stderr)
        return 1
    return jobs


def _timeout_retry_count(args) -> int:
    if args.max_retries is not None and args.max_retries < 0:
        raise JydClientError("--max-retries must be >= 0")
    if args.max_retries is not None:
        return args.max_retries
    return 1 if args.retry else 0


def _retry_failure_reason(result: object) -> str:
    error = getattr(result, "error", None)
    if not error:
        return ""
    error_text = str(error).lower()
    if error_text.startswith("led judgment failed"):
        return ""
    if "timeout" in error_text:
        return "timeout"
    if "vivado programming failed" in error_text:
        return "Vivado programming failed"
    return "runtime error"


def _collect_bitfiles(path_arg: str, pattern: str) -> list[Path]:
    path = Path(path_arg).expanduser()
    if path.is_dir():
        return sorted(path.glob(pattern))
    if path.is_file() and path.suffix.lower() not in {".bit"}:
        return [Path(line.strip()).expanduser() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [path]


if __name__ == "__main__":
    raise SystemExit(main())
