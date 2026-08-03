# JYD Linux FPGA Client

Linux command line client for the FPGA competition test flow reverse engineered from `main_gui.exe`.

## Setup

```bash
cd ~/jyd-unix
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

## Quick Use

```bash
python3 -m jyd_client.cli login --user admin --password jyd123
python3 -m jyd_client.cli list-boards
python3 -m jyd_client.cli run path/to/design.bit --user admin --password jyd123
python3 -m jyd_client.cli batch path/to/bits --user admin --password jyd123
python3 -m jyd_client.cli serial path/to/design.bit --skip-login
python3 -m jyd_client.cli capture path/to/design.bit --skip-login
```

If stale `in_use` board state blocks testing, force board selection:

```bash
python3 -m jyd_client.cli run path/to/design.bit --skip-login --force-use
python3 -m jyd_client.cli run path/to/design.bit --skip-login --fpga FPGA1
```

`--force-use` ignores the database `in_use` state and randomly selects from all
FPGA resources. `--fpga` forces a specific `fpga_name` and implies
`--force-use`. In batch mode, `--fpga` runs with one worker to avoid programming
the same board concurrently. Forced runs still mark the selected board
`in_use` while the command is running and release it at the end.

The new official platform limits submissions with `users.used_times` and
`users.limit_times`. Normal `run` and `batch` commands increment `used_times`
once per bitfile before allocating an FPGA board. `--skip-login` skips
authentication and does not increment usage; stderr logs this explicitly.

To inspect login and quota state without incrementing usage:

```bash
python3 -m jyd_client.cli login --user admin --password jyd123
```

To set a user's usage counters:

```bash
python3 -m jyd_client.cli set-user-usage --user admin --limit-times 20 --used-times 0
```

Do not run `set-user-usage` or real `run`/`batch` tests against a production
account unless you intend to change that account's counters.

The default configuration targets `192.168.2.200`, MySQL database `port_manager`, and SSH user `remoteuser`.
The current official Windows package uses `mhw168` for both the MySQL root
password and the remote Windows SSH password.

## GitHub Actions Bitstream Test

The repository includes a manual workflow at
`.github/workflows/test-bitstream.yml` for testing one submitted bitstream from
GitHub Actions.

Required repository secrets:

- `JYD_BITSTREAM_ZIP_PASSWORD`: password for the submitted encrypted zip file.
- `JYD_OPENVPN_CONFIG`: raw text contents of the OpenVPN `.ovpn` profile.

The workflow input is `bitstream_zip_url`, a direct download URL for an
encrypted `.zip` file. The zip must contain exactly one regular file, and that
file must use the `.bit` extension. The workflow decrypts the zip with `7z`,
connects OpenVPN, installs Python dependencies, then runs:

```bash
python -m jyd_client.cli run "$BITFILE" --skip-login --max-retries 5
```

Progress logs from `jyd_client` are streamed to the GitHub Actions step log.
The workflow uploads a machine-readable `fpga-test-result` artifact containing
`result.json`. The job summary stays concise and does not render LED ASCII; the
calling `jyd` workflow owns that presentation.

One way to create and upload a test archive is:

```bash
zip -j -P "$JYD_BITSTREAM_ZIP_PASSWORD" test-bitstream.zip path/to/design.bit
curl -X POST https://tmpfile.link/api/upload -F "file=@test-bitstream.zip"
```

## CI Submit Helper

`call_submit.py` is intended to be copied outside this repository and invoked by
the `jyd` self-hosted runner, for example as `~/jyd/burn.py`.

The self-hosted machine must have GitHub CLI installed and authenticated with
`gh auth login`. `call_submit.py` uses `gh api` directly for self-update,
workflow dispatch, workflow polling, and artifact download.

Required files are resolved relative to the deployed script:

- `secrets/zip_password.txt`: password used to encrypt the temporary bitstream zip.

Commands:

```bash
python3 ~/jyd/burn.py update
python3 ~/jyd/burn.py path/to/top.bit
```

`update` downloads the latest repository `call_submit.py` and atomically
replaces the currently executing script path, so the deployed filename does not
need to be `burn.py`.

The bitstream submit command writes progress logs to stderr with `HH:MM:SS`
timestamps and keeps stdout as a single machine-readable JSON object. Remote
GitHub run IDs, GitHub URLs, upload URLs, and detailed error text are not
printed. The public JSON fields are `workflow_conclusion`, `burned`, `seg`,
`led`, and `has_error`.

## Configuration

On first run, the client creates `config.toml` next to this README. Edit it if the contest environment changes.

Important defaults:

- MySQL: `192.168.2.200:3306`, user `root`, password `mhw168`, database `port_manager`
- SSH: user `remoteuser`, password `mhw168`, port `22`
- Remote Vivado path: `D:/vivado/Vivado/2023.2/bin/vivado.bat`
- Remote temp directory: `C:/Temp`
- Serial read: polls with byte `0x80` every `0.701s` at `9600` baud, then waits until the parsed display and LED state have stayed unchanged for `15s`. Override per run with `--stable-seconds`.
- Board allocation follows the new official heartbeat flow: normal runs may
  reclaim `in_use` boards whose `last_heartbeat` is older than 3 minutes, and
  the Linux client refreshes `last_heartbeat` every 45 seconds while a board is
  allocated. Older databases without `last_heartbeat` fall back to the previous
  `status = 'available'` selection.

## Output

`run` prints one JSON object. `batch` writes JSONL rows to `results.jsonl` by default. Each row includes board identity, burn status, parsed display result, LED state, quota accounting fields, and errors.

The client reports only an LED observation, not full program correctness. `led_pass` is true when the LED matches
either correct pattern: `0x078b7323` for JYD tests or `0x01221c08` for generic abstract-machine programs such as
CoreMark. The seven-segment value is recorded for diagnostics only and never determines `led_pass`.

Progress logs are written to stderr so stdout remains machine-readable JSON.

For direct program I/O, `serial` programs the bitstream and then connects the
local terminal directly to the board UART. Input and output are unbuffered
(terminal canonical mode and echo are disabled), so bytes are forwarded without
waiting for Enter. Press `Ctrl-]` to close the console. This mode does not parse
LED/SEG packets and does not print a final JSON result.

For unattended output-only capture, `capture` arms the serial connection before
programming, waits up to 60 seconds for the first payload byte, then copies raw
UART output for 20 seconds and exits. RFC2217 negotiation bytes are excluded and
an idle line does not end the capture early. Override the windows with
`--first-byte-timeout` and `--duration`.

If no payload byte arrives before `--first-byte-timeout`, `capture` exits
nonzero after releasing the board. Treat that run as a no-output sample; when
retrying a timing-violating bitstream, keep the exact bitstream fixed and retain
both successful and timed-out samples.

## Notes

This client does not modify the Windows GUI program. It directly implements the backend flow observed in the packaged Python bytecode: login via MySQL, allocate a board, SSH to the remote Windows host, run Vivado/hw_server/com2tcp, read the forwarded serial stream, parse the seven-segment display, then release the board.

Bitstreams are compressed locally to a temporary zip named like `bits.z12345`,
uploaded by SFTP, extracted on the remote Windows host, and then removed. Each
programming attempt cleans remote `bits.z*` files before upload, immediately
after extraction, and again during final cleanup; these cleanup steps are logged
to stderr.
