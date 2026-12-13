#!/usr/bin/env bash
set -euo pipefail

if [ -s "$RUNNER_TEMP/tunnel-stdin.pid" ]; then
  kill "$(cat "$RUNNER_TEMP/tunnel-stdin.pid")" 2>/dev/null || true
fi
rm -f "$RUNNER_TEMP/tunnel.stdin"
mkfifo "$RUNNER_TEMP/tunnel.stdin"
tail -f /dev/null > "$RUNNER_TEMP/tunnel.stdin" &
echo $! > "$RUNNER_TEMP/tunnel-stdin.pid"
SSH_DEADLINE=${SSH_DEADLINE:-$(($(date +%s) + 7200))}
remaining=$(( SSH_DEADLINE - $(date +%s) ))
if [ "$remaining" -le 0 ]; then
  echo 'The two-hour SSH window has ended.'
  exit 0
fi
timeout --foreground "${remaining}s" ssh -vv -T -p 443 \
  -o BatchMode=yes \
  -o ConnectTimeout=15 \
  -o ConnectionAttempts=2 \
  -o ExitOnForwardFailure=yes \
  -o StrictHostKeyChecking=accept-new \
  -o ServerAliveInterval=30 \
  -o ServerAliveCountMax=3 \
  -R0:127.0.0.1:2222 tcp@free.pinggy.io < "$RUNNER_TEMP/tunnel.stdin" >"$RUNNER_TEMP/tunnel.log" 2>&1 &
tunnel_pid=$!
echo "$tunnel_pid" > "$RUNNER_TEMP/tunnel.pid"
ready=0
for _ in $(seq 1 90); do
  if grep -Eo 'tcp://[[:alnum:].-]+:[0-9]+' "$RUNNER_TEMP/tunnel.log" | grep -q .; then
    ready=1
    break
  fi
  if ! kill -0 "$tunnel_pid" 2>/dev/null; then
    echo 'Pinggy SSH tunnel process exited before publishing an endpoint.' >&2
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo 'Could not confirm a public TCP endpoint; tunnel diagnostics follow:' >&2
  tail -n 100 "$RUNNER_TEMP/tunnel.log" >&2 || true
  kill "$tunnel_pid" 2>/dev/null || true
  kill "$(cat "$RUNNER_TEMP/tunnel-stdin.pid")" 2>/dev/null || true
  exit 1
fi
endpoint=$(grep -Eo 'tcp://[[:alnum:].-]+:[0-9]+' "$RUNNER_TEMP/tunnel.log" | head -n 1)
host_fingerprint=$(sudo ssh-keygen -lf "$RUNNER_TEMP/ssh_host_ed25519_key.pub" | awk '{print $2}')
test -n "$host_fingerprint"
echo "SSH_DEADLINE=$SSH_DEADLINE" >> "$GITHUB_ENV"
echo "TUNNEL_PID=$tunnel_pid" >> "$GITHUB_ENV"
echo 'TUNNEL_READY=1' >> "$GITHUB_ENV"
relay=${endpoint#tcp://}
relay_host=${relay%:*}
relay_port=${relay##*:}
printf 'endpoint=%s\nhost=%s\nport=%s\nhost_key_sha256=%s\n' "$endpoint" "$relay_host" "$relay_port" "$host_fingerprint" > "$RUNNER_TEMP/ssh-relay.txt"
chmod 600 "$RUNNER_TEMP/ssh-relay.txt"
echo "Public SSH relay ready: $endpoint"
echo "Connect with: ssh -i ~/.ssh/id_ed25519 -p $relay_port ciaccess@$relay_host"
echo 'Verify the runner SSH host-key fingerprint shown above before accepting it.'
