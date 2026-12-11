#!/usr/bin/env bash
# Expose a locally running ParaChat relay over Tailscale Funnel with HTTPS.
#
# Prerequisites:
#   - tailscale is installed, logged in, and the tailnet ACL grants the
#     `funnel` node attribute to this machine;
#   - HTTPS/MagicDNS is enabled in the Tailscale admin console;
#   - the relay is listening on loopback (for example 127.0.0.1:8080).
#
# Usage:
#   ./deploy/tailscale/funnel.sh [port] [health-url]
#
# The public URL is https://<machine>.<tailnet>.ts.net/ . Tailscale terminates
# TLS; the relay itself stays HTTP-only on loopback.

set -euo pipefail

port="${1:-8080}"
health="${2:-http://127.0.0.1:${port}/v1/health}"
tailscale_bin="${TAILSCALE_BIN:-tailscale}"

if ! command -v "$tailscale_bin" >/dev/null 2>&1; then
    echo "tailscale binary not found: $tailscale_bin" >&2
    exit 1
fi

for _ in $(seq 1 60); do
    if curl -fsS --max-time 2 "$health" >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

if ! curl -fsS --max-time 2 "$health" >/dev/null 2>&1; then
    echo "relay is not healthy at $health" >&2
    exit 1
fi

"$tailscale_bin" funnel --bg "$port"
"$tailscale_bin" funnel status

dns="$("$tailscale_bin" status --json | sed -n 's/.*"DNSName"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
if [[ -n "$dns" ]]; then
    echo "Public URL: https://${dns%.}/"
fi
