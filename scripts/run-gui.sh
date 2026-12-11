#!/usr/bin/env bash
# Build and launch the ParaChat desktop GUI.
#
# By default the GUI connects to the ParaChat public relay. Pass --self-hosted
# to start a local relay from this checkout instead.
#
# Local client profiles are kept in the platform data directory (on Linux:
# $XDG_DATA_HOME/parachat or ~/.local/share/parachat). Override with
# PARACHAT_DATA_DIR.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

self_hosted=0
if [[ "${1:-}" == "--self-hosted" ]]; then
    self_hosted=1
    shift
fi

cargo build -p parachat-server -p parachat-gui

gui_args=()
if [[ "$self_hosted" == "1" ]]; then
    gui_args+=(
        --launch-server
        --server-config config/server.gui.toml
        --server http://127.0.0.1:8080
    )
fi
if [[ -n "${PARACHAT_DATA_DIR:-}" ]]; then
    gui_args+=(--data-dir "$PARACHAT_DATA_DIR")
fi

exec ./target/debug/parachat-gui "${gui_args[@]}" "$@"
