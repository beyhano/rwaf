#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Beyhan Oğur
# Build rwaf, grant CAP_NET_BIND_SERVICE to the binary, and run it.
#
# Usage:
#   ./dev.sh                 # debug build + run with config.json
#   ./dev.sh --release       # release build + run with config.json
#   RWAF_CONFIG=path ./dev.sh
#   RWAF_NO_SETCAP=1 ./dev.sh   # skip setcap (for unprivileged ports like 18080)
#
# Why setcap: ports below 1024 (80/443) require CAP_NET_BIND_SERVICE for a
# non-root process. File capabilities are lost whenever the binary is rebuilt,
# so this script reapplies them after every build.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

profile="debug"
if [ "${1:-}" = "--release" ]; then
    profile="release"
    shift
fi

config_file="${RWAF_CONFIG:-config.json}"
if [ ! -f "$config_file" ]; then
    echo "[dev] config file not found: $config_file" >&2
    exit 1
fi

if [ "$profile" = "release" ]; then
    echo "[dev] building release binary..."
    cargo build --release
else
    echo "[dev] building debug binary..."
    cargo build
fi

bin="target/$profile/rwaf"

if [ "${RWAF_NO_SETCAP:-0}" != "1" ]; then
    if ! command -v setcap >/dev/null 2>&1; then
        echo "[dev] setcap not found (install libcap2-bin/libcap); run as root or use RWAF_NO_SETCAP=1 for unprivileged ports" >&2
        exit 1
    fi

    if [ "$(id -u)" -eq 0 ]; then
        setcap cap_net_bind_service=+ep "$bin"
    else
        if ! command -v sudo >/dev/null 2>&1; then
            echo "[dev] sudo not found; run as root or use RWAF_NO_SETCAP=1 for unprivileged ports" >&2
            exit 1
        fi
        echo "[dev] applying CAP_NET_BIND_SERVICE to $bin (sudo may ask for a password)..."
        sudo setcap cap_net_bind_service=+ep "$bin"
    fi
fi

echo "[dev] starting $bin with RWAF_CONFIG=$config_file"
exec env RWAF_CONFIG="$config_file" "$bin" "$@"
