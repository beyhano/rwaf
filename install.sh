#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Beyhan Oğur
# rwaf installer for Linux (systemd or OpenRC service, or local --no-systemd install).
# POSIX sh compatible: works on Alpine/BusyBox without bash installed.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/beyhano/rwaf/main/install.sh | sh
#   sh install.sh                           # or run directly as root; elevates via sudo automatically
#   ./install.sh --version v0.12.5           # pin a release tag
#   ./install.sh --no-systemd --prefix ...  # local install without a service
#   ./install.sh --help
set -eu

# Ensure standard sbin paths are visible even for non-root shells (e.g. Alpine),
# so init-system detection works before the sudo re-exec.
PATH="${PATH:-}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

REPO="beyhano/rwaf"
VERSION="latest"
PREFIX="/usr/local"
CONFIG_DIR="/etc/rwaf"
DATA_DIR="/var/lib/rwaf"
OPENRC_LOG_DIR="/var/log/rwaf"
SYSTEMD=1
UPDATE=0

usage() {
    cat <<'EOF'
Install or update rwaf on Linux.

Options:
  --version <tag|latest>   Release version to install/update to (default: latest)
  --prefix <dir>           Install prefix for the binary (default: /usr/local)
  --config-dir <dir>       Config directory (default: /etc/rwaf)
  --data-dir <dir>         State/data directory (default: /var/lib/rwaf)
  --update                 Update an existing installation, keeping config/state
  --no-systemd             Do not create a user or service (local install)
  -h, --help               Show this help
EOF
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --version) VERSION="${2:?missing value for --version}"; shift 2 ;;
            --version=*) VERSION="${1#*=}"; shift ;;
            --prefix) PREFIX="${2:?missing value for --prefix}"; shift 2 ;;
            --prefix=*) PREFIX="${1#*=}"; shift ;;
            --config-dir) CONFIG_DIR="${2:?missing value for --config-dir}"; shift 2 ;;
            --config-dir=*) CONFIG_DIR="${1#*=}"; shift ;;
            --data-dir) DATA_DIR="${2:?missing value for --data-dir}"; shift 2 ;;
            --data-dir=*) DATA_DIR="${1#*=}"; shift ;;
            --no-systemd) SYSTEMD=0; shift ;;
            --update) UPDATE=1; shift ;;
            -h|--help) usage; exit 0 ;;
            *) echo "unknown option: $1" >&2; usage; exit 1 ;;
        esac
    done
}

# Parse inside a function so the caller's positional parameters stay intact
# for the sudo/doas re-exec below.
parse_args "$@"

INIT="none"
if [ "$SYSTEMD" -eq 1 ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        INIT="systemd"
    elif command -v rc-update >/dev/null 2>&1 && command -v rc-service >/dev/null 2>&1; then
        if [ -e /run/openrc/softlevel ]; then
            INIT="openrc"
        else
            echo "[install] OpenRC is installed but not booted (container?); installing without a service" >&2
        fi
    else
        echo "[install] neither systemd nor OpenRC detected; installing without a service" >&2
    fi
fi

if [ "$INIT" != "none" ] && [ "$(id -u)" -ne 0 ]; then
    ELEVATE=""
    if command -v sudo >/dev/null 2>&1; then
        ELEVATE="sudo"
    elif command -v doas >/dev/null 2>&1; then
        ELEVATE="doas"
    fi
    if [ -n "$ELEVATE" ]; then
        # Detect a real script file (sh install.sh / ./install.sh) vs piped stdin
        # (curl ... | sh, where $0 is the shell name).
        SCRIPT_SOURCE=""
        case "$0" in
            sh|bash|dash|ash|ksh|zsh|-sh|-bash) ;;
            *) if [ -f "$0" ]; then SCRIPT_SOURCE="$0"; fi ;;
        esac
        if [ -n "$SCRIPT_SOURCE" ]; then
            echo "[install] service setup needs root; re-running with $ELEVATE..."
            exec "$ELEVATE" sh "$SCRIPT_SOURCE" "$@"
        fi
        # Piped invocation: fetch the script to a temp file so elevation can run
        # it, then clean it up afterwards.
        TMP_SCRIPT="$(mktemp "${TMPDIR:-/tmp}/rwaf-install.XXXXXX")"
        SELF_URL="${RWAF_INSTALL_URL:-https://raw.githubusercontent.com/${REPO}/main/install.sh}"
        echo "[install] service setup needs root; re-running with $ELEVATE..."
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL "$SELF_URL" -o "$TMP_SCRIPT"
        elif command -v wget >/dev/null 2>&1; then
            wget -qO "$TMP_SCRIPT" "$SELF_URL"
        else
            echo "error: curl or wget is required to re-run the installer with $ELEVATE" >&2
            exit 1
        fi
        exec "$ELEVATE" sh -c 'script="$1"; shift; sh "$script" "$@"; status=$?; rm -f "$script"; exit $status' _ "$TMP_SCRIPT" "$@"
    fi
    echo "error: installing a system service requires root (sudo/doas not available)." >&2
    echo "       Run as root or use --no-systemd for a local install." >&2
    exit 1
fi

group_exists() {
    getent group rwaf >/dev/null 2>&1 || grep -q "^rwaf:" /etc/group 2>/dev/null
}

ensure_rwaf_user() {
    if id -u rwaf >/dev/null 2>&1; then
        return 0
    fi
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin --user-group rwaf 2>/dev/null \
            || useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin rwaf 2>/dev/null \
            || true
    fi
    if ! id -u rwaf >/dev/null 2>&1 && command -v adduser >/dev/null 2>&1; then
        if command -v addgroup >/dev/null 2>&1 && ! group_exists; then
            addgroup -S rwaf 2>/dev/null || true
        fi
        adduser -S -D -H -h "$DATA_DIR" -s /sbin/nologin -G rwaf rwaf 2>/dev/null \
            || adduser -S -D -H -h "$DATA_DIR" -s /sbin/nologin rwaf 2>/dev/null \
            || true
    fi
    if id -u rwaf >/dev/null 2>&1; then
        echo "[install] created system user: rwaf"
    else
        echo "[install] warning: could not create user rwaf" >&2
    fi
}

LIBC="gnu"
if [ -f /etc/alpine-release ] \
    || (ldd --version 2>&1 | grep -qi musl) \
    || ls /lib/ld-musl-*.so.1 >/dev/null 2>&1; then
    LIBC="musl"
fi

case "$(uname -m)" in
    x86_64|amd64)
        if [ "$LIBC" = "musl" ]; then
            TRIPLE="x86_64-unknown-linux-musl"
        else
            TRIPLE="x86_64-unknown-linux-gnu"
        fi
        ;;
    aarch64|arm64)
        if [ "$LIBC" = "musl" ]; then
            TRIPLE="aarch64-unknown-linux-musl"
        else
            TRIPLE="aarch64-unknown-linux-gnu"
        fi
        ;;
    armv7l|armv7*)
        if [ "$LIBC" = "musl" ]; then
            TRIPLE="armv7-unknown-linux-musleabihf"
        else
            TRIPLE="armv7-unknown-linux-gnueabihf"
        fi
        ;;
    *)
        echo "error: unsupported architecture: $(uname -m)" >&2
        echo "       supported: x86_64, aarch64/arm64, armv7l" >&2
        exit 1
        ;;
esac

if [ "$VERSION" != "latest" ] && [ "${VERSION#v}" = "$VERSION" ]; then
    VERSION="v$VERSION"
fi

if [ "$VERSION" = "latest" ]; then
    ASSET_URL="https://github.com/${REPO}/releases/latest/download/rwaf-${TRIPLE}.tar.gz"
else
    ASSET_URL="https://github.com/${REPO}/releases/download/${VERSION}/rwaf-${TRIPLE}.tar.gz"
fi

download() {
    download_url="$1"
    download_dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$download_url" -o "$download_dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$download_dest" "$download_url"
    else
        echo "error: curl or wget is required" >&2
        exit 1
    fi
}

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' 0

echo "[install] target: $TRIPLE (libc: $LIBC), release: $VERSION"
echo "[install] downloading $ASSET_URL"
download "$ASSET_URL" "$WORK_DIR/rwaf.tar.gz"
tar -xzf "$WORK_DIR/rwaf.tar.gz" -C "$WORK_DIR"

if [ ! -f "$WORK_DIR/rwaf" ]; then
    echo "error: rwaf binary not found in archive" >&2
    exit 1
fi

install -d -m 0755 "$PREFIX/bin"
REAL_BIN_DIR="$PREFIX/lib/rwaf"
REAL_BIN="$REAL_BIN_DIR/rwaf"
install -d -m 0755 "$REAL_BIN_DIR"
install -m 0755 "$WORK_DIR/rwaf" "$REAL_BIN_DIR/.rwaf.new"
mv -f "$REAL_BIN_DIR/.rwaf.new" "$REAL_BIN"
ln -sfn "../lib/rwaf/rwaf" "$PREFIX/bin/rwaf"
echo "[install] binary installed: $PREFIX/bin/rwaf -> $REAL_BIN (release: $VERSION)"

install -d -m 0755 "$CONFIG_DIR"
CONFIG_FILE="$CONFIG_DIR/config.json"
if [ "$UPDATE" -eq 1 ] && [ ! -f "$CONFIG_FILE" ]; then
    echo "error: no existing config at $CONFIG_FILE; run install without --update first" >&2
    exit 1
fi
if [ -f "$CONFIG_DIR/config.json" ]; then
    echo "[install] keeping existing config: $CONFIG_FILE"
else
    if [ ! -f "$WORK_DIR/config.example.json" ]; then
        echo "error: config.example.json not found in archive" >&2
        exit 1
    fi
    install -m 0640 "$WORK_DIR/config.example.json" "$CONFIG_FILE"
    echo "[install] created config: $CONFIG_FILE (edit acme.email / listeners as needed)"
fi

install -d -m 0700 "$DATA_DIR"
echo "[install] data directory: $DATA_DIR"

if [ -f "$WORK_DIR/README.md" ]; then
    DOC_DIR="$PREFIX/share/doc/rwaf"
    install -d -m 0755 "$DOC_DIR"
    install -m 0644 "$WORK_DIR/README.md" "$DOC_DIR/README.md"
    if [ -f "$WORK_DIR/CHANGELOG.md" ]; then
        install -m 0644 "$WORK_DIR/CHANGELOG.md" "$DOC_DIR/CHANGELOG.md"
    fi
    if [ -f "$WORK_DIR/LICENSE" ]; then
        install -m 0644 "$WORK_DIR/LICENSE" "$DOC_DIR/LICENSE"
    fi
    if [ -f "$WORK_DIR/NOTICE" ]; then
        install -m 0644 "$WORK_DIR/NOTICE" "$DOC_DIR/NOTICE"
    fi
fi

if [ "$INIT" = "systemd" ] || [ "$INIT" = "openrc" ]; then
    if [ "$INIT" = "systemd" ]; then
        SERVICE_FILE="/etc/systemd/system/rwaf.service"
        STATUS_CMD_DESC="systemctl status rwaf | journalctl -u rwaf -f"
    else
        SERVICE_FILE="/etc/init.d/rwaf"
        STATUS_CMD_DESC="rc-service rwaf status | tail -f /var/log/rwaf/rwaf.log"
    fi

    if [ "$UPDATE" -eq 1 ] && [ ! -f "$SERVICE_FILE" ]; then
        echo "error: rwaf service not found at $SERVICE_FILE; run install without --update first" >&2
        exit 1
    fi

    ensure_rwaf_user
    chown -R rwaf:rwaf "$DATA_DIR"
    chmod 0700 "$DATA_DIR"
    chown -R rwaf:rwaf "$REAL_BIN_DIR"
    chmod 0755 "$REAL_BIN_DIR" "$REAL_BIN"
    if [ "$INIT" = "openrc" ]; then
        install -d -m 0750 "$OPENRC_LOG_DIR"
        if id -u rwaf >/dev/null 2>&1; then
            chown rwaf:rwaf "$OPENRC_LOG_DIR"
        fi
    fi
    if group_exists; then
        chown root:rwaf "$CONFIG_FILE"
        chmod 0640 "$CONFIG_FILE"
    else
        chown root:root "$CONFIG_FILE"
        chmod 0644 "$CONFIG_FILE"
    fi

    if [ "$INIT" = "systemd" ]; then
        cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=rwaf — Pure Rust WAF, managed edge proxy and web server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=rwaf
Group=rwaf
WorkingDirectory=$DATA_DIR
Environment=RWAF_CONFIG=$CONFIG_FILE
Environment=RWAF_MANAGED=1
ExecStart=$PREFIX/bin/rwaf
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
TimeoutStopSec=15
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
        echo "[install] systemd unit written: $SERVICE_FILE"
        systemctl daemon-reload
        systemctl enable rwaf >/dev/null 2>&1 || true
        systemctl restart rwaf
        echo "[install] service enabled and started (systemd)"
    else
        cat > "$SERVICE_FILE" <<EOF
#!/sbin/openrc-run
name="rwaf"
description="rwaf — Pure Rust WAF, managed edge proxy and web server"

command="$PREFIX/bin/rwaf"
supervisor="supervise-daemon"
respawn_delay=1
respawn_max=0
respawn_period=5
command_user="rwaf:rwaf"
directory="$DATA_DIR"
pidfile="/run/rwaf.pid"
output_log="$OPENRC_LOG_DIR/rwaf.log"
error_log="$OPENRC_LOG_DIR/rwaf.log"
capabilities="^cap_net_bind_service"
export RWAF_CONFIG="$CONFIG_FILE"
export RWAF_MANAGED=1

depend() {
    need net
    after firewall
}

start_pre() {
    if command -v setcap >/dev/null 2>&1; then
        setcap cap_net_bind_service=+ep "$REAL_BIN" 2>/dev/null || true
    fi
}
EOF
        chmod 0755 "$SERVICE_FILE"
        echo "[install] OpenRC service script written: $SERVICE_FILE"
        rc-update add rwaf default >/dev/null 2>&1 || true
        rc-service rwaf restart
        echo "[install] service enabled and started (OpenRC)"
    fi

    if [ "$UPDATE" -eq 1 ]; then
        echo "[install] updated binary and restarted rwaf service ($INIT)"
        echo "[install] config/state preserved: $CONFIG_FILE | $DATA_DIR"
        echo "[install] verify: $STATUS_CMD_DESC"
    else
        echo "[install] admin UI: http://127.0.0.1:9090 (first visit: create admin account)"
        echo "[install] manage: $STATUS_CMD_DESC"
        echo "[install] config: $CONFIG_FILE | data: $DATA_DIR/data/state.json (json backend)"
        echo "[install] open TCP 80/443 in your firewall; for remote admin use SSH tunnel or TLS proxy"
    fi
else
    if [ "$UPDATE" -eq 1 ]; then
        echo "[install] local update complete (release: $VERSION)"
        echo "[install] config/state preserved: $CONFIG_FILE | $DATA_DIR"
        echo "[install] restart any running rwaf process to apply the new binary:"
        echo "    cd \"$DATA_DIR\" && RWAF_CONFIG=\"$CONFIG_FILE\" \"$PREFIX/bin/rwaf\""
    else
        echo "[install] local install complete (release: $VERSION)"
        echo "[install] run from the data directory so relative state paths resolve:"
        echo "    cd \"$DATA_DIR\" && RWAF_CONFIG=\"$CONFIG_FILE\" \"$PREFIX/bin/rwaf\""
        echo "[install] for ports 80/443 either run as root or grant CAP_NET_BIND_SERVICE:"
        echo "    sudo setcap cap_net_bind_service=+ep \"$REAL_BIN\""
        echo "[install] admin UI: http://127.0.0.1:9090 (first visit: create admin account)"
    fi
fi
