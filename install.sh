#!/usr/bin/env bash
# rwaf installer for Linux (systemd service or local --no-systemd install).
#
# Usage:
#   sudo ./install.sh                       # latest release + systemd service
#   sudo ./install.sh --version v0.1.0      # pin a release tag
#   ./install.sh --no-systemd --prefix ...  # local install without a service
#   ./install.sh --help
set -euo pipefail

REPO="beyhano/rwaf"
VERSION="latest"
PREFIX="/usr/local"
CONFIG_DIR="/etc/rwaf"
DATA_DIR="/var/lib/rwaf"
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
  --no-systemd             Do not create a user or systemd unit (local install)
  -h, --help               Show this help
EOF
}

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

if [ "$SYSTEMD" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
    echo "error: running with systemd setup requires root. Use: sudo $0 $*" >&2
    echo "       (for a user-level install without a service use --no-systemd)" >&2
    exit 1
fi

if [ "$SYSTEMD" -eq 1 ] && ! command -v systemctl >/dev/null 2>&1; then
    echo "[install] systemd not found (e.g. Alpine/OpenRC); falling back to local layout without a service" >&2
    SYSTEMD=0
fi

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
    local url="$1" dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        echo "error: curl or wget is required" >&2
        exit 1
    fi
}

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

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
fi

if [ "$SYSTEMD" -eq 1 ]; then
    UNIT_FILE="/etc/systemd/system/rwaf.service"
    if [ "$UPDATE" -eq 1 ]; then
        if [ ! -f "$UNIT_FILE" ]; then
            echo "error: rwaf systemd service not found at $UNIT_FILE; run install without --update first" >&2
            exit 1
        fi
        if id -u rwaf >/dev/null 2>&1; then
            chown -R rwaf:rwaf "$REAL_BIN_DIR"
            chmod 0755 "$REAL_BIN_DIR" "$REAL_BIN"
        fi
        systemctl restart rwaf
        echo "[install] updated binary and restarted rwaf service"
        echo "[install] config/state preserved: $CONFIG_FILE | $DATA_DIR"
        echo "[install] verify: systemctl status rwaf | journalctl -u rwaf -f"
        exit 0
    fi

    if ! id -u rwaf >/dev/null 2>&1; then
        useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin --user-group rwaf 2>/dev/null \
            || useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin rwaf
        echo "[install] created system user: rwaf"
    fi

    chown -R rwaf:rwaf "$DATA_DIR"
    chmod 0700 "$DATA_DIR"
    chown -R rwaf:rwaf "$REAL_BIN_DIR"
    chmod 0755 "$REAL_BIN_DIR" "$REAL_BIN"
    if getent group rwaf >/dev/null 2>&1; then
        chown root:rwaf "$CONFIG_FILE"
        chmod 0640 "$CONFIG_FILE"
    else
        chown root:root "$CONFIG_FILE"
        chmod 0644 "$CONFIG_FILE"
    fi

    UNIT_FILE="/etc/systemd/system/rwaf.service"
    cat > "$UNIT_FILE" <<EOF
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
ExecStart=$PREFIX/bin/rwaf
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    echo "[install] systemd unit written: $UNIT_FILE"

    systemctl daemon-reload
    systemctl enable rwaf >/dev/null 2>&1 || true
    systemctl restart rwaf
    echo "[install] service enabled and started"
    echo "[install] admin UI: http://127.0.0.1:9090 (first visit: create admin account)"
    echo "[install] manage: systemctl status rwaf | journalctl -u rwaf -f"
    echo "[install] config: $CONFIG_FILE | data: $DATA_DIR/data/state.json (json backend)"
    echo "[install] open TCP 80/443 in your firewall; for remote admin use SSH tunnel or TLS proxy"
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
