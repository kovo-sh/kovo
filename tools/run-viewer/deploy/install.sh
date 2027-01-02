#!/usr/bin/env bash
# Install the run viewer and its sweep as systemd USER units, and print the commands that start them. Running it again
# rewrites the units and keeps the access token.
#
# Usage: tools/run-viewer/deploy/install.sh --roots <dir1,dir2,...> [--bench-host <host>] [--dest <dir>]
#          [--remote-dest <user@host:path>] [--bind-host <address>] [--dry-run]
#   --roots        benchmark folders to collect from; no other folder is read
#   --bench-host   the shared machine (default: kovo-worker-4)
#   --dest         folder for the cleaned copies (default: ~/.local/share/kovo-run-viewer/runs)
#   --remote-dest  where other machines deliver to (default: the default folder on the shared machine)
#   --bind-host    loopback or private address the viewer listens on (default: 127.0.0.1)
#   --dry-run      print the units and write nothing
set -euo pipefail

fail() {
  echo "install.sh: $1" >&2
  exit 2
}

BENCH_HOST=kovo-worker-4
ROOTS=
DEST="$HOME/.local/share/kovo-run-viewer/runs"
REMOTE_DEST=
BIND_HOST=127.0.0.1
DRY_RUN=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift; continue ;;
    -h | --help) sed -n '2,13p' "$0"; exit 0 ;;
    --bench-host | --roots | --dest | --remote-dest | --bind-host) ;;
    *) fail "unknown option: $1" ;;
  esac
  [[ -n "${2:-}" ]] || fail "$1 needs a value"
  case "$1" in
    --bench-host) BENCH_HOST=$2 ;;
    --roots) ROOTS=$2 ;;
    --dest) DEST=$2 ;;
    --remote-dest) REMOTE_DEST=$2 ;;
    --bind-host) BIND_HOST=$2 ;;
  esac
  shift 2
done
[[ -n "$ROOTS" ]] || fail '--roots is required'
REMOTE_DEST=${REMOTE_DEST:-$BENCH_HOST:.local/share/kovo-run-viewer/runs}

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
NODE="$(command -v node)" || fail 'node is not on PATH'

# An allowlist, so 0.0.0.0, ::, public addresses and names that may resolve to one are all refused.
"$NODE" -e '
  const { BlockList, isIP } = require("node:net")
  const own = new BlockList()
  for (const [net, bits] of [["127.0.0.0", 8], ["10.0.0.0", 8], ["172.16.0.0", 12], ["192.168.0.0", 16], ["100.64.0.0", 10]])
    own.addSubnet(net, bits, "ipv4")
  own.addAddress("::1", "ipv6")
  own.addSubnet("fc00::", 7, "ipv6")
  const [host] = process.argv.slice(1)
  process.exit(isIP(host) && own.check(host, isIP(host) === 6 ? "ipv6" : "ipv4") ? 0 : 1)
' -- "$BIND_HOST" || fail "--bind-host must be a loopback or private address, not $BIND_HOST"

# The unit files need absolute paths, and the shell expands ~ only at the start of a word.
absolute() {
  local path=$1
  [[ "$path" == '~' || "$path" == '~/'* ]] && path="$HOME${path:1}"
  realpath -ms -- "$path"
}
DEST="$(absolute "$DEST")"
IFS=, read -ra PARTS <<<"$ROOTS"
ROOTS=
for part in "${PARTS[@]}"; do
  [[ -z "$part" ]] || ROOTS+="${ROOTS:+,}$(absolute "$part")"
done

# The sweep's own check of the destination and the shared machine.
"$NODE" "$REPO/tools/run-viewer/collect/sweep.mts" --check --roots "$ROOTS" --dest "$DEST" \
  --bench-host "$BENCH_HOST" --remote-dest "$REMOTE_DEST" >&2 || fail 'nothing was installed'

CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}"
UNIT_DIR="$CONFIG/systemd/user"
TOKEN_DIR="$CONFIG/kovo-run-viewer"
TOKEN_FILE="$TOKEN_DIR/token.env"
for value in "$REPO" "$NODE" "$DEST" "$ROOTS" "$TOKEN_FILE"; do
  # systemd gives these a meaning of their own, even inside quotes.
  [[ "$value" != *[\"\\%\$[:cntrl:]]* ]] || fail "a path holds a character systemd would read differently: $value"
done

render() {
  local text name
  text="$(<"$HERE/$1")"
  for name in REPO NODE DEST ROOTS TOKEN_FILE BENCH_HOST REMOTE_DEST BIND_HOST; do
    text="${text//"@$name@"/"${!name}"}"
  done
  printf '%s\n' "$text"
}
UNITS=(kovo-run-viewer.service kovo-run-viewer-sweep.service kovo-run-viewer-sweep.timer)

if [[ "$DRY_RUN" == 1 ]]; then
  echo 'dry run: nothing is written'
  for unit in "${UNITS[@]}"; do
    echo "--- $UNIT_DIR/$unit"
    render "$unit"
  done
else
  umask 077
  mkdir -p "$UNIT_DIR" "$TOKEN_DIR" "$DEST"
  chmod 700 "$TOKEN_DIR" "$DEST"
  if [[ ! -s "$TOKEN_FILE" ]]; then
    "$NODE" -p '"KOVO_RUN_VIEWER_TOKEN=" + crypto.randomBytes(32).toString("base64url")' >"$TOKEN_FILE"
  fi
  chmod 600 "$TOKEN_FILE"
  for unit in "${UNITS[@]}"; do render "$unit" >"$UNIT_DIR/$unit"; done
  echo "installed in $UNIT_DIR; the access token is in $TOKEN_FILE"
fi

echo 'To start:'
echo '  systemctl --user daemon-reload'
echo '  systemctl --user enable --now kovo-run-viewer-sweep.timer'
echo "On the shared machine ($BENCH_HOST) also:"
[[ -f "$REPO/tools/run-viewer/dist/index.html" ]] || echo "  (cd \"$REPO\" && npx vite build tools/run-viewer)"
echo '  systemctl --user enable --now kovo-run-viewer.service'
echo 'To keep both running while logged out:'
echo '  loginctl enable-linger'
