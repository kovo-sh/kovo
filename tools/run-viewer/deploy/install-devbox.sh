#!/usr/bin/env bash
# Install the run viewer on a machine that also holds private logins: a sandboxed SYSTEM unit for the viewer, and a USER
# timer that fetches runs from the workers. It needs no root itself; it prints the commands that do. Running it again
# rewrites the units and keeps the access token.
#
# Usage: tools/run-viewer/deploy/install-devbox.sh --roots <dir1,dir2,...> [--workers <w1,w2,...>] [--dest <dir>]
#          [--staging <dir>] [--min-free-gb <n>] [--remote-repo <path>] [--bind-host 127.0.0.1] [--dry-run]
#   --roots        benchmark folders on the workers; quote it, so that ~ is the worker's home folder
#   --workers      machines to fetch from (default: kovo-worker-0 to kovo-worker-4)
#   --dest         folder here for the cleaned copies (default: ~/.local/share/kovo-run-viewer/runs)
#   --staging      folder on each worker for copies on their way (default: ~/.local/share/kovo-run-viewer/staging)
#   --min-free-gb  stop fetching at this much free disk space, in GiB (default: 50)
#   --remote-repo  the checkout on each worker (default: ~/guardian)
#   --bind-host    only 127.0.0.1 is accepted
#   --dry-run      print the units and write nothing
set -euo pipefail

fail() {
  echo "install-devbox.sh: $1" >&2
  exit 2
}

# The ~ in these two is the worker's home folder, so it must stay as it is.
# shellcheck disable=SC2088
STAGING='~/.local/share/kovo-run-viewer/staging'
# shellcheck disable=SC2088
REMOTE_REPO='~/guardian'
WORKERS=kovo-worker-0,kovo-worker-1,kovo-worker-2,kovo-worker-3,kovo-worker-4
ROOTS=
DEST="$HOME/.local/share/kovo-run-viewer/runs"
MIN_FREE_GB=50
BIND_HOST=127.0.0.1
DRY_RUN=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift; continue ;;
    -h | --help) sed -n '2,16p' "$0"; exit 0 ;;
    --roots | --workers | --dest | --staging | --min-free-gb | --remote-repo | --bind-host) ;;
    *) fail "unknown option: $1" ;;
  esac
  [[ -n "${2:-}" ]] || fail "$1 needs a value"
  case "$1" in
    --roots) ROOTS=$2 ;;
    --workers) WORKERS=$2 ;;
    --dest) DEST=$2 ;;
    --staging) STAGING=$2 ;;
    --min-free-gb) MIN_FREE_GB=$2 ;;
    --remote-repo) REMOTE_REPO=$2 ;;
    --bind-host) BIND_HOST=$2 ;;
  esac
  shift 2
done
[[ -n "$ROOTS" ]] || fail '--roots is required'
[[ "$BIND_HOST" == 127.0.0.1 ]] || fail "--bind-host must be 127.0.0.1, not $BIND_HOST; tailscale serve does the rest"
[[ "$MIN_FREE_GB" =~ ^[0-9]+(\.[0-9]+)?$ ]] || fail '--min-free-gb must be a number, zero or more'
[[ "$WORKERS" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*(,[A-Za-z0-9_][A-Za-z0-9_.-]*)*$ ]] || fail '--workers must be machine names'

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
# The program itself: a version manager's stand-in on PATH would not work inside the sandbox.
NODE="$(node -p 'fs.realpathSync(process.execPath)')" || fail 'node is not on PATH'
USER="$(id -un)"
GROUP="$(id -gn)"
[[ "$DEST" == '~' || "$DEST" == '~/'* ]] && DEST="$HOME${DEST:1}"
DEST="$(realpath -m -- "$DEST")"

CONFIG="$(realpath -m -- "${XDG_CONFIG_HOME:-$HOME/.config}")"
USER_UNIT_DIR="$CONFIG/systemd/user"
VIEWER_DIR="$CONFIG/kovo-run-viewer"
TOKEN_FILE="$VIEWER_DIR/token.env"
# These also stand in lists, where a space or a colon would split them.
for value in "$REPO" "$NODE" "$DEST" "$TOKEN_FILE"; do
  [[ "$value" =~ ^/[A-Za-z0-9_@+=,./-]+$ ]] || fail "a path holds a character systemd would read differently: $value"
done
for value in "$STAGING" "$REMOTE_REPO"; do
  [[ "$value" =~ ^(~/|/)?[A-Za-z0-9_./-]+$ ]] || fail "not a plain path on the workers: $value"
done
[[ "$ROOTS" != *[\"\\%\$[:cntrl:]]* ]] || fail "--roots holds a character systemd would read differently: $ROOTS"
case "$HOME/" in
  /home/* | /root/*) ;;
  *) echo "warning: ProtectHome only hides /home and /root, not $HOME" >&2 ;;
esac

render() {
  local text name
  text="$(<"$HERE/$1")"
  for name in REPO NODE DEST TOKEN_FILE USER GROUP WORKERS ROOTS STAGING MIN_FREE_GB REMOTE_REPO; do
    text="${text//"@$name@"/"${!name}"}"
  done
  printf '%s\n' "$text"
}
VIEWER_UNIT=kovo-run-viewer-devbox.service
PULL_UNITS=(kovo-run-viewer-pull.service kovo-run-viewer-pull.timer)

if [[ "$DRY_RUN" == 1 ]]; then
  echo 'dry run: nothing is written'
  echo "--- /etc/systemd/system/$VIEWER_UNIT"
  render "$VIEWER_UNIT"
  for unit in "${PULL_UNITS[@]}"; do
    echo "--- $USER_UNIT_DIR/$unit"
    render "$unit"
  done
else
  umask 077
  mkdir -p "$USER_UNIT_DIR" "$VIEWER_DIR" "$DEST"
  chmod 700 "$VIEWER_DIR" "$DEST"
  if [[ ! -s "$TOKEN_FILE" ]]; then
    "$NODE" -p '"KOVO_RUN_VIEWER_TOKEN=" + crypto.randomBytes(32).toString("base64url")' >"$TOKEN_FILE"
  fi
  chmod 600 "$TOKEN_FILE"
  render "$VIEWER_UNIT" >"$VIEWER_DIR/$VIEWER_UNIT"
  for unit in "${PULL_UNITS[@]}"; do render "$unit" >"$USER_UNIT_DIR/$unit"; done
  echo "written to $VIEWER_DIR and $USER_UNIT_DIR; the access token is in $TOKEN_FILE"
fi

echo 'To start the viewer:'
[[ -f "$REPO/tools/run-viewer/dist/index.html" ]] || echo "  (cd \"$REPO\" && npx vite build tools/run-viewer)"
echo "  sudo install -m 0644 \"$VIEWER_DIR/$VIEWER_UNIT\" /etc/systemd/system/$VIEWER_UNIT"
echo '  sudo systemctl daemon-reload'
echo "  sudo systemctl enable --now $VIEWER_UNIT"
echo '  tailscale serve --bg --https=4180 http://127.0.0.1:4180'
echo 'To fetch runs every 30 minutes, also while logged out:'
echo '  systemctl --user daemon-reload'
echo '  systemctl --user enable --now kovo-run-viewer-pull.timer'
echo '  loginctl enable-linger'
