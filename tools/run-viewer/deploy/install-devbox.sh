#!/usr/bin/env bash
# Install the run viewer on a machine that also holds private logins: a sandboxed SYSTEM unit for the viewer, and USER
# timers that fetch runs from the workers and keep the viewer up to date with main. It needs no root itself; it prints the
# commands that do. Running it again rewrites the units and keeps the access token, when there is one.
#
# Usage: tools/run-viewer/deploy/install-devbox.sh --roots <dir1,dir2,...> [--workers <w1,w2,...>] [--dest <dir>]
#          [--staging <dir>] [--min-free-gb <n>] [--remote-repo <path>] [--dry-run]
#          [--worker-repo <host>=<path>]...
#          [--warn-free-gb <n>] [--warn-notify-url <url>]
#          [--auth tailscale] [--allowed-domains <d1,d2,...>] [--allowed-accounts <a1,a2,...>]
#          [--auth token [--bind-host 127.0.0.1]]
#          [--auth none --allowed-hosts <h1,h2,...>]
#   --roots        benchmark folders on the workers; quote it, so that ~ is the worker's home folder
#   --workers      machines to fetch from, and to build the viewer on: the first that can be reached (default: kovo-worker-0 to kovo-worker-4)
#   --dest         folder here for the cleaned copies (default: ~/.local/share/kovo-run-viewer/runs)
#   --staging      folder on each worker for copies on their way (default: ~/.local/share/kovo-run-viewer/staging)
#   --min-free-gb  stop fetching at this much free disk space, in GiB (default: 50)
#   --warn-free-gb     post one message when less than this is free, in GiB; 0 for never (default: 250)
#   --warn-notify-url  where to post it; '' for nowhere
#                      (default: http://localhost:8787/api/rooms/session-visualizer-v2/chat)
#   --remote-repo  the checkout on each worker (default: ~/guardian)
#   --worker-repo  the checkout on that one of the --workers instead, as <host>=<path>; repeatable, the last for a host counts
#   --auth         tailscale (default): people sign in with their Tailscale account; token: one shared access token;
#                  none: no sign-in, for everyone the private network lets reach this machine
#   --allowed-domains   whole domains whose accounts may open the viewer; not one where anyone can get an account
#   --allowed-accounts  single accounts that may; --auth tailscale needs at least one domain or account
#   --allowed-hosts     with --auth none, which needs it: the names people open the viewer under, as host or host:port
#   --bind-host    with --auth token; only 127.0.0.1 is accepted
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
WORKER_REPOS=()
WORKERS=kovo-worker-0,kovo-worker-1,kovo-worker-2,kovo-worker-3,kovo-worker-4
ROOTS=
DEST="$HOME/.local/share/kovo-run-viewer/runs"
MIN_FREE_GB=50
WARN_FREE_GB=250
WARN_NOTIFY_URL=http://localhost:8787/api/rooms/session-visualizer-v2/chat
AUTH=tailscale
ALLOWED_DOMAINS=
ALLOWED_ACCOUNTS=
ALLOWED_HOSTS=
BIND_HOST=
DRY_RUN=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift; continue ;;
    -h | --help) sed -n '2,29p' "$0"; exit 0 ;;
    --roots | --workers | --dest | --staging | --min-free-gb | --remote-repo | --bind-host) ;;
    --auth | --allowed-domains | --allowed-accounts | --allowed-hosts) ;;
    --warn-free-gb | --warn-notify-url | --worker-repo) ;;
    *) fail "unknown option: $1" ;;
  esac
  # An empty URL is an answer too.
  [[ -n "${2:-}" || ("$1" == --warn-notify-url && $# -ge 2) ]] || fail "$1 needs a value"
  case "$1" in
    --roots) ROOTS=$2 ;;
    --workers) WORKERS=$2 ;;
    --dest) DEST=$2 ;;
    --staging) STAGING=$2 ;;
    --min-free-gb) MIN_FREE_GB=$2 ;;
    --warn-free-gb) WARN_FREE_GB=$2 ;;
    --warn-notify-url) WARN_NOTIFY_URL=$2 ;;
    --remote-repo) REMOTE_REPO=$2 ;;
    --worker-repo) WORKER_REPOS+=("$2") ;;
    --bind-host) BIND_HOST=$2 ;;
    --auth) AUTH=$2 ;;
    --allowed-domains) ALLOWED_DOMAINS=$2 ;;
    --allowed-accounts) ALLOWED_ACCOUNTS=$2 ;;
    --allowed-hosts) ALLOWED_HOSTS=$2 ;;
  esac
  shift 2
done
[[ -n "$ROOTS" ]] || fail '--roots is required'
[[ "$AUTH" == none || -z "$ALLOWED_HOSTS" ]] || fail '--allowed-hosts needs --auth none'
case "$AUTH" in
  tailscale)
    [[ -z "$BIND_HOST" ]] || fail '--auth tailscale listens on a Unix socket only; leave out --bind-host'
    [[ -n "$ALLOWED_DOMAINS$ALLOWED_ACCOUNTS" ]] ||
      fail '--auth tailscale needs --allowed-domains or --allowed-accounts'
    ;;
  token)
    [[ "${BIND_HOST:=127.0.0.1}" == 127.0.0.1 ]] ||
      fail "--bind-host must be 127.0.0.1, not $BIND_HOST; tailscale serve does the rest"
    [[ -z "$ALLOWED_DOMAINS$ALLOWED_ACCOUNTS" ]] ||
      fail '--allowed-domains and --allowed-accounts need --auth tailscale'
    ;;
  none)
    [[ -z "$BIND_HOST" ]] || fail '--auth none listens on a Unix socket only; leave out --bind-host'
    [[ -z "$ALLOWED_DOMAINS$ALLOWED_ACCOUNTS" ]] ||
      fail '--allowed-domains and --allowed-accounts need --auth tailscale'
    [[ -n "$ALLOWED_HOSTS" ]] || fail '--auth none needs --allowed-hosts'
    ;;
  *) fail '--auth must be tailscale, token or none' ;;
esac
[[ "$MIN_FREE_GB" =~ ^[0-9]+(\.[0-9]+)?$ ]] || fail '--min-free-gb must be a number, zero or more'
[[ "$WARN_FREE_GB" =~ ^[0-9]+(\.[0-9]+)?$ ]] || fail '--warn-free-gb must be a number, zero or more'
[[ -z "$WARN_NOTIFY_URL" || "$WARN_NOTIFY_URL" =~ ^https?://[A-Za-z0-9_+=,.:/?\&~-]+$ ]] ||
  fail '--warn-notify-url must be a plain http or https URL'
# Without a threshold or an address there is nothing to send.
WARN_FLAGS=
if [[ "$WARN_FREE_GB" =~ [1-9] && -n "$WARN_NOTIFY_URL" ]]; then
  WARN_FLAGS=" --warn-free-gb \"$WARN_FREE_GB\" --warn-notify-url \"$WARN_NOTIFY_URL\""
fi
[[ "$WORKERS" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*(,[A-Za-z0-9_][A-Za-z0-9_.-]*)*$ ]] || fail '--workers must be machine names'
# As pull-sweep.mts takes them. None given leaves nothing behind in the unit.
WORKER_REPO_FLAGS=
for value in "${WORKER_REPOS[@]}"; do
  [[ "$value" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*=(~/|/)?\.?[A-Za-z0-9_][A-Za-z0-9_./-]*$ && "/${value#*=}/" != */../* ]] ||
    fail "--worker-repo must be <machine name>=<plain path>, not $value"
  [[ ",$WORKERS," == *",${value%%=*},"* ]] ||
    fail "--worker-repo names ${value%%=*}, which is not one of the --workers: $WORKERS"
  WORKER_REPO_FLAGS+=" --worker-repo \"$value\""
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
# The program itself: a version manager's stand-in on PATH would not work inside the sandbox.
NODE="$(node -p 'fs.realpathSync(process.execPath)')" || fail 'node is not on PATH'
USER="$(id -un)"
GROUP="$(id -gn)"
if [[ "$AUTH" == tailscale ]]; then
  # The server's own check, so that the two cannot disagree; it prints the lists as the server will compare them.
  LISTS="$("$NODE" --input-type=module -e '
    const [signIn, domains, accounts] = process.argv.slice(1)
    const { parseAllowlist } = await import(signIn)
    try {
      const { allowedDomains, allowedAccounts } = parseAllowlist(domains, accounts)
      console.log(`${allowedDomains}\n${allowedAccounts}`)
    } catch (error) {
      console.error(error.message)
      process.exit(2)
    }' "$REPO/tools/run-viewer/server/sign-in.ts" "$ALLOWED_DOMAINS" "$ALLOWED_ACCOUNTS")" ||
    fail 'the allowed domains or accounts are not right'
  ALLOWED_DOMAINS="${LISTS%%$'\n'*}"
  ALLOWED_ACCOUNTS=
  [[ "$LISTS" != *$'\n'* ]] || ALLOWED_ACCOUNTS="${LISTS#*$'\n'}"
  [[ "$ALLOWED_DOMAINS$ALLOWED_ACCOUNTS" =~ ^[a-z0-9_.,@+-]+$ ]] ||
    fail 'an allowed account holds a character systemd would read differently'
elif [[ "$AUTH" == none ]]; then
  # The server's own check again. What it lets through holds nothing systemd would read differently.
  ALLOWED_HOSTS="$("$NODE" --input-type=module -e '
    const [signIn, hosts] = process.argv.slice(1)
    const { parseAllowedHosts } = await import(signIn)
    try {
      console.log(parseAllowedHosts(hosts).join())
    } catch (error) {
      console.error(error.message)
      process.exit(2)
    }' "$REPO/tools/run-viewer/server/sign-in.ts" "$ALLOWED_HOSTS")" ||
    fail 'the allowed hosts are not right'
fi
[[ "$DEST" == '~' || "$DEST" == '~/'* ]] && DEST="$HOME${DEST:1}"
DEST="$(realpath -m -- "$DEST")"
# The viewer's releases, made by update-devbox.mts.
APP="$(realpath -m -- "$HOME/.local/share/kovo-run-viewer/app")"

CONFIG="$(realpath -m -- "${XDG_CONFIG_HOME:-$HOME/.config}")"
USER_UNIT_DIR="$CONFIG/systemd/user"
VIEWER_DIR="$CONFIG/kovo-run-viewer"
TOKEN_FILE="$VIEWER_DIR/token.env"
# These also stand in lists, where a space or a colon would split them.
for value in "$REPO" "$NODE" "$DEST" "$TOKEN_FILE" "$APP"; do
  [[ "$value" =~ ^/[A-Za-z0-9_@+=,./-]+$ ]] || fail "a path holds a character systemd would read differently: $value"
done
for value in "$STAGING" "$REMOTE_REPO"; do
  [[ "$value" =~ ^(~/|/)?[A-Za-z0-9_./-]+$ ]] || fail "not a plain path on the workers: $value"
done
[[ "$ROOTS" != *[\"\\%\$[:cntrl:]]* ]] || fail "--roots holds a character systemd would read differently: $ROOTS"
[[ "$USER" =~ ^[A-Za-z0-9_.@-]+$ ]] || fail "a user name polkit would read differently: $USER"
case "$HOME/" in
  /home/* | /root/*) ;;
  *) echo "warning: ProtectHome only hides /home and /root, not $HOME" >&2 ;;
esac

render() {
  local text name
  text="$(<"$HERE/$1")"
  for name in REPO NODE DEST APP TOKEN_FILE USER GROUP AUTH SERVE_TARGET LIVE_HOST WORKERS ROOTS STAGING MIN_FREE_GB REMOTE_REPO \
    WORKER_REPO_FLAGS WARN_FLAGS ALLOWED_DOMAINS ALLOWED_ACCOUNTS ALLOWED_HOSTS; do
    text="${text//"@$name@"/"${!name}"}"
  done
  printf '%s\n' "$text"
}
# One name for every kind, so that installing one always replaces the other.
VIEWER_UNIT=kovo-run-viewer-devbox.service
SERVE_TARGET=unix:/run/kovo-run-viewer/viewer.sock
case "$AUTH" in
  none) VIEWER_TEMPLATE=$VIEWER_UNIT ;;
  tailscale) VIEWER_TEMPLATE=kovo-run-viewer-devbox-tailscale.service ;;
  token)
    VIEWER_TEMPLATE=kovo-run-viewer-devbox-token.service
    SERVE_TARGET=http://127.0.0.1:4180
    ;;
esac
# A name the viewer answers to, for the updater's look at it after a switch.
LIVE_HOST=localhost
[[ "$AUTH" != none ]] || LIVE_HOST="${ALLOWED_HOSTS%%,*}"
USER_UNITS=(
  kovo-run-viewer-pull.service kovo-run-viewer-pull.timer
  kovo-run-viewer-update.service kovo-run-viewer-update.timer
)
RESTART_RULE=kovo-run-viewer-update.rules
RULE_TARGET=/etc/polkit-1/rules.d/49-kovo-run-viewer-update.rules

if [[ "$DRY_RUN" == 1 ]]; then
  echo 'dry run: nothing is written'
  echo "--- /etc/systemd/system/$VIEWER_UNIT"
  render "$VIEWER_TEMPLATE"
  echo "--- $RULE_TARGET"
  render "$RESTART_RULE"
  for unit in "${USER_UNITS[@]}"; do
    echo "--- $USER_UNIT_DIR/$unit"
    render "$unit"
  done
else
  umask 077
  mkdir -p "$USER_UNIT_DIR" "$VIEWER_DIR" "$DEST" "$APP"
  chmod 700 "$VIEWER_DIR" "$DEST" "$APP"
  if [[ "$AUTH" == token ]]; then
    if [[ ! -s "$TOKEN_FILE" ]]; then
      "$NODE" -p '"KOVO_RUN_VIEWER_TOKEN=" + crypto.randomBytes(32).toString("base64url")' >"$TOKEN_FILE"
    fi
    chmod 600 "$TOKEN_FILE"
  fi
  render "$VIEWER_TEMPLATE" >"$VIEWER_DIR/$VIEWER_UNIT"
  render "$RESTART_RULE" >"$APP/$RESTART_RULE"
  for unit in "${USER_UNITS[@]}"; do render "$unit" >"$USER_UNIT_DIR/$unit"; done
  echo "written to $VIEWER_DIR, $APP and $USER_UNIT_DIR"
  [[ "$AUTH" != token ]] || echo "the access token is in $TOKEN_FILE"
fi

echo 'To let the updater restart the viewer, and nothing else:'
echo "  sudo install -m 0644 \"$APP/$RESTART_RULE\" $RULE_TARGET"
echo 'To have a worker build the first release from main, and start the viewer:'
echo '  systemctl --user daemon-reload'
echo '  systemctl --user start kovo-run-viewer-update.service'
echo "  sudo install -m 0644 \"$VIEWER_DIR/$VIEWER_UNIT\" /etc/systemd/system/$VIEWER_UNIT"
echo '  sudo systemctl daemon-reload'
echo "  sudo systemctl enable --now $VIEWER_UNIT"
echo "  sudo systemctl restart $VIEWER_UNIT"
echo "  tailscale serve --bg --https=4180 $SERVE_TARGET"
# An access token from an earlier --auth token install opens nothing any more, but it should not lie around.
if [[ "$AUTH" != token && -e "$TOKEN_FILE" ]]; then
  echo 'Once the viewer opens without the old access token, remove it:'
  echo "  rm \"$TOKEN_FILE\""
fi
echo 'To update the viewer after each change to it on main, also while logged out:'
echo '  systemctl --user enable --now kovo-run-viewer-update.timer'
echo '  loginctl enable-linger'
echo 'To fetch runs every 30 minutes, also while logged out:'
echo '  systemctl --user daemon-reload'
echo '  systemctl --user enable --now kovo-run-viewer-pull.timer'
echo '  loginctl enable-linger'
