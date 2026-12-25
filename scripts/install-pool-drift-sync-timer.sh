#!/usr/bin/env bash
# FLEET-OPS-AUTOMATIONS: a — install the 30-minute drift-only pool sync as a systemd USER timer.
#
# Writes ~/.config/systemd/user/kovo-pool-drift-sync.{service,timer} (oneshot service running
# scripts/pool-drift-sync-cron.mts from the PRIMARY checkout, never an ephemeral worktree), then
# `systemctl --user daemon-reload` + `enable --now` the timer. `--dry-run` prints the units and the
# systemctl commands and writes nothing. Re-running is idempotent (units are rewritten in place).
#
# Usage:
#   scripts/install-pool-drift-sync-timer.sh [--dry-run] [--repo <path>]
( [ -z "${NODE_TEST_CONTEXT:-}" ] || exit 0; d="${KOVO_STATE_DIR:-${HOME:-}/.config/kovo}"; { mkdir -p "$d" && printf '%s"ts":"%s","host":"%s"}\n' '{"path":"scripts/install-pool-drift-sync-timer.sh","repo":"kovo",' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(uname -n)" >>"$d/script-usage.jsonl"; } 2>/dev/null; printf '%s\n' '[stale-watch] scripts/install-pool-drift-sync-timer.sh has no caller and is due for deletion; add a caller or "# @keep-rare: <reason>" to keep it' >&2 ) || :
set -euo pipefail

DRY_RUN=0
REPO_ARG=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --repo)
      REPO_ARG="${2:?--repo requires a path}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,10p' "$0"
      exit 0
      ;;
    *)
      echo "install-pool-drift-sync-timer: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
START="${REPO_ARG:-$SCRIPT_DIR}"
# The primary checkout owns refs/heads/main for every worktree; worktrees under ~/.cache are deleted.
COMMON_DIR="$(git -C "$START" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)" || {
  echo "install-pool-drift-sync-timer: FAIL — '${START}' is not inside a git repository" >&2
  exit 2
}
REPO_ROOT="$(dirname "$COMMON_DIR")"
CRON_SCRIPT="${REPO_ROOT}/scripts/pool-drift-sync-cron.mts"
if [[ ! -f "$CRON_SCRIPT" ]]; then
  if [[ "$DRY_RUN" == 1 ]]; then
    echo "install-pool-drift-sync-timer: WARN — ${CRON_SCRIPT} not on the primary checkout yet (merge first)" >&2
  else
    echo "install-pool-drift-sync-timer: FAIL — missing ${CRON_SCRIPT} (merge it to the primary checkout first)" >&2
    exit 1
  fi
fi
NODE_BIN="$(command -v node)" || {
  echo "install-pool-drift-sync-timer: FAIL — node not found on PATH" >&2
  exit 1
}

UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
SERVICE="kovo-pool-drift-sync.service"
TIMER="kovo-pool-drift-sync.timer"

# systemd user units start with a minimal env: pin PATH (node/git/ssh/flock) and pass through the
# operator's pool/data/foundry locations when set. Values are paths, never credentials.
env_lines() {
  printf 'Environment="PATH=%s"\n' "$PATH"
  local name
  for name in KOVO_DATA_DIR KOVO_FOUNDRY_DIR KOVO_POOL_CONFIG KOVO_STATE_DIR KOVO_WORKER_IMAGE; do
    if [[ -n "${!name:-}" ]]; then
      printf 'Environment="%s=%s"\n' "$name" "${!name}"
    fi
  done
}

SERVICE_BODY="$(
  cat <<EOF
[Unit]
Description=Kovo drift-only pool sync (repos, worker image, credentials)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
WorkingDirectory=${REPO_ROOT}
$(env_lines)
ExecStart=${NODE_BIN} ${CRON_SCRIPT}
Nice=10
EOF
)"

TIMER_BODY="$(
  cat <<EOF
[Unit]
Description=Run kovo-pool-drift-sync every 30 minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=30min
Persistent=true
Unit=${SERVICE}

[Install]
WantedBy=timers.target
EOF
)"

if [[ "$DRY_RUN" == 1 ]]; then
  echo "install-pool-drift-sync-timer: DRY-RUN (nothing written)"
  echo "--- ${UNIT_DIR}/${SERVICE}"
  echo "$SERVICE_BODY"
  echo "--- ${UNIT_DIR}/${TIMER}"
  echo "$TIMER_BODY"
  echo "--- would run: systemctl --user daemon-reload"
  echo "--- would run: systemctl --user enable --now ${TIMER}"
  exit 0
fi

mkdir -p "$UNIT_DIR"
printf '%s\n' "$SERVICE_BODY" >"${UNIT_DIR}/${SERVICE}"
printf '%s\n' "$TIMER_BODY" >"${UNIT_DIR}/${TIMER}"
systemctl --user daemon-reload
systemctl --user enable --now "$TIMER"
echo "install-pool-drift-sync-timer: PASS (${UNIT_DIR}/${TIMER} every 30min, repo=${REPO_ROOT})"
echo "install-pool-drift-sync-timer: hint — 'loginctl enable-linger ${USER:-\$USER}' keeps the timer running while logged out"
