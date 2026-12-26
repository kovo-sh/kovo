#!/usr/bin/env bash
# SWEEP-CADENCE a (pmr-ef5296c3a3e7) — install the hourly post-merge full sweep as a systemd USER timer on the train host.
#
# OPTIONAL: GitHub Verify on main settles owed sweeps (`scheduled` rows in <gate state>/post-merge-full-sweep.jsonl) by
# default (LOCAL-SWEEP a); installing this timer turns the local sweep back on beside it, with no code change.
# Writes ~/.config/systemd/user/kovo-merge-hourly-sweep.{service,timer} (oneshot service running
# scripts/lib/post-merge-full-sweep.mts `run` from the PRIMARY checkout, never an ephemeral worktree), then
# `systemctl --user daemon-reload` + `enable --now` the timer. `--dry-run` prints the units and the systemctl commands
# and writes nothing. Re-running is idempotent (units are rewritten in place). A landing neither covers in time is the
# FULL_SWEEP_OVERDUE line of `node scripts/merge-queue-daemon.mjs --status`.
#
# Usage:
#   scripts/install-merge-hourly-sweep-timer.sh [--dry-run] [--repo <path>]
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
      sed -n '2,13p' "$0"
      exit 0
      ;;
    *)
      echo "install-merge-hourly-sweep-timer: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
START="${REPO_ARG:-$SCRIPT_DIR}"
# The primary checkout owns refs/heads/main for every worktree; worktrees under ~/.cache are deleted.
COMMON_DIR="$(git -C "$START" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)" || {
  echo "install-merge-hourly-sweep-timer: FAIL — '${START}' is not inside a git repository" >&2
  exit 2
}
REPO_ROOT="$(dirname "$COMMON_DIR")"
SWEEP_SCRIPT="${REPO_ROOT}/scripts/lib/post-merge-full-sweep.mts"
if [[ ! -f "$SWEEP_SCRIPT" ]]; then
  if [[ "$DRY_RUN" == 1 ]]; then
    echo "install-merge-hourly-sweep-timer: WARN — ${SWEEP_SCRIPT} not on the primary checkout yet (merge first)" >&2
  else
    echo "install-merge-hourly-sweep-timer: FAIL — missing ${SWEEP_SCRIPT} (merge it to the primary checkout first)" >&2
    exit 1
  fi
fi
NODE_BIN="$(command -v node)" || {
  echo "install-merge-hourly-sweep-timer: FAIL — node not found on PATH" >&2
  exit 1
}
# The ledger lives in the merge-train `gate` state dir (merge-batch's default --state-dir): the one resolver.
STATE_DIR="$("$NODE_BIN" "${SCRIPT_DIR}/lib/kovo-state-dir.mts" gate)" || {
  echo "install-merge-hourly-sweep-timer: FAIL — could not resolve the gate state dir" >&2
  exit 1
}

UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
SERVICE="kovo-merge-hourly-sweep.service"
TIMER="kovo-merge-hourly-sweep.timer"

# systemd user units start with a minimal env: pin PATH (node/git/ssh/flock) and pass through the operator's
# pool/data/state locations when set. Values are paths, never credentials.
env_lines() {
  printf 'Environment="PATH=%s"\n' "$PATH"
  local name
  for name in KOVO_DATA_DIR KOVO_POOL_CONFIG KOVO_STATE_DIR KOVO_GATE_STATE_DIR KOVO_TMPDIR; do
    if [[ -n "${!name:-}" ]]; then
      printf 'Environment="%s=%s"\n' "$name" "${!name}"
    fi
  done
}

SERVICE_BODY="$(
  cat <<UNIT
[Unit]
Description=Kovo hourly post-merge full sweep (settles owed scoped-gate landings)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
WorkingDirectory=${REPO_ROOT}
$(env_lines)
ExecStart=${NODE_BIN} scripts/lib/post-merge-full-sweep.mts run --repo ${REPO_ROOT} --base main --state-dir ${STATE_DIR}
TimeoutStartSec=3000
Nice=5
UNIT
)"

TIMER_BODY="$(
  cat <<UNIT
[Unit]
Description=Run kovo-merge-hourly-sweep every hour

[Timer]
OnCalendar=hourly
RandomizedDelaySec=60
Persistent=true
Unit=${SERVICE}

[Install]
WantedBy=timers.target
UNIT
)"

if [[ "$DRY_RUN" == 1 ]]; then
  echo "install-merge-hourly-sweep-timer: DRY-RUN (nothing written)"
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
echo "install-merge-hourly-sweep-timer: PASS (${UNIT_DIR}/${TIMER} hourly, repo=${REPO_ROOT}, state=${STATE_DIR})"
echo "install-merge-hourly-sweep-timer: hint — 'loginctl enable-linger ${USER:-\$USER}' keeps the timer running while logged out"
