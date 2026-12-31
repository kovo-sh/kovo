#!/usr/bin/env bash
# FLEET-OPS-AUTOMATIONS: a — install the 30-minute drift-only pool sync as a systemd USER timer.
#
# Writes ~/.config/systemd/user/kovo-pool-drift-sync.{service,timer} (oneshot service running
# scripts/pool-drift-sync-cron.mts from the PRIMARY checkout, never an ephemeral worktree), then
# `systemctl --user daemon-reload` + `enable --now` the timer. `--dry-run` prints the units and the
# systemctl commands and writes nothing. Re-running is idempotent (units are rewritten in place).
#
# `--states-only` installs ONLY kovo-pool-states-sync.{service,timer} instead: every 2 minutes, `kovo-pool-sync.mjs
# --states-only` tells each full worker which machines take jobs. It neither writes nor starts the timer above, which
# also ships credentials.
#
# Usage:
#   scripts/install-pool-drift-sync-timer.sh [--states-only] [--dry-run] [--repo <path>]
# @keep-rare: an operator runs it once per coordinator to install the pool timers
set -euo pipefail

DRY_RUN=0
STATES_ONLY=0
REPO_ARG=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --states-only)
      STATES_ONLY=1
      shift
      ;;
    --repo)
      REPO_ARG="${2:?--repo requires a path}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,14p' "$0"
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
if [[ "$STATES_ONLY" == 1 ]]; then
  UNIT="kovo-pool-states-sync"
  DESCRIPTION="Kovo pool machine states (which machines take jobs), to every full worker"
  CRON_SCRIPT="${REPO_ROOT}/scripts/kovo-pool-sync.mjs"
  CRON_ARGS=" --states-only"
  ENV_NAMES=(KOVO_POOL_CONFIG KOVO_STATE_DIR)
  BOOT_SEC="1min"
  EVERY="2min"
  EVERY_TEXT="2 minutes"
  # systemd may otherwise start the job up to a minute late.
  ACCURACY=$'\nAccuracySec=5s'
else
  UNIT="kovo-pool-drift-sync"
  DESCRIPTION="Kovo drift-only pool sync (repos, worker image, credentials)"
  CRON_SCRIPT="${REPO_ROOT}/scripts/pool-drift-sync-cron.mts"
  CRON_ARGS=""
  ENV_NAMES=(KOVO_DATA_DIR KOVO_FOUNDRY_DIR KOVO_POOL_CONFIG KOVO_STATE_DIR KOVO_WORKER_IMAGE)
  BOOT_SEC="5min"
  EVERY="30min"
  EVERY_TEXT="30 minutes"
  ACCURACY=""
fi
# An older kovo-pool-sync.mjs is there but does not know the option: the timer would fail on every run.
if [[ ! -f "$CRON_SCRIPT" ]] || { [[ "$STATES_ONLY" == 1 ]] && ! grep -q "'states-only'" "$CRON_SCRIPT"; }; then
  if [[ "$DRY_RUN" == 1 ]]; then
    echo "install-pool-drift-sync-timer: WARN — ${CRON_SCRIPT}${CRON_ARGS} not on the primary checkout yet (merge first)" >&2
  else
    echo "install-pool-drift-sync-timer: FAIL — missing ${CRON_SCRIPT}${CRON_ARGS} (merge it to the primary checkout first)" >&2
    exit 1
  fi
fi
NODE_BIN="$(command -v node)" || {
  echo "install-pool-drift-sync-timer: FAIL — node not found on PATH" >&2
  exit 1
}

UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
SERVICE="${UNIT}.service"
TIMER="${UNIT}.timer"

# systemd user units start with a minimal env: pin PATH (node/git/ssh/flock) and pass through the
# operator's pool/data/foundry locations when set. Values are paths, never credentials.
env_lines() {
  printf 'Environment="PATH=%s"\n' "$PATH"
  local name
  for name in "${ENV_NAMES[@]}"; do
    if [[ -n "${!name:-}" ]]; then
      printf 'Environment="%s=%s"\n' "$name" "${!name}"
    fi
  done
}

SERVICE_BODY="$(
  cat <<EOF
[Unit]
Description=${DESCRIPTION}
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
WorkingDirectory=${REPO_ROOT}
$(env_lines)
ExecStart=${NODE_BIN} ${CRON_SCRIPT}${CRON_ARGS}
Nice=10
EOF
)"

TIMER_BODY="$(
  cat <<EOF
[Unit]
Description=Run ${UNIT} every ${EVERY_TEXT}

[Timer]
OnBootSec=${BOOT_SEC}
OnUnitActiveSec=${EVERY}${ACCURACY}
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
echo "install-pool-drift-sync-timer: PASS (${UNIT_DIR}/${TIMER} every ${EVERY}, repo=${REPO_ROOT})"
echo "install-pool-drift-sync-timer: hint — 'loginctl enable-linger ${USER:-\$USER}' keeps the timer running while logged out"
