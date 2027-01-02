#!/usr/bin/env bash
# Pino control-plane failover (Fleet Split Phase 1, FLEET-CP-FAILOVER: a): promote this standby to single writer,
# hand control back to the primary, or report state. The single-writer guarantee is the 60-second
# `pino-control-plane.lease` Azure Blob lease, managed ONLY through scripts/durable-blob-sync.mts
# (scripts/lib/azure-blob-client.mts); this script never speaks Blob REST itself.
#
#   scripts/pino-failover.sh --promote  [--dry-run] [config flags]
#   scripts/pino-failover.sh --failback [--dry-run] [config flags]
#   scripts/pino-failover.sh --status   [config flags]
#
# --promote   1. probe the primary: any HTTP answer (or an ambiguous probe failure) means it is alive -> refuse;
#             2. acquire the 60s lease (the fence: the primary's durable sync gets 409/412 and stops writing);
#                a lease 409/412 -> refuse (another writer holds it);
#             3. re-probe the primary (closes the probe -> lease race); alive -> release the lease and refuse;
#             4. restore Tier-1 state (read SAS): the legacy `--bundle-blob` and/or every individual Tier-1 blob under
#                `--tier1-prefix` (durable-blob-sync --pull-prefix --out-dir; secret-denied blobs never land, unsafe
#                names refuse the restore); 5. atomically rewrite `<queue state>/merge-train-host.json` (temp + mv) to
#             name this host the merge-train host (previous record kept for --failback / an aborted start);
#             6. start a systemd user service that renews the lease, starts the standby writers and Tailscale, and
#             stays running after this command returns.
#             Lease renewal failure or guardian exit stops the standby writers and resets Tailscale.
# --failback  requires the primary to be reachable; flushes the latest Tier-1 snapshot under the held lease
#             (durable-blob-sync --tier 1 --lease-id), stops the guardian and standby services,
#             releases the lease, restores the pre-promotion merge-train-host.json, then re-probes the primary.
#             A flush transport error aborts with services untouched; a flush lease conflict means this node is
#             no longer the writer: services stop, the foreign lease is not released, exit 3.
# --status    primary reachability, the locally recorded lease (the write-only SAS cannot read remote lease state),
#             and local service state. Read-only.
# --dry-run   with --promote / --failback: print the exact actions; zero network calls, zero mutations.
#
# Config (flag or env; no defaults for endpoints):
#   --primary-url <url>     PINO_PRIMARY_HEALTH_URL     primary health URL (any HTTP status = reachable)
#   --endpoint <url>        KOVO_BLOB_CONTAINER_URL     Blob container URL (SAS from KOVO_BLOB_SAS / _READ_SAS)
#   --bundle-blob <name>    PINO_FAILOVER_BUNDLE_BLOB   Tier-1 durable bundle blob pulled on --promote
#   --tier1-prefix <p/>     PINO_FAILOVER_TIER1_PREFIX  Tier-1 blob prefix (e.g. `<primary node>/`) restored on --promote
#                                                       (--promote needs --bundle-blob and/or --tier1-prefix)
#   --restore-dir <dir>     PINO_FAILOVER_RESTORE_DIR   --tier1-prefix restore dir (default <state-dir>/tier1)
#   --train-ssh <dest>      PINO_FAILOVER_TRAIN_SSH     ssh destination written to merge-train-host.json (default host)
#   --serve-target <t>      PINO_FAILOVER_SERVE_TARGET  `tailscale serve --bg <t>` target on --promote
#   --state-dir <dir>       PINO_FAILOVER_STATE_DIR     lease record dir (default ~/.cache/kovo/pino-failover)
#   --probe-timeout-s <n>   PINO_FAILOVER_PROBE_TIMEOUT_S  per-probe wall-clock budget (default 5)
# Requires a persistent systemd user manager on the standby.
#
# Exit: 0 done, 1 step / transport failure, 2 usage, 3 lease conflict (another writer), 4 primary state refuses
# the action (alive on --promote, unreachable on --failback).
set -euo pipefail

readonly EXIT_FAIL=1
readonly EXIT_USAGE=2
readonly EXIT_LEASE_CONFLICT=3
readonly EXIT_PRIMARY_REFUSED=4
readonly SERVICES=(kovo-priorities.service kovo-merge-queue-daemon.service kovo-coord-backlog-drainer.service)
# Keep the 5s renewal request, 30s watchdog, and 20s shutdown budget within the 60s Azure lease.
readonly RENEW_INTERVAL_S=20 RENEW_REQUEST_S=5 WATCHDOG_S=30 SHUTDOWN_S=20 STOP_GRACE_S=10

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly BLOB_SYNC="${SCRIPT_DIR}/durable-blob-sync.mts"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

usage() {
  sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
}
die() {
  local code="$1"
  shift
  echo "pino-failover: $*" >&2
  exit "$code"
}
log() { echo "pino-failover: $*"; }

action=""
dry_run=0
primary_url="${PINO_PRIMARY_HEALTH_URL:-}"
endpoint="${KOVO_BLOB_CONTAINER_URL:-}"
bundle_blob="${PINO_FAILOVER_BUNDLE_BLOB:-}"
serve_target="${PINO_FAILOVER_SERVE_TARGET:-}"
tier1_prefix="${PINO_FAILOVER_TIER1_PREFIX:-}"
restore_dir="${PINO_FAILOVER_RESTORE_DIR:-}"
train_ssh="${PINO_FAILOVER_TRAIN_SSH:-}"
state_dir="${PINO_FAILOVER_STATE_DIR:-${HOME}/.cache/kovo/pino-failover}"
probe_timeout_s="${PINO_FAILOVER_PROBE_TIMEOUT_S:-5}"

set_action() {
  [[ -z "$action" ]] || die "$EXIT_USAGE" "choose exactly one of --promote, --failback, --status"
  action="$1"
}
need_value() { [[ $# -ge 2 && -n "$2" ]] || die "$EXIT_USAGE" "$1 needs a value"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --promote) set_action promote ;;
    --failback) set_action failback ;;
    --status) set_action status ;;
    --guard-lease) set_action guard ;;
    --guard-stopped) set_action guard-stopped ;;
    --dry-run) dry_run=1 ;;
    --primary-url) need_value "$@"; primary_url="$2"; shift ;;
    --endpoint) need_value "$@"; endpoint="$2"; shift ;;
    --bundle-blob) need_value "$@"; bundle_blob="$2"; shift ;;
    --serve-target) need_value "$@"; serve_target="$2"; shift ;;
    --tier1-prefix) need_value "$@"; tier1_prefix="$2"; shift ;;
    --restore-dir) need_value "$@"; restore_dir="$2"; shift ;;
    --train-ssh) need_value "$@"; train_ssh="$2"; shift ;;
    --state-dir) need_value "$@"; state_dir="$2"; shift ;;
    --probe-timeout-s) need_value "$@"; probe_timeout_s="$2"; shift ;;
    -h | --help) usage; exit 0 ;;
    *) die "$EXIT_USAGE" "unknown argument: $1 (see --help)" ;;
  esac
  shift
done

[[ -n "$action" ]] || die "$EXIT_USAGE" "choose one of --promote, --failback, --status (see --help)"
[[ "$dry_run" -eq 0 || "$action" == promote || "$action" == failback ]] ||
  die "$EXIT_USAGE" "--dry-run applies to --promote / --failback"
case "$action" in
  promote | failback | status)
    [[ -n "$primary_url" ]] || die "$EXIT_USAGE" "no primary health URL: pass --primary-url or set PINO_PRIMARY_HEALTH_URL"
    ;;
esac
[[ "$probe_timeout_s" =~ ^[1-9][0-9]*$ ]] || die "$EXIT_USAGE" "--probe-timeout-s must be a positive integer"
if [[ "$action" != status ]]; then
  [[ -n "$endpoint" ]] || die "$EXIT_USAGE" "no Blob container URL: pass --endpoint or set KOVO_BLOB_CONTAINER_URL"
fi
if [[ "$action" == promote ]]; then
  [[ -n "$bundle_blob" || -n "$tier1_prefix" ]] ||
    die "$EXIT_USAGE" "nothing to restore: pass --bundle-blob / --tier1-prefix (or PINO_FAILOVER_BUNDLE_BLOB / _TIER1_PREFIX)"
  [[ -n "$serve_target" ]] || die "$EXIT_USAGE" "no serve target: pass --serve-target or set PINO_FAILOVER_SERVE_TARGET"
fi

[[ "$state_dir" == /* ]] || state_dir="${PWD}/${state_dir}"
readonly lease_file="${state_dir}/lease.json"
readonly bundle_out="${state_dir}/bundle/$(basename -- "${bundle_blob:-none}")"
readonly writer_state="${state_dir}/writers"
[[ -n "$restore_dir" ]] || restore_dir="${state_dir}/tier1"
[[ "$restore_dir" == /* ]] || restore_dir="${PWD}/${restore_dir}"
readonly restore_dir
readonly train_prev="${state_dir}/merge-train-host.prev.json" train_prev_none="${state_dir}/merge-train-host.prev.none"

if [[ "$dry_run" -eq 0 && ( "$action" == promote || "$action" == failback ) ]]; then
  mkdir -p -m 700 -- "$state_dir"
  exec {action_lock}>"${state_dir}/action.lock"
  flock -n "$action_lock" || die "$EXIT_FAIL" "another promotion or failback is in progress"
fi

# ── Primary probe ─────────────────────────────────────────────────────────────────────────────────────────────────
# Prints `reachable <http status>`, `unreachable <curl exit>` or `ambiguous <curl exit>`. Only a resolve failure (6),
# connection refusal (7) or timeout (28) with no HTTP status counts as unreachable; anything else fails closed.
probe_primary() {
  local code rc=0
  code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time "$probe_timeout_s" --url "$primary_url" 2>/dev/null)" || rc=$?
  if [[ "$code" =~ ^[1-9][0-9][0-9]$ ]]; then
    echo "reachable ${code}"
  elif [[ "$rc" -eq 6 || "$rc" -eq 7 || "$rc" -eq 28 ]]; then
    echo "unreachable ${rc}"
  else
    echo "ambiguous ${rc}"
  fi
}

# ── durable-blob-sync bridge ──────────────────────────────────────────────────────────────────────────────────────
# Runs the sync CLI, echoing its last stdout JSON line; the caller reads the exit code via `|| rc=$?`.
blob_sync() {
  local out rc=0
  local command=(node "$BLOB_SYNC" --endpoint "$endpoint" "$@")
  if [[ "$action" == guard ]]; then
    command=(timeout --kill-after=1s "${RENEW_REQUEST_S}s" "${command[@]}")
  fi
  out="$("${command[@]}")" || rc=$?
  printf '%s\n' "$out" | tail -n 1
  return "$rc"
}
json_field() {
  node -e 'const v = JSON.parse(process.argv[1])[process.argv[2]]; process.stdout.write(v === undefined ? "" : String(v))' \
    "$1" "$2"
}

record_lease() {
  local tmp="${lease_file}.$$.tmp"
  (umask 077 && printf '{"leaseId":"%s","acquiredAt":%s}\n' "$1" "$(date +%s)" >"$tmp") || return "$EXIT_FAIL"
  mv -f -- "$tmp" "$lease_file"
}
recorded_lease_id() { json_field "$(cat -- "$lease_file")" leaseId; }

release_lease() {
  local lease_id="$1" out rc=0
  out="$(blob_sync --lease release --lease-id "$lease_id")" || rc=$?
  case "$rc" in
    0)
      rm -f -- "$lease_file" || return "$EXIT_FAIL"
      log "lease released"
      ;;
    "$EXIT_LEASE_CONFLICT")
      rm -f -- "$lease_file" || return "$EXIT_FAIL"
      log "lease release answered conflict (${out}); the lease is no longer ours"
      ;;
    *)
      echo "pino-failover: lease release failed (rc=${rc}: ${out}); it expires in 60s, record kept at ${lease_file}" >&2
      return "$EXIT_FAIL"
      ;;
  esac
}

# ── Merge-train host record ───────────────────────────────────────────────────────────────────────────────────────
# The record lives where the queue reads it: merge-train-queue-store.mts `queueStateDir` (scripts/lib/kovo-state-dir.mts
# `resolveMergeTrainQueueDir`) -- resolved by that same function so writer and reader never disagree.
train_host_file() {
  # The module path travels by env, never as argv[1].
  PINO_FAILOVER_QUEUE_MODULE="${SCRIPT_DIR}/lib/merge-train-queue-store.mts" node --input-type=module -e \
    'const { pathToFileURL } = await import("node:url")
     const queue = await import(pathToFileURL(process.env.PINO_FAILOVER_QUEUE_MODULE).href)
     process.stdout.write(`${queue.queueStateDir()}/merge-train-host.json`)'
}

# Name this host the merge-train host: temp file in the record's own dir + mv (atomic). The previous record (or its
# absence) is kept in the state dir so --failback / an aborted promotion can put it back.
promote_train_host() {
  local file dir tmp host
  file="$(train_host_file)" || return "$EXIT_FAIL"
  dir="$(dirname -- "$file")"
  host="$(node -p 'require("node:os").hostname()')" || return "$EXIT_FAIL"
  rm -f -- "$train_prev" "$train_prev_none"
  if [[ -e "$file" ]]; then cp -p -- "$file" "$train_prev" || return "$EXIT_FAIL"; else : >"$train_prev_none"; fi
  mkdir -p -m 700 -- "$dir" || return "$EXIT_FAIL"
  tmp="$(mktemp -- "${file}.XXXXXXXX")" || return "$EXIT_FAIL"
  if ! node -e 'process.stdout.write(`${JSON.stringify({ host: process.argv[1], ssh: process.argv[2], repo: process.argv[3] })}\n`)' \
    "$host" "${train_ssh:-$host}" "$REPO_ROOT" >"$tmp" || ! mv -f -- "$tmp" "$file"; then
    rm -f -- "$tmp"
    return "$EXIT_FAIL"
  fi
  log "merge-train host record ${file} now names ${host}"
}

# Undo promote_train_host (no-op when this promotion never rewrote the record).
restore_train_host() {
  local file tmp
  file="$(train_host_file)" || return "$EXIT_FAIL"
  if [[ -f "$train_prev" ]]; then
    tmp="$(mktemp -- "${file}.XXXXXXXX")" || return "$EXIT_FAIL"
    cp -- "$train_prev" "$tmp" && mv -f -- "$tmp" "$file" || { rm -f -- "$tmp"; return "$EXIT_FAIL"; }
  elif [[ -f "$train_prev_none" ]]; then
    rm -f -- "$file" || return "$EXIT_FAIL"
  else
    return 0
  fi
  rm -f -- "$train_prev" "$train_prev_none"
  log "merge-train host record ${file} restored"
}

# ── Lease guardian ────────────────────────────────────────────────────────────────────────────────────────────────
guardian_unit() { printf 'kovo-pino-failover-%s.service\n' "$1"; }

stop_writers() {
  local state="" rc=0
  if [[ -f "$writer_state" ]]; then state="$(cat -- "$writer_state")"; fi
  case "$state" in
    pending | stopped) return 0 ;;
  esac

  # Submit both stop jobs together. If graceful shutdown overruns its lease budget, kill the stopped units' cgroups.
  local units=() i
  for ((i = ${#SERVICES[@]} - 1; i >= 0; i--)); do units+=("${SERVICES[i]}"); done
  if ! timeout --kill-after=1s "${STOP_GRACE_S}s" systemctl --user stop "${units[@]}"; then
    echo "pino-failover: graceful writer shutdown failed; forcing termination" >&2
    systemctl --user stop --no-block "${units[@]}" || rc=$?
    systemctl --user kill --signal=SIGKILL --kill-whom=all "${units[@]}" || rc=$?
  fi
  tailscale serve reset || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    echo "pino-failover: standby shutdown failed (rc=${rc}); lease record kept" >&2
    return "$EXIT_FAIL"
  fi
  printf 'stopped\n' >"$writer_state"
}

stop_guardian() {
  local unit state
  unit="$(guardian_unit "$1")"
  state="$(systemctl --user show --property=LoadState --value "$unit")" || return "$EXIT_FAIL"
  if [[ "$state" != not-found ]]; then
    # A failed transient service can be collected between show and stop.
    systemctl --user stop "$unit" ||
      [[ "$(systemctl --user show --property=LoadState --value "$unit")" == not-found ]] ||
      return "$EXIT_FAIL"
  fi
  stop_writers
}

renew_lease() {
  local out rc=0
  out="$(KOVO_BLOB_SAS="$2" blob_sync --lease renew --lease-id "$1")" || rc=$?
  [[ "$rc" -eq 0 ]] || die "$rc" "lease renewal failed (rc=${rc}: ${out}); stopping standby writers"
}

guard_lease() {
  local lease_id sas unit
  lease_id="$(recorded_lease_id)"
  [[ "$lease_id" == "${PINO_FAILOVER_GUARD_LEASE_ID:?}" ]] || die "$EXIT_FAIL" "lease record changed before guardian startup"
  sas="$(cat -- "${CREDENTIALS_DIRECTORY:?}/blob-sas")"
  renew_lease "$lease_id" "$sas"

  # Persist intent first so ExecStopPost also handles an interrupted or partially successful start.
  printf 'starting\n' >"$writer_state"
  for unit in "${SERVICES[@]}"; do
    systemctl --user start "$unit" || die "$EXIT_FAIL" "systemctl --user start ${unit} failed"
  done
  tailscale serve --bg "$serve_target" || die "$EXIT_FAIL" "tailscale serve --bg ${serve_target} failed"
  renew_lease "$lease_id" "$sas"
  systemd-notify --ready

  while :; do
    sleep "$RENEW_INTERVAL_S"
    renew_lease "$lease_id" "$sas"
    systemd-notify WATCHDOG=1
  done
}

guard_stopped() {
  # systemd calls this after startup failure, watchdog expiry, and explicit stop, even if the guardian was killed.
  local current="" lease_id="${PINO_FAILOVER_GUARD_LEASE_ID:?}"
  if [[ -f "$lease_file" ]] && current="$(recorded_lease_id)" && [[ -n "$current" && "$current" != "$lease_id" ]]; then
    return 0
  fi
  stop_writers
}

start_guardian() (
  local lease_id="$1" credential
  exec {action_lock}>&-
  umask 077
  credential="$(mktemp -- "${state_dir}/.blob-sas.XXXXXXXX")" || return "$EXIT_FAIL"
  trap 'rm -f -- "$credential"' EXIT
  printf '%s' "${KOVO_BLOB_SAS:-}" >"$credential" || return "$EXIT_FAIL"

  systemd-run --user --quiet --collect --unit="$(guardian_unit "$lease_id")" \
    --property=Type=notify --property=NotifyAccess=all --property="TimeoutStartSec=${RENEW_INTERVAL_S}s" \
    --property="WatchdogSec=${WATCHDOG_S}s" --property=WatchdogSignal=SIGKILL --property="TimeoutStopSec=${SHUTDOWN_S}s" \
    --property="LoadCredential=blob-sas:${credential}" \
    --property='ExecStopPost=/usr/bin/env bash ${PINO_FAILOVER_SCRIPT} --guard-stopped' \
    --setenv="PINO_FAILOVER_SCRIPT=${SCRIPT_DIR}/pino-failover.sh" --setenv="PINO_FAILOVER_STATE_DIR=${state_dir}" \
    --setenv="PINO_FAILOVER_GUARD_LEASE_ID=${lease_id}" --setenv="PINO_FAILOVER_SERVE_TARGET=${serve_target}" \
    --setenv="KOVO_BLOB_CONTAINER_URL=${endpoint}" --setenv="PATH=${PATH}" -- \
    "${BASH}" "${SCRIPT_DIR}/pino-failover.sh" --guard-lease
)

abort_promote() {
  local lease_id="$1" code="$2"
  shift 2
  echo "pino-failover: promote aborted: $*" >&2
  release_lease "$lease_id" || true
  exit "$code"
}

# ── Actions ───────────────────────────────────────────────────────────────────────────────────────────────────────
do_promote() {
  if [[ "$dry_run" -eq 1 ]]; then
    log "dry-run: would probe primary ${primary_url} (refuse with exit ${EXIT_PRIMARY_REFUSED} unless unreachable)"
    log "dry-run: would acquire the 60s lease: node ${BLOB_SYNC} --endpoint ${endpoint} --lease acquire"
    log "dry-run: would re-probe primary ${primary_url} (release lease + refuse if reachable)"
    [[ -z "$bundle_blob" ]] ||
      log "dry-run: would pull bundle: node ${BLOB_SYNC} --endpoint ${endpoint} --pull ${bundle_blob} --out ${bundle_out}"
    [[ -z "$tier1_prefix" ]] ||
      log "dry-run: would restore Tier-1 blobs: node ${BLOB_SYNC} --endpoint ${endpoint} --pull-prefix ${tier1_prefix} --out-dir ${restore_dir}"
    log "dry-run: would atomically rewrite merge-train-host.json to name this host the merge-train host"
    log "dry-run: would start the systemd lease guardian and renew every ${RENEW_INTERVAL_S}s"
    local unit
    for unit in "${SERVICES[@]}"; do log "dry-run: would run: systemctl --user start ${unit}"; done
    log "dry-run: would run: tailscale serve --bg ${serve_target}"
    return 0
  fi
  [[ ! -e "$lease_file" ]] ||
    die "$EXIT_FAIL" "already promoted (lease record ${lease_file} exists); run --failback first"

  local probe
  probe="$(probe_primary)"
  [[ "$probe" == unreachable* ]] ||
    die "$EXIT_PRIMARY_REFUSED" "primary ${primary_url} is not provably down (${probe}); refusing promotion (split-brain)"
  log "primary ${primary_url}: ${probe}"

  local out rc=0 lease_id
  out="$(blob_sync --lease acquire)" || rc=$?
  case "$rc" in
    0) ;;
    "$EXIT_LEASE_CONFLICT") die "$EXIT_LEASE_CONFLICT" "lease held by another writer (${out}); refusing promotion (split-brain)" ;;
    *) die "$EXIT_FAIL" "lease acquire failed (rc=${rc}: ${out}); refusing promotion" ;;
  esac
  lease_id="$(json_field "$out" leaseId)"
  [[ -n "$lease_id" ]] || die "$EXIT_FAIL" "lease acquire reported no leaseId (${out}); refusing promotion"
  printf 'pending\n' >"$writer_state" || abort_promote "$lease_id" "$EXIT_FAIL" "could not record standby state"
  record_lease "$lease_id" || abort_promote "$lease_id" "$EXIT_FAIL" "could not record lease"
  log "lease acquired (60s, id ${lease_id})"

  probe="$(probe_primary)"
  [[ "$probe" == unreachable* ]] ||
    abort_promote "$lease_id" "$EXIT_PRIMARY_REFUSED" "primary ${primary_url} answered after the lease was taken (${probe})"

  if [[ -n "$bundle_blob" ]]; then
    rc=0
    out="$(blob_sync --pull "$bundle_blob" --out "$bundle_out")" || rc=$?
    [[ "$rc" -eq 0 ]] || abort_promote "$lease_id" "$EXIT_FAIL" "bundle pull failed (rc=${rc}: ${out})"
    log "bundle pulled: ${bundle_out}"
  fi
  if [[ -n "$tier1_prefix" ]]; then
    rc=0
    out="$(blob_sync --pull-prefix "$tier1_prefix" --out-dir "$restore_dir")" || rc=$?
    [[ "$rc" -eq 0 ]] || abort_promote "$lease_id" "$EXIT_FAIL" "Tier-1 prefix restore failed (rc=${rc}: ${out})"
    log "Tier-1 blobs restored into ${restore_dir}: ${out}"
  fi

  promote_train_host || abort_promote "$lease_id" "$EXIT_FAIL" "could not rewrite the merge-train host record"

  if ! start_guardian "$lease_id"; then
    stop_guardian "$lease_id" || die "$EXIT_FAIL" "guardian start or cleanup failed; lease kept"
    restore_train_host || echo "pino-failover: could not restore the merge-train host record" >&2
    abort_promote "$lease_id" "$EXIT_FAIL" "lease guardian failed to start; see the user journal"
  fi
  log "promoted: this node is the single writer (lease ${lease_id})"
}

do_failback() {
  if [[ "$dry_run" -eq 1 ]]; then
    log "dry-run: would probe primary ${primary_url} (refuse with exit ${EXIT_PRIMARY_REFUSED} unless reachable)"
    log "dry-run: would flush: node ${BLOB_SYNC} --endpoint ${endpoint} --tier 1 --lease-id <recorded in ${lease_file}>"
    log "dry-run: would stop the systemd lease guardian"
    local unit stop_order=""
    for unit in "${SERVICES[@]}"; do stop_order="${unit}${stop_order:+ ${stop_order}}"; done
    log "dry-run: would run: systemctl --user stop ${stop_order}"
    log "dry-run: would run: tailscale serve reset"
    log "dry-run: would release the lease: node ${BLOB_SYNC} --endpoint ${endpoint} --lease release --lease-id <recorded>"
    log "dry-run: would re-probe primary ${primary_url} to verify handback"
    return 0
  fi
  [[ -f "$lease_file" ]] || die "$EXIT_FAIL" "not promoted (no lease record at ${lease_file})"
  local lease_id probe out rc=0
  lease_id="$(recorded_lease_id)"
  [[ -n "$lease_id" ]] || die "$EXIT_FAIL" "lease record ${lease_file} has no leaseId"

  probe="$(probe_primary)"
  [[ "$probe" == reachable* ]] ||
    die "$EXIT_PRIMARY_REFUSED" "primary ${primary_url} is not reachable (${probe}); refusing failback"

  out="$(blob_sync --tier 1 --lease-id "$lease_id")" || rc=$?
  case "$rc" in
    0) log "flushed Tier-1 snapshot (${out})" ;;
    "$EXIT_LEASE_CONFLICT")
      stop_guardian "$lease_id" || die "$EXIT_FAIL" "flush lost the lease and standby shutdown failed (${out})"
      rm -f -- "$lease_file"
      restore_train_host || echo "pino-failover: could not restore the merge-train host record" >&2
      die "$EXIT_LEASE_CONFLICT" "flush lost the lease to another writer (${out}); standby services stopped, lease not released"
      ;;
    *) die "$EXIT_FAIL" "flush failed (rc=${rc}: ${out}); failback stopped before handback" ;;
  esac

  stop_guardian "$lease_id" || die "$EXIT_FAIL" "standby shutdown failed; lease kept"
  release_lease "$lease_id" || exit "$EXIT_FAIL"
  restore_train_host || die "$EXIT_FAIL" "lease released but the merge-train host record was not restored"

  probe="$(probe_primary)"
  [[ "$probe" == reachable* ]] || die "$EXIT_FAIL" "handback unverified: primary ${primary_url} ${probe} after release"
  log "failback complete: primary ${primary_url} ${probe}"
}

do_status() {
  log "primary ${primary_url}: $(probe_primary)"
  if [[ -f "$lease_file" ]]; then
    local record acquired age lease_id
    record="$(cat -- "$lease_file")"
    acquired="$(json_field "$record" acquiredAt)"
    [[ "$acquired" =~ ^[0-9]+$ ]] || die "$EXIT_FAIL" "lease record ${lease_file} has no acquiredAt"
    age=$(($(date +%s) - acquired))
    lease_id="$(json_field "$record" leaseId)"
    log "lease: recorded locally id=${lease_id} age=${age}s (remote lease state unavailable with write-only SAS)"
    local guardian
    guardian="$(systemctl --user is-active "$(guardian_unit "$lease_id")" 2>&1)" || true
    log "lease guardian: ${guardian:-unknown}"
  else
    log "lease: none recorded locally (${lease_file})"
  fi
  local unit state
  for unit in "${SERVICES[@]}"; do
    state="$(systemctl --user is-active "$unit" 2>&1)" || true
    log "service ${unit}: ${state:-unknown}"
  done
  state="$(tailscale serve status 2>&1)" || true
  log "tailscale serve: ${state:-<empty>}"
}

case "$action" in
  promote) do_promote ;;
  failback) do_failback ;;
  status) do_status ;;
  guard) guard_lease ;;
  guard-stopped) guard_stopped ;;
esac
