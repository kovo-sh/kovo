# shellcheck shell=bash
# Shared-parse static-check lanes for scripts/worker-gate.sh (FLEET-CPU-OPTIMIZE a). Sourced after the registry
# (`static_checks_declare`) and the process helpers (`bg_launch`, `watch_check`, `static_check_fork`).
#
# Forking one Node VM per registry entry cold-compiles typescript.js and re-parses src/server ~40 times at once. Here
# every `node` entry instead runs inside one of KOVO_GATE_STATIC_LANES (default 4, <= GATE_CPUS) in-process
# `run-static-checks.ts --shard k/n` lanes, each with its own shared parse cache. A lane writes the exact per-check
# files a fork wrote (static-<i>.log, static-<i>.rc.t, then static-<i>.rc, plus static-firstfail), so watch_check,
# fail-fast, and static_checks_report work unchanged; a check whose lane dies without its rc reports ABORTED.
# Entries that are not `node <script>` (oxfmt/oxlint binaries) keep their own fork via static_check_fork.

STATIC_LANE_OF=()

# Put node entries first so the runner's TSV indices also index STATIC_LABELS/STATIC_SPECS.
static_lanes_order() {
  local i
  local -a spec node_labels=() node_specs=() other_labels=() other_specs=()
  for i in "${!STATIC_SPECS[@]}"; do
    IFS=$'\t' read -r -a spec <<<"${STATIC_SPECS[$i]}"
    if [[ "${spec[1]:-}" == node ]]; then
      node_labels+=("${STATIC_LABELS[$i]}")
      node_specs+=("${STATIC_SPECS[$i]}")
    else
      other_labels+=("${STATIC_LABELS[$i]}")
      other_specs+=("${STATIC_SPECS[$i]}")
    fi
  done
  STATIC_NODE_COUNT=${#node_specs[@]}
  STATIC_LABELS=("${node_labels[@]}" "${other_labels[@]}")
  STATIC_SPECS=("${node_specs[@]}" "${other_specs[@]}")
}

# One lane runner command (`bg_launch` sends its stdout + stderr to `<log>`). Under KOVO_GATE_UNIT_CACHE=shadow the runner's
# `GATE_UNIT_SHADOW*` telemetry lines land in that log, which the gate prints only for a failed lane: once the runner
# exits they are copied to the gate's own stderr (fd STATIC_GATE_ERR, saved at launch) beside the test lane's lines.
static_lane_run() {
  local log="$1" rc=0
  shift
  "$@" || rc=$?
  # grep exits 1 when the lane logged no shadow line (cache off): that is not a lane failure.
  grep -a '^GATE_UNIT_SHADOW' "$log" >&"$STATIC_GATE_ERR" || (( $? == 1 )) || echo "static lane: cannot read $log" >&2
  return "$rc"
}

# Lane k of n runs `run-static-checks.ts --shard k/n`: the runner's longest-first partitioner
# (scripts/lib/static-check-lanes.mts, shared with pre-enqueue) owns the split; `--print-lanes n` is its plan, one
# lane per TSV row, so each check's watcher follows the lane that writes its rc.
static_lanes_launch() {
  local i k n m plan log tsv="$GATE_LOG_DIR/static-lanes.tsv"
  static_lanes_order
  m="$STATIC_NODE_COUNT"
  n="${KOVO_GATE_STATIC_LANES:-4}"
  [[ "$n" =~ ^[1-9][0-9]*$ ]] || { echo "worker-gate: KOVO_GATE_STATIC_LANES must be a positive integer (got '$n')" >&2; exit 2; }
  (( n <= ${GATE_CPUS:-$n} )) || n="$GATE_CPUS"
  (( n <= m )) || n="$m"
  : >"$tsv"
  for (( i = 0; i < m; i++ )); do printf '%s\n' "${STATIC_SPECS[$i]}" >>"$tsv"; done
  if (( n > 0 )); then
    plan=$(node scripts/run-static-checks.ts --specs "$tsv" --print-lanes "$n") || exit 2
    mapfile -t STATIC_LANE_OF <<<"$plan"
    (( ${#STATIC_LANE_OF[@]} == m )) || { echo "worker-gate: --print-lanes planned ${#STATIC_LANE_OF[@]} of $m checks" >&2; exit 2; }
  fi
  exec {STATIC_GATE_ERR}>&2
  for (( k = 1; k <= n; k++ )); do
    log="$GATE_LOG_DIR/static-lane-$k.log"
    bg_launch "$log" "$GATE_LOG_DIR/static-lane-$k.rc" static_lane_run "$log" \
      node --max-old-space-size=8192 scripts/run-static-checks.ts --specs "$tsv" --shard "$k/$n" --log-dir "$GATE_LOG_DIR"
    for (( i = 0; i < m; i++ )); do
      [[ "${STATIC_LANE_OF[i]}" == "$k" ]] || continue
      watch_check "static-$i" "${STATIC_LABELS[$i]}" "$BG_LAST_PID" "$GATE_LOG_DIR/static-$i.rc"
    done
  done
  for (( i = m; i < ${#STATIC_SPECS[@]}; i++ )); do static_check_fork "$i"; done
  echo "static checks: $m in $n shared-parse lane(s), $(( ${#STATIC_SPECS[@]} - m )) forked"
}

# An ABORTED check in a lane: print that lane's runner log once (config error, crash, or in-process timeout).
STATIC_LANE_SHOWN=()
static_lane_diagnose() {
  local k="${STATIC_LANE_OF[$1]:-}" log
  [[ -n "$k" && -z "${STATIC_LANE_SHOWN[k]:-}" ]] || return 0
  STATIC_LANE_SHOWN[k]=1
  log="$GATE_LOG_DIR/static-lane-$k.log"
  echo "static lane $k (rc $(cat "$GATE_LOG_DIR/static-lane-$k.rc" 2>/dev/null || echo none)) runner log:" >&2
  [[ -s "$log" ]] && tail -n 20 "$log" >&2
  return 0
}
