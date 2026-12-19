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

# Lane k (1-based) of n owns the contiguous TSV block [start, end) of m node checks. The same integer formula as
# staticCheckShardRange() in scripts/run-static-checks.ts (parity pinned by tests/gate-static-lanes-and-slot-cache).
static_lane_range() {
  local m="$1" k="$2" n="$3"
  echo "$(( (k - 1) * m / n )) $(( k * m / n ))"
}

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

# Pack longest-first into the least-loaded lane with a free TSV slot. Equal weights keep registry order,
# and equal lane loads favor the lower lane number. The runner's shard ranges fix each lane's slot count.
static_lanes_pack() {
  local m="$1" n="$2" i k lane start end script weight_ms ranked
  local -a spec weighted=() lane_load_ms=() lane_next=() lane_end=() labels=() specs=()
  for (( k = 1; k <= n; k++ )); do
    read -r start end < <(static_lane_range "$m" "$k" "$n")
    lane_next[k]=$start
    lane_end[k]=$end
    lane_load_ms[k]=0
  done

  # Approximate wall times from the TS7 AST audit. Each unmeasured check gets the same positive weight.
  for (( i = 0; i < m; i++ )); do
    IFS=$'\t' read -r -a spec <<<"${STATIC_SPECS[i]}"
    script="${spec[2]:-}"
    case "${script##*/}" in
      check-lossless-binding-firewall.ts) weight_ms=4000 ;;
      check-test-signal.ts|check-no-arbitrary-caps.ts) weight_ms=2000 ;;
      check-kernel-evidence-firewall.ts) weight_ms=1500 ;;
      check-no-semantic-regex.ts|check-seam-reachability.ts) weight_ms=1250 ;;
      *) weight_ms=500 ;;
    esac
    weighted+=("$weight_ms $i")
  done
  ranked=$(printf '%s\n' "${weighted[@]}" | LC_ALL=C sort -k1,1nr -k2,2n) || return 2

  while read -r weight_ms i; do
    lane=0
    for (( k = 1; k <= n; k++ )); do
      (( lane_next[k] < lane_end[k] )) || continue
      if (( lane == 0 || lane_load_ms[k] < lane_load_ms[lane] )); then lane=$k; fi
    done
    labels[lane_next[lane]]="${STATIC_LABELS[i]}"
    specs[lane_next[lane]]="${STATIC_SPECS[i]}"
    lane_next[lane]=$(( lane_next[lane] + 1 ))
    lane_load_ms[lane]=$(( lane_load_ms[lane] + weight_ms ))
  done <<<"$ranked"
  STATIC_LABELS=("${labels[@]}" "${STATIC_LABELS[@]:m}")
  STATIC_SPECS=("${specs[@]}" "${STATIC_SPECS[@]:m}")
}

static_lanes_launch() {
  local i k n m start end tsv="$GATE_LOG_DIR/static-lanes.tsv"
  static_lanes_order
  m="$STATIC_NODE_COUNT"
  n="${KOVO_GATE_STATIC_LANES:-4}"
  [[ "$n" =~ ^[1-9][0-9]*$ ]] || { echo "worker-gate: KOVO_GATE_STATIC_LANES must be a positive integer (got '$n')" >&2; exit 2; }
  (( n <= ${GATE_CPUS:-$n} )) || n="$GATE_CPUS"
  (( n <= m )) || n="$m"
  (( n == 0 )) || static_lanes_pack "$m" "$n" || exit 2
  : >"$tsv"
  for (( i = 0; i < m; i++ )); do printf '%s\n' "${STATIC_SPECS[$i]}" >>"$tsv"; done
  for (( k = 1; k <= n; k++ )); do
    read -r start end < <(static_lane_range "$m" "$k" "$n")
    bg_launch "$GATE_LOG_DIR/static-lane-$k.log" "$GATE_LOG_DIR/static-lane-$k.rc" \
      node scripts/run-static-checks.ts --specs "$tsv" --shard "$k/$n" --log-dir "$GATE_LOG_DIR"
    for (( i = start; i < end; i++ )); do
      STATIC_LANE_OF[i]="$k"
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
