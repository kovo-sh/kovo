# shellcheck shell=bash
# Content-addressed check memo on the check-running gate role (C12: solo, lead shard 1, check-only shard 0), sourced
# by scripts/worker-gate.sh just before tsc / unwired
# launch. Every decision lives in scripts/lib/gate-check-memo.mts (exact (tree[, base], toolchain) key, kernel /
# manifest / lockfile refusal, never-memoized checks); this file only routes its answer:
#   gate_memo_consult       one `hits` query for the tsc / unwired / static checks this run would launch; a hit row
#                           sets RUN_TSC=0 / RUN_UNWIRED=0 or marks the static spec for gate_memo_drop_static.
#   gate_memo_drop_static   (static_checks_launch, after the registry is declared) drops the hit static specs.
#   gate_memo_record        every check that PASSed this run (tsc + check-tsc-budget, unwired, each static spec)
#                           records its exact PASS, so the next gate / pre-enqueue run on the same tree skips it.
# Untracked, non-ignored files (`git ls-files --others --exclude-standard`) skip the memo on both paths: a PASS may
# depend on a file HEAD^{tree} lacks (helper logs `GATE_MEMO_SKIPPED reason=untracked n=<count>`).
# No answer (helper missing / crashed, KOVO_GATE_NO_MEMO=1, forced full gate, test-shard role) = no hit: every check
# runs (a forced full gate still records its PASSes).
# strict-scope and prod-deps are never rows here: they always run when the plan asks for them.

declare -A GATE_MEMO_HIT=()
GATE_MEMO_BASE=""
GATE_MEMO_WHY="memo hit: exact (tree[, base], toolchain) PASS already recorded"

gate_memo_consult() {
  (( GATE_RUNS_CHECKS == 1 )) && [[ "${KOVO_GATE_NO_MEMO:-0}" != 1 ]] || return 0
  [[ -f scripts/lib/gate-check-memo.mts ]] || return 0
  GATE_MEMO_BASE="${KOVO_GATE_BASE_REF:-main}" # set even for a forced full gate: gate_memo_record keys on it
  [[ "${FORCE_FULL_SCOPE:-0}" != 1 ]] || return 0
  local -a rows=() specs=()
  local -A asked=()
  local row hits spec
  (( RUN_TSC == 1 )) && rows+=(tsc)
  (( RUN_UNWIRED == 1 )) && rows+=("$(IFS=$'\t'; printf 'unwired\t%s\t%s' "$UNWIRED_LABEL" "${UNWIRED_CMD[*]}")")
  # The registry exactly as static_checks_launch will declare it (a subshell: this shell's arrays stay empty).
  mapfile -t specs < <(static_checks_declare >/dev/null 2>&1; printf '%s\n' "${STATIC_SPECS[@]}")
  for spec in "${specs[@]}"; do [[ -z "$spec" ]] || rows+=("static"$'\t'"$spec"); done
  (( ${#rows[@]} )) || return 0
  for row in "${rows[@]}"; do asked["$row"]=1; done
  hits="$(printf '%s\n' "${rows[@]}" | node scripts/lib/gate-check-memo.mts hits --base "$GATE_MEMO_BASE")" || hits=""
  while IFS= read -r row; do
    [[ -n "$row" && -n "${asked["$row"]:-}" ]] || continue # only a row this run asked about
    GATE_MEMO_HIT["$row"]=1
    case "$row" in
      tsc) RUN_TSC=0; SKIP_WHY="$GATE_MEMO_WHY";;
      unwired$'\t'*) RUN_UNWIRED=0; SKIP_WHY="$GATE_MEMO_WHY";;
    esac
  done <<<"$hits"
  echo "worker-gate: GATE_CHECK_MEMO base=${GATE_MEMO_BASE} hits=${#GATE_MEMO_HIT[@]}/${#rows[@]}" \
    "run_tsc=${RUN_TSC} run_unwired=${RUN_UNWIRED}"
}

gate_memo_drop_static() {
  (( ${#GATE_MEMO_HIT[@]} )) || return 0
  local i
  local -a labels=() specs=()
  for i in "${!STATIC_SPECS[@]}"; do
    if [[ -n "${GATE_MEMO_HIT["static"$'\t'"${STATIC_SPECS[i]}"]:-}" ]]; then
      phase_record SKIPPED "static: ${STATIC_LABELS[i]} (${GATE_MEMO_WHY})"
      continue
    fi
    labels+=("${STATIC_LABELS[i]}")
    specs+=("${STATIC_SPECS[i]}")
  done
  STATIC_LABELS=("${labels[@]}")
  STATIC_SPECS=("${specs[@]}")
}

gate_memo_record() {
  [[ -n "$GATE_MEMO_BASE" ]] || return 0
  local i
  local -a rows=()
  if (( RUN_TSC == 1 )) && [[ "${CHK_RC[tsc]:-}" == 0 ]]; then rows+=(tsc); fi
  if (( RUN_UNWIRED == 1 )) && [[ "${CHK_RC[unwired]:-}" == 0 ]]; then
    rows+=("$(IFS=$'\t'; printf 'unwired\t%s\t%s' "$UNWIRED_LABEL" "${UNWIRED_CMD[*]}")")
  fi
  # STATIC_STATUS[i] (static_checks_report) is the verdict of STATIC_SPECS[i]: only a PASS is recorded.
  for i in "${!STATIC_SPECS[@]}"; do
    if [[ "${STATIC_STATUS[i]:-}" == PASS ]]; then rows+=("static"$'\t'"${STATIC_SPECS[i]}"); fi
  done
  (( ${#rows[@]} )) || return 0
  printf '%s\n' "${rows[@]}" | node scripts/lib/gate-check-memo.mts pass --base "$GATE_MEMO_BASE" || true
}
