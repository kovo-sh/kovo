#!/usr/bin/env bash
# GATE-CPU-PRIORITY lanes: the ONE lane -> CPU / I/O priority mapping for every gate process tree.
#   lane         nice  ionice       cgroup v2 placement (transient `systemd-run --user --scope` unit)
#   landing      0     best-effort  kovo-gates.slice     scope CPUWeight=1000 IOWeight=1000: the landing batch first
#   speculative  5     best-effort  kovo-gates.slice     scope CPUWeight=250  IOWeight=250:  speculative gates
#   advisory     10    idle         kovo-advisory.slice  slice+scope CPUWeight=50 IOWeight=50: pre-enqueue tree checks
# Nice only orders processes inside ONE cgroup; across cgroups the kernel splits CPU by cpu.weight between siblings.
# Inside kovo.slice, kovo-gates.slice (800, scripts/lib/worker-memcap-proportional.mts) outweighs kovo-workers.slice (100;
# its worker scopes carry no cpu controller, so the slice IS the worker weight), so the gate lanes only order the gate
# scopes (landing 4x speculative). Advisory checks yield to workers: their own slice beside kovo-workers.slice at 50
# (ADVISORY_CPU_WEIGHT in worker-memcap-proportional.mts, pinned equal by tests/gate-priority-lane-cgroup.test.ts; set
# here, `systemctl --user set-property --runtime`), so all of them together get half the workers' share, without
# turning on per-scope cpu accounting among the worker scopes or joining the worker memory budget. Left in an ssh
# session-*.scope an advisory check is a sibling of the whole user manager (every worker and gate) at weight 100.
# The nice levels are absolute (`renice -n`, util-linux absolute semantics; POSIXLY_CORRECT is dropped), so a gate tree
# started under an already-niced parent moves to its lane's level instead of stacking on the parent's nice. Raising
# niceness always works; lowering it (a landing gate under a nice-15 parent) needs CAP_SYS_NICE or RLIMIT_NICE, so a
# refused or missing tool is named in the GATE_PRIORITY line, never silently ignored.
#
# Sourced (scripts/worker-gate.sh): `gate_priority_apply <lane> <pid>` sets GATE_PRIORITY_LINE (rc 2: unknown lane);
#   `gate_priority_scope_probe <lane> [systemd-run placement args]` proves the lane scope (GATE_PRIORITY_SCOPE_ARGV).
# Executed: `gate-priority-lane.sh <lane> <cmd> [args...]` applies the lane to itself, prints GATE_PRIORITY_LINE on
#   stderr, exports KOVO_GATE_PRIORITY_SET=1 (a nested worker-gate.sh inherits the lane), then execs <cmd> inside the
#   lane scope (one `GATE_PRIORITY_CGROUP ...` line) or, when systemd-run --user / the cpu controller is unavailable,
#   in place after one `GATE_PRIORITY_CGROUP_UNAVAILABLE lane=<lane> reason=<...>` line.
# `gate-priority-lane.sh --plan <lane>` prints the lane's full plan (GATE_PRIORITY_PLAN ...); spawns nothing.
# `gate-priority-lane.sh --attest <lane>` (run INSIDE a probe scope) reads its own cgroup's cpu.weight / io.weight.

GATE_PRIORITY_HELPER_PATH="${BASH_SOURCE[0]}"
# shellcheck source=session-bus-env.sh
source "${BASH_SOURCE[0]%/*}/session-bus-env.sh"

# The lane table (rc 2: unknown lane).
gate_priority_lane_spec() {
  case "$1" in
    landing) GATE_LANE_NICE=0; GATE_LANE_IO=(-c 2 -n 4); GATE_LANE_IO_NAME=best-effort; GATE_LANE_SLICE=kovo-gates.slice
      GATE_LANE_CPU_WEIGHT=1000; GATE_LANE_IO_WEIGHT=1000; GATE_LANE_SLICE_WEIGHT=worker-memcap;;
    speculative) GATE_LANE_NICE=5; GATE_LANE_IO=(-c 2 -n 4); GATE_LANE_IO_NAME=best-effort; GATE_LANE_SLICE=kovo-gates.slice
      GATE_LANE_CPU_WEIGHT=250; GATE_LANE_IO_WEIGHT=250; GATE_LANE_SLICE_WEIGHT=worker-memcap;;
    advisory) GATE_LANE_NICE=10; GATE_LANE_IO=(-c 3); GATE_LANE_IO_NAME=idle; GATE_LANE_SLICE=kovo-advisory.slice
      GATE_LANE_CPU_WEIGHT=50; GATE_LANE_IO_WEIGHT=50; GATE_LANE_SLICE_WEIGHT=50;;
    *) return 2;;
  esac
}

# Current nice of <pid> from /proc (field 19; split after the `comm)` field, which may hold spaces); else `unknown`.
# macOS has no /proc: `ps`.
gate_priority_nice_of() {
  local stat
  if [[ "$OSTYPE" == darwin* ]]; then
    stat="$(ps -o nice= -p "$1" 2>/dev/null)" || { echo unknown; return; }
    stat="${stat//[[:space:]]/}"; echo "${stat:-unknown}"; return
  fi
  stat="$(cat "/proc/$1/stat" 2>/dev/null)" || { echo unknown; return; }
  stat="${stat##*) }"
  # shellcheck disable=SC2086 # word-split the numeric stat fields on purpose
  set -- $stat
  echo "${17:-unknown}"
}

gate_priority_apply() {
  local lane="$1" pid="$2" target nice_note io_note before
  # `-n` is an increment to the BSD renice of macOS; a bare first number is the absolute level to both.
  local -a level=(-n)
  [[ "$OSTYPE" != darwin* ]] || level=()
  gate_priority_lane_spec "$lane" || {
    GATE_PRIORITY_LINE="GATE_PRIORITY lane=$lane error=unknown_lane (landing|speculative|advisory)"; return 2; }
  target="$GATE_LANE_NICE"
  before="$(gate_priority_nice_of "$pid")"
  if ! command -v renice >/dev/null 2>&1; then nice_note="$before(renice unavailable; lane wants $target)"
  elif env -u POSIXLY_CORRECT renice ${level[@]+"${level[@]}"} "$target" -p "$pid" >/dev/null 2>&1; then nice_note="$target"
  else nice_note="$before(renice to $target refused)"
  fi
  if ! command -v ionice >/dev/null 2>&1; then io_note="unchanged(ionice unavailable)"
  elif ionice "${GATE_LANE_IO[@]}" -p "$pid" >/dev/null 2>&1; then io_note="$GATE_LANE_IO_NAME"
  else io_note="unchanged(ionice $GATE_LANE_IO_NAME refused)"
  fi
  GATE_PRIORITY_LINE="GATE_PRIORITY lane=$lane nice=$nice_note ionice=$io_note"
}

# Inside a scope: attest the lane weights from this process's own cgroup v2 files and its slice's cpu.weight
# (KOVO_CGROUP_ROOT, the worker-memcap override, relocates /sys/fs/cgroup for tests). Prints one
# GATE_PRIORITY_CGROUP[_UNAVAILABLE] line.
gate_priority_attest() {
  local lane="$1" root="${KOVO_CGROUP_ROOT:-/sys/fs/cgroup}" line cg cpu io slice_cpu
  gate_priority_lane_spec "$lane" || { echo "GATE_PRIORITY_CGROUP_UNAVAILABLE lane=$lane reason=unknown_lane"; return 2; }
  line="$(grep -m1 '^0::' /proc/self/cgroup 2>/dev/null)" \
    || { echo "GATE_PRIORITY_CGROUP_UNAVAILABLE lane=$lane reason=no-cgroup-v2"; return 1; }
  cg="${line#0::}"
  cpu="$(cat "$root$cg/cpu.weight" 2>/dev/null)" \
    || { echo "GATE_PRIORITY_CGROUP_UNAVAILABLE lane=$lane reason=cpu-controller-not-delegated(${cg%/*})"; return 1; }
  [[ "$cpu" == "$GATE_LANE_CPU_WEIGHT" ]] \
    || { echo "GATE_PRIORITY_CGROUP_UNAVAILABLE lane=$lane reason=cpu.weight=$cpu!=$GATE_LANE_CPU_WEIGHT"; return 1; }
  slice_cpu="$(cat "$root${cg%/*}/cpu.weight" 2>/dev/null)" || slice_cpu=unavailable
  [[ "$GATE_LANE_SLICE_WEIGHT" == worker-memcap || "$slice_cpu" == "$GATE_LANE_SLICE_WEIGHT" ]] || {
    echo "GATE_PRIORITY_CGROUP_UNAVAILABLE lane=$lane reason=slice.cpu.weight=$slice_cpu!=$GATE_LANE_SLICE_WEIGHT"; return 1; }
  io="$(head -n1 "$root$cg/io.weight" 2>/dev/null)" && io="${io#default }" || io="unavailable(io-controller-not-delegated)"
  echo "GATE_PRIORITY_CGROUP lane=$lane slice=${cg%/*} slice.cpu.weight=$slice_cpu cpu.weight=$cpu io.weight=$io"
}

# Prove the lane scope before anyone exec()s into it: a throwaway scope with the exact argv runs --attest. rc 0 sets
# GATE_PRIORITY_SCOPE_ARGV (placement + lane weights) for `systemd-run --user --scope --quiet --collect`; rc 1 means
# run in place. Either way GATE_PRIORITY_CGROUP_LINE is the record. Placement args (worker-gate.sh passes the
# worker-memcap gate-slice argv) default to the lane's slice; a lane that owns its slice weight sets it first.
# `--expand-environment=no` (where systemd-run has it, v254+) keeps the command's argv byte-exact: systemd-run
# otherwise expands `$VAR` / `${...}` in it. Under `node --test` it never creates a real scope (worker-memcap's
# hermetic rule: KOVO_WORKER_MEM_CAP=1 opts back in).
gate_priority_scope_probe() {
  local lane="$1" out rc; shift
  local -a placement=("$@")
  gate_priority_lane_spec "$lane" || {
    GATE_PRIORITY_CGROUP_LINE="GATE_PRIORITY_CGROUP_UNAVAILABLE lane=$lane reason=unknown_lane"; return 2; }
  (( ${#placement[@]} > 0 )) || placement=("--slice=$GATE_LANE_SLICE")
  GATE_PRIORITY_SCOPE_ARGV=()
  if [[ -n "${NODE_TEST_CONTEXT:-}" && "${KOVO_WORKER_MEM_CAP:-}" != 1 ]]; then
    GATE_PRIORITY_CGROUP_LINE="GATE_PRIORITY_CGROUP_UNAVAILABLE lane=$lane reason=hermetic-test"; return 1
  fi
  if ! command -v systemd-run >/dev/null 2>&1; then
    GATE_PRIORITY_CGROUP_LINE="GATE_PRIORITY_CGROUP_UNAVAILABLE lane=$lane reason=systemd-run-missing"; return 1
  fi
  if [[ "$GATE_LANE_SLICE_WEIGHT" != worker-memcap ]]; then
    out="$(systemctl --user set-property --runtime "$GATE_LANE_SLICE" "CPUWeight=$GATE_LANE_SLICE_WEIGHT" \
      "IOWeight=$GATE_LANE_SLICE_WEIGHT" 2>&1)" || { rc=$?; out="${out%%$'\n'*}"
      GATE_PRIORITY_CGROUP_LINE="GATE_PRIORITY_CGROUP_UNAVAILABLE lane=$lane reason=slice-set-property-rc$rc:${out//[[:space:]]/_}"
      return 1; }
  fi
  local -a argv=("${placement[@]}" -p "CPUWeight=$GATE_LANE_CPU_WEIGHT" -p "IOWeight=$GATE_LANE_IO_WEIGHT")
  systemd-run --help 2>/dev/null | grep -q -- '--expand-environment' && argv=(--expand-environment=no "${argv[@]}")
  out="$(systemd-run --user --scope --quiet --collect "${argv[@]}" -- bash "$GATE_PRIORITY_HELPER_PATH" --attest "$lane" 2>&1)"
  rc=$?
  out="${out%%$'\n'*}"
  if (( rc == 0 )) && [[ "$out" == "GATE_PRIORITY_CGROUP lane=$lane "* ]]; then
    GATE_PRIORITY_CGROUP_LINE="$out"; GATE_PRIORITY_SCOPE_ARGV=("${argv[@]}"); return 0
  fi
  if [[ "$out" == GATE_PRIORITY_CGROUP_UNAVAILABLE* ]]; then GATE_PRIORITY_CGROUP_LINE="$out"
  else GATE_PRIORITY_CGROUP_LINE="GATE_PRIORITY_CGROUP_UNAVAILABLE lane=$lane reason=systemd-run-user-rc$rc:${out//[[:space:]]/_}"
  fi
  return 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  usage="usage: gate-priority-lane.sh <landing|speculative|advisory> <cmd> [args...] | --plan <lane> | --attest <lane>"
  case "${1:-}" in
    --attest) gate_priority_attest "${2:-}"; exit;;
    --plan)
      gate_priority_lane_spec "${2:-}" || { echo "GATE_PRIORITY lane=${2:-} error=unknown_lane" >&2; exit 2; }
      echo "GATE_PRIORITY_PLAN lane=$2 nice=$GATE_LANE_NICE ionice=$GATE_LANE_IO_NAME scope=systemd-run-user-scope" \
        "slice=$GATE_LANE_SLICE sliceCPUWeight=$GATE_LANE_SLICE_WEIGHT CPUWeight=$GATE_LANE_CPU_WEIGHT" \
        "IOWeight=$GATE_LANE_IO_WEIGHT"
      exit 0;;
  esac
  (( $# >= 2 )) || { echo "$usage" >&2; exit 2; }
  lane="$1"; shift
  gate_priority_apply "$lane" "$$" || { echo "$GATE_PRIORITY_LINE" >&2; exit 2; }
  echo "$GATE_PRIORITY_LINE" >&2
  export KOVO_GATE_PRIORITY_SET=1
  # systemd-run needs the session bus; <cmd> runs without it, so a browser it starts stays in this scope.
  session_bus_on
  if gate_priority_scope_probe "$lane"; then
    echo "$GATE_PRIORITY_CGROUP_LINE" >&2
    export KOVO_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-}"
    exec systemd-run --user --scope --quiet --collect "${GATE_PRIORITY_SCOPE_ARGV[@]}" \
      --setenv=DBUS_SESSION_BUS_ADDRESS=disabled: -- "$@"
  fi
  echo "$GATE_PRIORITY_CGROUP_LINE" >&2
  session_bus_off
  exec "$@"
fi
