#!/usr/bin/env bash
# Idempotent user-level kovo slice + rootless Podman placement (GATE-CAPACITY-3: a). No root, no cgroup delegation edits.
#
#   bash scripts/lib/kovo-bench-slice.sh        # run on the node (scripts/pool-join.sh step 3, or --setup-bench-slice)
#
# Weights come from ONE table, KOVO_CHILD_SLICE_WEIGHTS (scripts/lib/worker-memcap-proportional.mts): kovo-gates 800,
# kovo-workers 100, kovo-advisory 50, kovo-bench 50, all children of kovo.slice (systemd dash naming), so a saturated
# gate keeps 800/1000 = 80% of the kovo CPU. Writes under $HOME only (each file rewritten only when its content changes):
#   ~/.config/systemd/user/kovo-bench.slice                               the bench slice unit (owned by kovo)
#   ~/.config/systemd/user/<gates|workers|advisory>.slice.d/50-kovo-cpu-weight.conf   CPUWeight drop-ins (no clobber)
#   ~/.config/systemd/user/podman.{service,socket}.d/50-kovo-bench-slice.conf          Slice=kovo-bench.slice
#   ~/.config/containers/containers.conf   [engine] cgroup_manager = "systemd" (other keys/sections kept verbatim)
#   ~/.config/environment.d/50-kovo-bench-slice.conf   KOVO_BENCH_SLICE=kovo-bench.slice for bench / SSH runners
#     (CLI `podman run` lands in the bench slice via `--cgroup-parent="$KOVO_BENCH_SLICE"`)
# then `systemctl --user daemon-reload` when anything changed. Stdout: `key=value` lines (bench_slice=, changed=,
# gate_floor=, containers_conf=, daemon_reload=). Exit 1 on an unreadable weight table or a write failure. A failed
# daemon-reload is NOT fatal: it reports daemon_reload=failed, exits 0 (pool-join's deps step ends with this helper and
# WARNs on any value but ok|skipped), and the pending marker makes the next run retry the reload.
set -euo pipefail

HELPER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${XDG_CONFIG_HOME:-$HOME/.config}"
UNIT_DIR="$CONF/systemd/user"
DROPIN=50-kovo-cpu-weight.conf
BENCH_DROPIN=50-kovo-bench-slice.conf
HEADER='# Managed by kovo scripts/lib/kovo-bench-slice.sh (rewritten on every pool-join).'

# shellcheck disable=SC2016 # JavaScript source, not shell
WEIGHTS="$(node --input-type=module -e '
const m = await import(process.argv[1])
console.log(`floor ${Math.round(m.saturatedCpuShare(m.GATES_SLICE) * 1000) / 10}% ${m.BENCH_SLICE}`)
for (const { slice, CPUWeight } of m.KOVO_CHILD_SLICE_WEIGHTS) {
  if (m.parentSliceOf(slice) !== m.KOVO_SLICE) throw new Error(`${slice} is not a child of ${m.KOVO_SLICE}`)
  console.log(`${slice} ${CPUWeight}`)
}
' "$HELPER_DIR/worker-memcap-proportional.mts")" || { echo "kovo-bench-slice: weight table unreadable" >&2; exit 1; }

changed=0
fail_write() { rm -f "$1.kovo-tmp"; echo "kovo-bench-slice: write failed: $1" >&2; exit 1; }
put() { # $1 = path, $2 = content; rewrites only on a byte-level content change (mode 644, parent created)
  mkdir -p "$(dirname "$1")" || fail_write "$1"
  printf '%s\n' "$2" >"$1.kovo-tmp" || fail_write "$1"
  if [[ -e "$1" ]]; then
    [[ -r "$1" ]] || fail_write "$1"
    if cmp -s "$1.kovo-tmp" "$1"; then rm -f "$1.kovo-tmp" || fail_write "$1"; return 0; fi
  fi
  mv -f "$1.kovo-tmp" "$1" || fail_write "$1"
  changed=$((changed + 1))
}

BENCH="" FLOOR=""
while read -r slice weight extra; do
  if [[ "$slice" == floor ]]; then FLOOR="$weight" BENCH="$extra"; continue; fi
  [[ "$slice" =~ ^kovo-[a-z]+\.slice$ && "$weight" =~ ^[0-9]+$ ]] \
    || { echo "kovo-bench-slice: bad weight row '$slice $weight'" >&2; exit 1; }
  if [[ "$slice" == "$BENCH" ]]; then # the bench slice is kovo's own unit; the others get drop-ins
    put "$UNIT_DIR/$slice" "$HEADER
[Unit]
Description=kovo warm-farm / bench containers (rootless Podman)
Before=slices.target

[Slice]
CPUWeight=$weight"
  else
    put "$UNIT_DIR/$slice.d/$DROPIN" "$HEADER
[Slice]
CPUWeight=$weight"
  fi
done <<<"$WEIGHTS"
[[ -n "$BENCH" && -f "$UNIT_DIR/$BENCH" ]] || { echo "kovo-bench-slice: bench slice row missing" >&2; exit 1; }

put "$UNIT_DIR/podman.service.d/$BENCH_DROPIN" "$HEADER
[Service]
Slice=$BENCH"
put "$UNIT_DIR/podman.socket.d/$BENCH_DROPIN" "$HEADER
[Socket]
Slice=$BENCH"
put "$CONF/environment.d/$BENCH_DROPIN" "$HEADER
KOVO_BENCH_SLICE=$BENCH"

# containers.conf: set [engine] cgroup_manager = "systemd", keep every other line verbatim.
CC="$CONF/containers/containers.conf"
cc_old=""
if [[ -e "$CC" ]]; then cc_old="$(cat "$CC")" || { echo "kovo-bench-slice: unreadable $CC" >&2; exit 1; }; fi
cc_new="$(printf '%s\n' "$cc_old" | awk '
  function emit_key() { print "cgroup_manager = \"systemd\""; done = 1 }
  /^[[:space:]]*\[/ {
    if (in_engine && !done) emit_key()
    in_engine = ($0 ~ /^[[:space:]]*\[engine\][[:space:]]*(#.*)?$/)
    print; next
  }
  in_engine && /^[[:space:]]*cgroup_manager[[:space:]]*=/ { if (!done) emit_key(); next }
  { print }
  END {
    if (in_engine && !done) emit_key()
    else if (!done) { print ""; print "[engine]"; emit_key() }
  }' | sed -e '/./,$!d')"
if [[ "$cc_new" == "$cc_old" ]]; then echo containers_conf=unchanged
else
  put "$CC" "$cc_new"
  echo containers_conf=updated
fi

# A reload owed by an earlier run (failed or unavailable systemctl) survives in a marker, so a retry with no content
# change re-attempts it instead of reporting `skipped`. The marker is cleared only after a successful reload.
PENDING="$UNIT_DIR/.kovo-daemon-reload-pending"
if ((changed > 0)); then : >"$PENDING" || { echo "kovo-bench-slice: write failed: $PENDING" >&2; exit 1; }; fi
if [[ ! -e "$PENDING" ]]; then echo daemon_reload=skipped
elif ! command -v systemctl >/dev/null 2>&1; then echo daemon_reload=unavailable
else
  export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
  if systemctl --user daemon-reload >&2; then
    rm -f "$PENDING"
    echo daemon_reload=ok
  else
    echo daemon_reload=failed
    echo "kovo-bench-slice: systemctl --user daemon-reload failed; the next run retries it" >&2
  fi
fi
printf 'bench_slice=%s\nchanged=%s\ngate_floor=%s\n' "$BENCH" "$changed" "$FLOOR"
