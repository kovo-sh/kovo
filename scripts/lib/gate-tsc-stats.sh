# shellcheck shell=bash
# Typecheck reuse stats for scripts/worker-gate.sh (sourced). The gate's incremental tsc runs with `--diagnostics`, so
# every gate log shows whether its seed was actually reused: a reused seed re-checks only the changed files'
# invalidation closure (few `Types`, small `check`), while a cold or invalidated seed re-creates every type of the
# program (`types` at the cold count). `program`-side cost (parse + bind of every file) is paid either way.
#
# tsc prints its stats block AFTER any errors, which would push the errors out of a failed phase's log tail, so
# tsc_stats_split moves the block out of the log into `<log>.stats` and prints ONE summary line instead:
#   typecheck: stats files=<n> types=<n> instantiations=<n> parse=<s> bind=<s> check=<s> total=<s> memory=<KiB>K
# A cold-cache retry appends a second block; the summary reports the last run (the one that decided the phase).
# TS 5/6 and native TS 7 (tsgo) share the `<Label>: <value>` shape; TS 7 adds rows (`Memory allocs`, `BuildInfo read
# time`, ...) and may group digits (`1,234`) or use sub-second units (`ms`). Group separators are dropped in the summary.
#
# Interface: tsc_stats_split <tsc log>

tsc_stats_split() {
  local log="$1" stats="${1}.stats" rest="${1}.rest"
  [[ -f "$log" ]] || return 0
  rm -f -- "$stats"
  # A stats row is `<Label>: <number>[unit]` (tsc diagnostics shape); compiler errors start with a file path and
  # carry message text after the number, so they never match.
  awk -v stats="$stats" '/^[A-Z][A-Za-z0-9\/ ]*:[[:space:]]+[0-9][0-9.,]*([mun]?s|µs|[KMG]B?)?$/ { print > stats; next } { print }' \
    "$log" >"$rest" && mv -f -- "$rest" "$log" || { rm -f -- "$rest"; return 1; }
  [[ -s "$stats" ]] || { echo "typecheck: stats unavailable (no tsc --diagnostics block)"; return 0; }
  awk -F':[[:space:]]+' '
    { gsub(/,/, "", $2); v[$1] = $2 }
    END {
      printf "typecheck: stats files=%s types=%s instantiations=%s parse=%s bind=%s check=%s total=%s memory=%s\n",
        v["Files"], v["Types"], v["Instantiations"], v["Parse time"], v["Bind time"], v["Check time"], v["Total time"],
        v["Memory used"]
    }' "$stats"
}
