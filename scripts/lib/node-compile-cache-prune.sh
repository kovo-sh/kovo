# shellcheck shell=bash
# The one size limit for a Node compile cache folder. Sourced by run-fast-tests.sh (the shared folder, at most every
# 30 minutes) and shipped inside the remote gate script (pool-remote-run.mts: a slot's own folder, when the slot is given back).
#
# kovo_prune_compile_cache DIR LIMIT_KB: when DIR holds more than LIMIT_KB, delete the least recently accessed bytecode
# files until it fits. Victims go to batched `xargs rm`, never one process per file.
kovo_prune_compile_cache() {
  local dir=$1 limit_kb=$2 used_kb
  used_kb=$(du -skH -- "$dir" | cut -f1) && [[ "$used_kb" =~ ^[0-9]+$ ]] || return 1
  (( used_kb > limit_kb )) || return 0
  find -H "$dir" -regextype posix-extended -type f -regex '.*/[[:xdigit:]]{8}' \
    -printf '%A@ %k %p\0' | LC_ALL=C sort -zn | {
    local remaining_kb=$used_kb entry
    while (( remaining_kb > limit_kb )) && IFS= read -r -d '' entry; do
      entry=${entry#* }; (( remaining_kb -= ${entry%% *} ))
      printf '%s\0' "${entry#* }"
    done
    echo "node-compile-cache: evicting $((used_kb - remaining_kb)) KiB at ${limit_kb}-KiB cap ($dir)" >&2
  } | xargs -0 -r rm -f --
}
