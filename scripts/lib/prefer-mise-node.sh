# shellcheck shell=bash
# The ONE gate-runner node selection, sourced by every scripts/*.sh that runs `node --test`
# (tests/gate-runners-prefer-mise-node.test.ts).
#
# When PATH resolves a node other than the mise.toml pin and this host has the pinned mise install, splice that
# install's bin dir into PATH right before the resolved node's dir: every earlier PATH entry (a test's fake
# npm/docker bin, an injected node already on the pin) keeps precedence. A distro node (e.g. /usr/bin/node of an
# older minor, whose node:test harness activates promise hooks) or a dispatcher's own off-pin node is thereby
# upgraded. The decision (pin, install location, running version) is scripts/lib/node-runtime-pin.mts --select;
# this file only edits PATH. Hosts without the install keep PATH as-is (the pin check then prints one
# NODE_RUNTIME_PIN_UNENFORCED warning line).
prefer_mise_node() {
  local pin_cli cur cur_dir pinned_bin entry inserted=0 new_path="" sep=""
  local -a entries=()
  pin_cli="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/node-runtime-pin.mts"
  cur="$(command -v node 2>/dev/null)" || return 0
  if ! pinned_bin="$(node "$pin_cli" --select)"; then
    printf '[prefer-mise-node] node: %s --select failed under %s; keeping PATH\n' "$pin_cli" "$cur" >&2
    return 0
  fi
  [[ -n "$pinned_bin" ]] || return 0
  cur_dir="${cur%/node}"
  IFS=: read -ra entries <<<"$PATH"
  for entry in "${entries[@]}"; do
    if [[ "$inserted" == 0 && "$entry" == "$cur_dir" ]]; then
      new_path+="$sep$pinned_bin"
      sep=":"
      inserted=1
    fi
    new_path+="$sep$entry"
    sep=":"
  done
  if [[ "$inserted" == 0 ]]; then
    printf '[prefer-mise-node] node: %s is not on a literal PATH entry; keeping PATH\n' "$cur" >&2
    return 0
  fi
  export PATH="$new_path"
  hash -r
  printf '[prefer-mise-node] node: upgraded %s -> pinned %s (inserted before %s on PATH)\n' \
    "$cur" "$pinned_bin" "$cur_dir" >&2
}
