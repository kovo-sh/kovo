# remote-checkout-enter: the ONE way a pool script remote command enters a node checkout before running git.
# POSIX sh, shipped VERBATIM (cat / readFileSync) ahead of every remote command string of sync-remote-main.mjs,
# sync-warm-farm.sh, pool-join.sh (tests/remote-checkout-enter.test.ts guards that) and pool-scheduler.mjs's remote
# gate script (kovo_gate_slot_checkout), then called as
#   kovo_checkout_enter <dir> || <fail closed>
# On success the shell sits in <dir> and git discovery is pinned to it:
# inherited GIT_* repo pointers are dropped and GIT_CEILING_DIRECTORIES=<parent> is exported (children inherit it),
# so no git call can adopt an enclosing repo such as a dotfiles or stray `git init` $HOME/.git.
# Refusals never fall back: return code + $KOVO_CHECKOUT_ERR + one `checkout_enter=<reason> dir=<dir>` stderr line.
#   3 checkout-missing            cd failed
#   6 checkout-contains-home      <dir> is, or contains, $HOME (or $HOME does not resolve)
#   4 checkout-not-repo           <dir> is not itself a git repo (pool-join bootstrap inits it, then re-enters)
#   7 checkout-toplevel-mismatch  the repo root (bare: git dir) is not <dir>, or its git dir is $HOME/.git
kovo_checkout_enter() {
  unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_NAMESPACE GIT_DISCOVERY_ACROSS_FILESYSTEM
  cd "$1" 2>/dev/null || { _kce_fail checkout-missing "$1"; return 3; }
  _kce_p="$(pwd -P)" && _kce_h="$(cd "$HOME" 2>/dev/null && pwd -P)" && [ -n "$_kce_h" ] ||
    { _kce_fail checkout-contains-home "$1"; return 6; }
  case "$_kce_h/" in "${_kce_p%/}/"*) _kce_fail checkout-contains-home "$_kce_p"; return 6 ;; esac
  GIT_CEILING_DIRECTORIES="$(dirname "$_kce_p")"
  export GIT_CEILING_DIRECTORIES
  _kce_bare="$(git rev-parse --is-bare-repository 2>/dev/null)" || { _kce_fail checkout-not-repo "$_kce_p"; return 4; }
  if [ "$_kce_bare" = true ]; then _kce_t="$(git rev-parse --absolute-git-dir 2>/dev/null)" || _kce_t=
  else _kce_t="$(git rev-parse --show-toplevel 2>/dev/null)" || _kce_t=; fi
  _kce_c="$(git rev-parse --git-common-dir 2>/dev/null)" && _kce_c="$(cd "$_kce_c" 2>/dev/null && pwd -P)" &&
    [ -n "$_kce_t" ] && [ "$(cd "$_kce_t" 2>/dev/null && pwd -P)" = "$_kce_p" ] && [ "$_kce_c" != "$_kce_h/.git" ] ||
    { _kce_fail checkout-toplevel-mismatch "$_kce_p"; return 7; }
  KOVO_CHECKOUT_ERR=
}
_kce_fail() { KOVO_CHECKOUT_ERR="$1"; echo "checkout_enter=$1 dir=$2" >&2; }

# kovo_pool_slot_enter <pool-dir> <slots> <sha>: lease a REUSABLE pooled worktree of $REMOTE_REPO, checked out
# (detached) at <sha>, instead of adding and `rm -rf`-ing a full checkout per job. Needs $REMOTE_REPO and the
# flock-serialised `remote_worktree` lifecycle (scripts/lib/pool-remote-run.mts) for slot fill and eviction.
# Lease: `flock -n` on fd 9 (reserved for it in the calling shell) over <pool-dir>/slot-<n>.lock, held by this shell (inherited by the job) until
# kovo_pool_slot_release or process death: two jobs never share a slot, a crashed holder never strands one.
# Reuse: `checkout --force --detach <sha>` + `clean -fdx -e /.kovo`, then kovo_checkout_enter identity + the slot's
# common git dir is $REMOTE_REPO's + HEAD is <sha> + empty `git status --porcelain`; only the root `.kovo/` survives
# (dependency links are wiped too: re-link them after entering). Success: KOVO_POOL_SLOT_WT=<slot checkout> plus a
# `pool_slot=fill|reuse` stderr line. Failures (code + $KOVO_CHECKOUT_ERR + stderr line) never hand out a slot; the
# caller falls back to a fresh scratch worktree:
#   8  pool-slots-busy      every slot is leased (nothing held)
#   9  pool-config-refused  <pool-dir> relative or on RAM-backed /tmp or /dev/shm, bad <slots>/<sha>, no $REMOTE_REPO
#   10 pool-slot-corrupt    fill, checkout, cleanup, or verification failed: the slot was evicted and released
kovo_pool_slot_enter() {
  # A second enter in one shell would re-open fd 9 and silently drop the slot already leased: refuse it.
  [ -z "${KOVO_POOL_SLOT_WT:-}" ] || { _kce_fail pool-config-refused "$KOVO_POOL_SLOT_WT"; return 9; }
  case "$2" in '' | *[!0-9]*) _kce_fail pool-config-refused "$1"; return 9 ;; esac
  case "$3" in '' | *[!0-9a-f]*) _kce_fail pool-config-refused "$1"; return 9 ;; esac
  [ "${#3}" -eq 40 ] || [ "${#3}" -eq 64 ] || { _kce_fail pool-config-refused "$1"; return 9; }
  case "$1/" in /tmp/* | /dev/shm/* | [!/]*) _kce_fail pool-config-refused "$1"; return 9 ;; esac
  _kps_d="$( (umask 077 && mkdir -p "$1") 2>/dev/null && cd "$1" && pwd -P)" &&
    _kps_rc="$(git -C "${REMOTE_REPO:?}" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)" &&
    _kps_rc="$(cd "$_kps_rc" && pwd -P)" || { _kce_fail pool-config-refused "$1"; return 9; }
  case "$_kps_d/" in /tmp/* | /dev/shm/*) _kce_fail pool-config-refused "$_kps_d"; return 9 ;; esac
  _kps_i=0
  while [ "$_kps_i" -lt "$2" ]; do
    exec 9>"$_kps_d/slot-$_kps_i.lock"
    if flock -n 9; then break; fi
    exec 9>&-
    _kps_i=$((_kps_i + 1))
  done
  [ "$_kps_i" -lt "$2" ] || { _kce_fail pool-slots-busy "$_kps_d"; return 8; }
  _kps_wt="$_kps_d/slot-$_kps_i/wt"
  _kps_ev=reuse
  if [ ! -e "$_kps_wt" ] && [ ! -L "$_kps_wt" ]; then
    _kps_ev=fill
    remote_worktree add --quiet --detach "$_kps_wt" "$3" >&2 || _kps_ev=corrupt
  fi
  if [ "$_kps_ev" = corrupt ] || ! _kps_prepare "$_kps_wt" "$_kps_rc" "$3"; then
    _kce_fail pool-slot-corrupt "$_kps_wt"
    remote_worktree remove "$_kps_wt" >&2 || echo "pool_slot=evict-failed dir=$_kps_wt" >&2
    exec 9>&-
    return 10
  fi
  KOVO_POOL_SLOT_WT=$_kps_wt
  KOVO_CHECKOUT_ERR=
  echo "pool_slot=$_kps_ev slot=$_kps_i dir=$_kps_wt sha=$3" >&2
}
# Prepare and verify one slot in a subshell to isolate cd and GIT_CEILING_DIRECTORIES:
# <wt> <repo-common-dir> <sha> [keep-build]. `keep-build` (gate slots only) also keeps a real build/ directory: the gate
# reuses it only when its build-input stamp matches (scripts/lib/gate-build-reuse.sh). A build/ SYMLINK (the remote
# shared build) is always dropped so remoteSharedBuildLinkLines re-validates its commit stamp.
_kps_prepare() (
  kovo_checkout_enter "$1" || exit 1
  _c="$(git rev-parse --path-format=absolute --git-common-dir)" && _c="$(cd "$_c" && pwd -P)" && [ "$_c" = "$2" ] ||
    { echo "pool_slot=foreign-common-dir dir=$1 common=$_c" >&2; exit 1; }
  _k=
  if [ "${4:-}" = keep-build ]; then
    if [ -L build ]; then rm -f build || exit 1; fi
    _k=/build
  fi
  git checkout --force --quiet --detach "$3" && git clean -fdxq -e /.kovo ${_k:+-e "$_k"} || exit 1
  [ "$(git rev-parse HEAD)" = "$3" ] || { echo "pool_slot=head-mismatch dir=$1" >&2; exit 1; }
  _s="$(git status --porcelain --untracked-files=all)" && [ -z "$_s" ] ||
    { echo "pool_slot=dirty-after-clean dir=$1" >&2; exit 1; }
)
# kovo_gate_slot_checkout <wt> <sha>: check $REMOTE_REPO out (detached) at <sha> in a gate slot the CALLER already
# leased (pool-scheduler remoteGateSlotLines flock), reusing the slot's warm checkout only when it verifies through
# the same `_kps_prepare` clean + identity + common git dir + HEAD + empty `git status --porcelain` checks as
# kovo_pool_slot_enter (plus `keep-build`: a real build/ survives for the gate's stamp-checked reuse). One stderr
# line per outcome: `pool_slot=reuse` (verified warm checkout), `pool_slot=evict`
# (any anomaly: the slot checkout is removed, then filled fresh), `pool_slot=fresh` (new checkout, verified).
# Fails closed (code + $KOVO_CHECKOUT_ERR) when the eviction or the fresh checkout fails: the caller then gates in a
# scratch worktree. Needs $REMOTE_REPO and the flock-serialised `remote_worktree` lifecycle.
#   9  pool-config-refused  no $REMOTE_REPO common git dir
#   10 pool-slot-corrupt    eviction or the fresh checkout / its verification failed
kovo_gate_slot_checkout() {
  _kgs_rc="$(git -C "${REMOTE_REPO:?}" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)" &&
    _kgs_rc="$(cd "$_kgs_rc" && pwd -P)" || { _kce_fail pool-config-refused "$1"; return 9; }
  if [ -e "$1" ] || [ -L "$1" ]; then
    if _kps_prepare "$1" "$_kgs_rc" "$2" keep-build; then
      KOVO_CHECKOUT_ERR=
      echo "pool_slot=reuse dir=$1 sha=$2" >&2
      return 0
    fi
    echo "pool_slot=evict dir=$1 sha=$2" >&2
    remote_worktree remove "$1" >&2 || { _kce_fail pool-slot-corrupt "$1"; return 10; }
  fi
  remote_worktree add --force --quiet --detach "$1" "$2" >&2 && _kps_prepare "$1" "$_kgs_rc" "$2" keep-build ||
    { _kce_fail pool-slot-corrupt "$1"; return 10; }
  KOVO_CHECKOUT_ERR=
  echo "pool_slot=fresh dir=$1 sha=$2" >&2
}
# kovo_pool_slot_release: detach the leased slot's HEAD (a job branch checked out there must stay deletable) and drop
# the fd-9 lease. A slot that cannot be detached is evicted (fail closed); returns 10 only when eviction failed too.
kovo_pool_slot_release() {
  [ -n "${KOVO_POOL_SLOT_WT:-}" ] || return 0
  _kps_wt=$KOVO_POOL_SLOT_WT
  KOVO_POOL_SLOT_WT=
  _kps_rel=0
  if ! (kovo_checkout_enter "$_kps_wt" && git checkout --quiet --detach); then
    remote_worktree remove "$_kps_wt" >&2 || { echo "pool_slot=evict-failed dir=$_kps_wt" >&2; _kps_rel=10; }
  fi
  exec 9>&-
  return "$_kps_rel"
}
