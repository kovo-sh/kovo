#!/usr/bin/env bash
# sync-warm-farm: synchronous incremental git-bundle sync of a local ref to the warm-farm checkouts
# (`<node>:~/guardian-lab/repo`). Companion to the fire-and-forget pool-wide
# scripts/sync-remote-main.mjs --async hook; this one blocks and reports, for `merge-stream.sh
# --sync-warm-farm` / `merge-batch.mjs --sync-warm-farm`.
#
# Default --all-pool: every headless node of the warm-farm topology (scripts/lib/warm-farm-topology.mjs:
# ~/.config/kovo/warm-farm-topology.json, else its deterministic fallback) is synced in turn, one status
# line per node, then one `sync-warm-farm: POOL ...` summary line (exit 0 all synced, 75 when some node
# was unreachable and none failed, 1 when any node failed). `--host <h>` (or $KOVO_WARM_FARM_HOST) syncs
# that single node only. Per node:
#   1. ONE `ssh -o BatchMode=yes` call reads the remote `HEAD` SHA (+ bare/non-bare).
#   2. remote HEAD == local <ref>                     -> ALREADY_SYNCED (exit 0, 0 bytes).
#      remote HEAD is an ancestor of local <ref>      -> incremental bundle `<remoteSha>..<ref>` (~KBs).
#      local <ref> is an ancestor of remote HEAD      -> REMOTE_AHEAD (never rewinds; exit 1).
#      remote HEAD known locally but diverged        -> NON_FAST_FORWARD (exit 1, nothing sent).
#      remote HEAD unknown locally / unborn            -> full bundle of <ref>.
#   3. The bundle streams over ssh stdin into `<git-dir>/kovo-warm-sync.<pid>.bundle` on the remote,
#      is verified, fetched into refs/kovo-warm-sync/<ref>, then the remote HEAD is CAS-checked against
#      the SHA read in step 1 (a concurrent remote move fails closed) and FAST-FORWARD-ONLY checked
#      (remote HEAD unborn, or `git merge-base --is-ancestor <remoteHead> <sha>` on the remote) before
#      `git reset --hard <sha>` (bare repos: `git update-ref HEAD <new> <old>`). Unrelated/diverged
#      remote history fails closed with NON_FAST_FORWARD (no reset) unless --force is passed.
#
# Post-sync node checks (opt-in; never on --dry-run), run after the node reports SYNCED / ALREADY_SYNCED:
#   --browser-parity  the node must hold the Playwright `chromium_headless_shell-<rev>` this checkout pins (resolved
#                     locally via `scripts/preflight-node-capabilities.ts --print-headless-shell-dir`; its stderr is
#                     surfaced on failure) under the node's `${PLAYWRIGHT_BROWSERS_PATH:-~/.cache/ms-playwright}`. When
#                     absent: if the local `${PLAYWRIGHT_BROWSERS_PATH:-~/.cache/ms-playwright}` has it AND `uname -m`
#                     matches, that revision dir is rsync'ed over (same ssh transport); otherwise (coordinator lacks
#                     the cache, or architectures differ) the node installs it natively from its own checkout with
#                     `npx --no-install playwright install chromium-headless-shell`. Then re-checked; still absent ->
#                     BROWSER_MISSING (exit 1).
#   --preflight       implies --browser-parity, then runs `node scripts/preflight-node-capabilities.ts --json` inside
#                     the remote checkout; any failed check -> PREFLIGHT_FAILED codes=... (exit 1). Before it, the
#                     per-runtime one-container smoke: `node scripts/kovo-runtime-smoke.mts --host <node> --record --json`
#                     (coordinator side, ssh into the node's checkout) boots ONE disposable worker container and records
#                     the verdict (pass OR fail) in the runtime smoke ledger fleet placement admits nodes from
#                     (scripts/lib/runtime-smoke-gate.mts); a failed smoke -> RUNTIME_SMOKE_FAILED reason=... (exit 1).
#   --checks-only     skip the sync entirely (no HEAD probe, no bundle, no REMOTE_AHEAD / NON_FAST_FORWARD verdict) and
#                     run only the requested checks against the checkout as it is; requires --browser-parity or
#                     --preflight, excludes --dry-run / --force (scripts/pool-join.sh step 4 after its own sync step).
#
# Every remote command runs with REMOTE_PATH_PREFIX (`$HOME/.local/bin:$HOME/.local/share/mise/shims`, the same
# prefix as scripts/pool-scheduler.mjs) on PATH: non-interactive ssh shells skip the rc files that add node/npx.
# Bundles carry committed history only: no untracked files, no working-tree state, no secrets. Local
# scratch lives under ${KOVO_TMPDIR:-~/.cache/kovo/tmp} (never /tmp) and is removed on exit.
#
# Usage: bash scripts/sync-warm-farm.sh [--all-pool | --host <node>] [--remote-repo ~/guardian-lab/repo]
#                                       [--ref main] [--dry-run] [--force] [--browser-parity] [--preflight]
#                                       [--checks-only]
# Env:   KOVO_WARM_FARM_HOST (single-host mode), KOVO_REMOTE_REPO_DIR (default remote repo),
#        KOVO_WARM_FARM_TOPOLOGY (topology file), KOVO_SSH_BIN (ssh binary; tests inject a local shim),
#        KOVO_SSH_CONNECT_TIMEOUT (default 5)
# Output: one `sync-warm-farm: <STATUS> key=value...` line per node on stdout (+ the POOL line in --all-pool).
#         STATUS = ALREADY_SYNCED | SYNCED | PLAN | REMOTE_AHEAD | NON_FAST_FORWARD | UNREACHABLE | FAILED
#                  (+ BROWSER_OK | BROWSER_SYNCED | BROWSER_MISSING | PREFLIGHT_OK | PREFLIGHT_FAILED
#                     | RUNTIME_SMOKE_OK | RUNTIME_SMOKE_FAILED with the opt-in checks)
# Exit:  0 synced / already synced / dry-run plan, 1 sync failure / REMOTE_AHEAD / NON_FAST_FORWARD, 2 usage,
#        75 host unreachable (ssh exit 255; callers treat it as a non-fatal warning).
set -euo pipefail

HOST="${KOVO_WARM_FARM_HOST:-}"  # non-empty -> single-host mode; empty -> --all-pool (default)
HOST_FLAG=0
ALL_POOL_FLAG=0
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REMOTE_REPO="${KOVO_REMOTE_REPO_DIR:-~/guardian-lab/repo}"
REF="main"
DRY_RUN=0
FORCE=0  # --force: allow overwriting unrelated/diverged remote history (never REMOTE_AHEAD rewinds)
SSH_BIN="${KOVO_SSH_BIN:-ssh}"
CONNECT_TIMEOUT="${KOVO_SSH_CONNECT_TIMEOUT:-5}"
UNREACHABLE_EXIT=75
BROWSER_PARITY=0  # --browser-parity (or --preflight): Playwright headless-shell parity on each synced node
PREFLIGHT=0       # --preflight: run scripts/preflight-node-capabilities.ts --json on each synced node
CHECKS_ONLY=0     # --checks-only: no sync, only the requested post-sync checks

usage() { sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
die_usage() { printf 'sync-warm-farm: %s\n' "$1" >&2; exit 2; }
emit() { printf 'sync-warm-farm: %s\n' "$*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host) HOST="${2:-}"; HOST_FLAG=1; [[ $# -ge 2 ]] || die_usage "--host requires a value"; shift 2 ;;
    --all-pool) ALL_POOL_FLAG=1; shift ;;
    --remote-repo) REMOTE_REPO="${2:-}"; [[ $# -ge 2 ]] || die_usage "--remote-repo requires a value"; shift 2 ;;
    --ref) REF="${2:-}"; [[ $# -ge 2 ]] || die_usage "--ref requires a value"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --force) FORCE=1; shift ;;
    --browser-parity) BROWSER_PARITY=1; shift ;;
    --preflight) PREFLIGHT=1; BROWSER_PARITY=1; shift ;;
    --checks-only) CHECKS_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die_usage "unknown argument: $1" ;;
  esac
done

(( HOST_FLAG == 0 || ALL_POOL_FLAG == 0 )) || die_usage "--all-pool and --host are mutually exclusive"
if (( CHECKS_ONLY == 1 )); then
  (( BROWSER_PARITY == 1 )) || die_usage "--checks-only requires --browser-parity or --preflight"
  (( DRY_RUN == 0 && FORCE == 0 )) || die_usage "--checks-only excludes --dry-run and --force (nothing is synced)"
fi
ALL_POOL=0
if (( ALL_POOL_FLAG == 1 )) || { (( HOST_FLAG == 0 )) && [[ -z "$HOST" ]]; }; then ALL_POOL=1; fi
(( ALL_POOL == 1 )) || [[ "$HOST" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$ ]] || die_usage "invalid --host '${HOST}'"
# Remote path is interpolated into a remote shell command: absolute or ~/-relative, safe charset only.
[[ "$REMOTE_REPO" =~ ^(/|~/)[A-Za-z0-9._/+-]*$ && "$REMOTE_REPO" != *..* ]] || die_usage "invalid --remote-repo '${REMOTE_REPO}' (absolute or ~/ path, [A-Za-z0-9._/+-])"
[[ "$REF" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$ ]] && git check-ref-format --allow-onelevel "$REF" \
  || die_usage "invalid --ref '${REF}'"
[[ "$CONNECT_TIMEOUT" =~ ^[0-9]+$ ]] || CONNECT_TIMEOUT=5

LOCAL_SHA="$(git rev-parse --verify --quiet "${REF}^{commit}" 2>/dev/null || true)"
[[ -n "$LOCAL_SHA" ]] || die_usage "local ref '${REF}' does not resolve to a commit"
REF_FULL="$(git rev-parse --symbolic-full-name "$REF" 2>/dev/null || true)"
[[ "$REF_FULL" == refs/* ]] || REF_FULL="refs/heads/${REF}"

if (( ALL_POOL == 1 )); then
  # --all-pool: re-run this script once per headless topology node (sequential, so status lines stay ordered).
  topo_rc=0
  NODES="$(node "${SCRIPT_DIR}/lib/warm-farm-topology.mjs" nodes 2>&1)" || topo_rc=$?
  if (( topo_rc != 0 )) || [[ -z "${NODES//[[:space:]]/}" ]]; then
    why="$(printf '%s' "$NODES" | tail -n1 | tr -c 'A-Za-z0-9._:/-' '_' | cut -c1-160)"
    emit "FAILED pool reason=topology-unresolved rc=${topo_rc} detail=${why:-empty}"
    exit 1
  fi
  pass=(--remote-repo "$REMOTE_REPO" --ref "$REF")
  (( DRY_RUN == 1 )) && pass+=(--dry-run)
  (( FORCE == 1 )) && pass+=(--force)
  (( BROWSER_PARITY == 1 )) && pass+=(--browser-parity)
  (( PREFLIGHT == 1 )) && pass+=(--preflight)
  (( CHECKS_ONLY == 1 )) && pass+=(--checks-only)
  ok=0 unreachable=0 failed=0 hosts=""
  while IFS= read -r node; do
    [[ -n "$node" ]] || continue
    hosts+="${hosts:+,}${node}"
    rc=0
    KOVO_WARM_FARM_HOST="" bash "${BASH_SOURCE[0]}" --host "$node" "${pass[@]}" </dev/null || rc=$?
    case "$rc" in
      0) ok=$((ok + 1)) ;;
      "$UNREACHABLE_EXIT") unreachable=$((unreachable + 1)) ;;
      *) failed=$((failed + 1)) ;;
    esac
  done <<<"$NODES"
  emit "POOL hosts=${hosts} ok=${ok} unreachable=${unreachable} failed=${failed}"
  (( failed == 0 )) || exit 1
  (( unreachable == 0 )) || exit "$UNREACHABLE_EXIT"
  exit 0
fi

# `~/x` -> "$HOME"/'x' on the remote (the remote shell expands its own $HOME).
if [[ "$REMOTE_REPO" == "~/"* ]]; then
  REMOTE_CD="\"\$HOME\"/'${REMOTE_REPO#\~/}'"
else
  REMOTE_CD="'${REMOTE_REPO}'"
fi
# Every remote command that touches the checkout enters it through REMOTE_ENTER = the shared primitive
# (scripts/lib/remote-checkout-enter.sh, shipped verbatim + called): cd (rc 3), refuse a dir that is or contains the
# node $HOME (rc 6), pin git discovery to the checkout and require it to be its own repo root (rc 4 / 7), so a non-repo
# dir under a stray enclosing repo (e.g. $HOME/.git) fails closed. The refusal reason is a `checkout_enter=` stderr line.
ENTER_LIB="${SCRIPT_DIR}/lib/remote-checkout-enter.sh"
[[ -r "$ENTER_LIB" ]] || { emit "FAILED host=${HOST} reason=checkout-primitive-missing path=${ENTER_LIB}"; exit 1; }
REMOTE_ENTER="$(cat "$ENTER_LIB")"$'\n'"kovo_checkout_enter ${REMOTE_CD} || exit \$?"

# Local scratch (bundle, captured stderr) off /tmp; removed on exit.
TMP_ROOT="${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}"
mkdir -p "$TMP_ROOT"
WORK="$(mktemp -d "${TMP_ROOT%/}/sync-warm-farm.XXXXXX")"
trap 'rm -rf -- "$WORK"' EXIT

# shellcheck disable=SC2016 # $HOME / $PATH expand on the REMOTE host
REMOTE_PATH_PREFIX='$HOME/.local/bin:$HOME/.local/share/mise/shims'
remote() {
  "$SSH_BIN" -o BatchMode=yes -o ConnectTimeout="$CONNECT_TIMEOUT" -- "$HOST" \
    "PATH=\"${REMOTE_PATH_PREFIX}:\$PATH\"; export PATH; $1"
}
# Last line of a captured stderr file, reduced to a status-line-safe token.
err_tail() { tail -n1 "$1" 2>/dev/null | tr -d '\n' | tr -c 'A-Za-z0-9._:/=,-' '_' | cut -c1-160; }

# Post-sync node checks (--browser-parity / --preflight); exits non-zero on the first failing check.
browser_parity() {
  local hs_dir local_dir local_arch node_arch node_root probe probe_cmd rc=0 source via
  hs_dir="$(node "${SCRIPT_DIR}/preflight-node-capabilities.ts" --print-headless-shell-dir 2>"${WORK}/hs.err")" || rc=$?
  if (( rc != 0 )) || [[ ! "$hs_dir" =~ ^chromium_headless_shell-[A-Za-z0-9._-]+$ ]]; then
    cat "${WORK}/hs.err" >&2
    emit "BROWSER_MISSING host=${HOST} reason=local-revision-unresolved rc=${rc} stderr=$(err_tail "${WORK}/hs.err")"
    exit 1
  fi
  # Node side: arch + browsers root (its PLAYWRIGHT_BROWSERS_PATH, else ~/.cache/ms-playwright); exit 0 when present.
  # shellcheck disable=SC2016 # $HOME / $r / $f expand on the REMOTE host
  probe_cmd='r="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}"; echo "arch=$(uname -m)"; echo "root=$r"; '\
'mkdir -p "$r" && for f in "$r/'"${hs_dir}"'"/*/chrome-headless-shell; do [ -x "$f" ] && exit 0; done; exit 4'
  rc=0; probe="$(remote "$probe_cmd" </dev/null 2>/dev/null)" || rc=$?
  if (( rc == 255 )); then
    emit "UNREACHABLE host=${HOST} reason=ssh-exit-255-during-browser-parity"
    exit "$UNREACHABLE_EXIT"
  fi
  if (( rc == 0 )); then emit "BROWSER_OK host=${HOST} dir=${hs_dir}"; return 0; fi
  node_arch="$(printf '%s\n' "$probe" | sed -n 's/^arch=//p' | head -n1)"
  node_root="$(printf '%s\n' "$probe" | sed -n 's/^root=//p' | head -n1)"
  if (( rc != 4 )) || [[ ! "$node_root" =~ ^/[A-Za-z0-9._/+-]+$ || "$node_root" == *..* ]]; then
    emit "BROWSER_MISSING host=${HOST} dir=${hs_dir} reason=node-probe-failed rc=${rc}"
    exit 1
  fi
  local_dir="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}"
  local_dir="${local_dir%/}/${hs_dir}"
  local_arch="$(uname -m)"
  if [[ ! -d "$local_dir" ]]; then via=absent-locally
  elif [[ "$node_arch" != "$local_arch" ]]; then via="arch-mismatch:${local_arch}:${node_arch//[^A-Za-z0-9_]/_}"
  else via=""
  fi
  rc=0
  if [[ -z "$via" ]]; then
    source=local-ms-playwright
    rsync -a --delete -e "$SSH_BIN -o BatchMode=yes -o ConnectTimeout=$CONNECT_TIMEOUT" \
      "$local_dir" "${HOST}:${node_root}/" </dev/null >/dev/null 2>"${WORK}/rsync.err" || rc=$?
    if (( rc != 0 )); then
      emit "BROWSER_MISSING host=${HOST} dir=${hs_dir} reason=rsync-failed rc=${rc} stderr=$(err_tail "${WORK}/rsync.err")"
      exit 1
    fi
  else
    # The coordinator cannot ship a runnable copy: install natively from the node's pinned checkout (no registry
    # fallback: --no-install refuses to fetch an unpinned playwright package).
    source=node-playwright-install
    remote "${REMOTE_ENTER}; npx --no-install playwright install chromium-headless-shell" \
      </dev/null >/dev/null 2>"${WORK}/install.err" || rc=$?
    if (( rc == 255 )); then
      emit "UNREACHABLE host=${HOST} reason=ssh-exit-255-during-browser-install"
      exit "$UNREACHABLE_EXIT"
    fi
    if (( rc != 0 )); then
      emit "BROWSER_MISSING host=${HOST} dir=${hs_dir} reason=node-install-failed via=${via} rc=${rc}" \
        "stderr=$(err_tail "${WORK}/install.err")"
      exit 1
    fi
  fi
  rc=0; remote "$probe_cmd" </dev/null >/dev/null 2>&1 || rc=$?
  if (( rc != 0 )); then emit "BROWSER_MISSING host=${HOST} dir=${hs_dir} reason=absent-after-${source} rc=${rc}"; exit 1; fi
  emit "BROWSER_SYNCED host=${HOST} dir=${hs_dir} source=${source}${via:+ via=${via}}"
}

node_preflight() {
  local out rc=0 codes
  out="$(remote "${REMOTE_ENTER}; node scripts/preflight-node-capabilities.ts --json" </dev/null 2>/dev/null)" || rc=$?
  if (( rc == 255 )); then
    emit "UNREACHABLE host=${HOST} reason=ssh-exit-255-during-preflight"
    exit "$UNREACHABLE_EXIT"
  fi
  if (( rc == 0 )) && [[ "$out" == *'"ok":true'* ]]; then emit "PREFLIGHT_OK host=${HOST}"; return 0; fi
  # The report's `codes` array (failed check codes); exit status alone is authoritative for pass/fail.
  codes="$(printf '%s' "$out" | grep -o '"codes":\[[^]]*\]' | tail -n1 | sed 's/^"codes"://' | tr -d '"[]' || true)"
  codes="$(printf '%s' "${codes:-no-report}" | tr -c 'A-Za-z0-9_,-' '_' | cut -c1-160)"
  emit "PREFLIGHT_FAILED host=${HOST} rc=${rc} codes=${codes}"
  exit 1
}

# One-container runtime smoke on the node, recorded (pass OR fail) in the coordinator's placement ledger.
# The smoke CLI resolves `ssh` through PATH: link it to this script's transport (KOVO_SSH_BIN) so ONE ssh path serves
# every node command.
runtime_smoke() {
  local out rc=0 verdict reason ssh_path
  ssh_path="$(command -v "$SSH_BIN" || true)"
  if [[ -z "$ssh_path" ]]; then emit "RUNTIME_SMOKE_FAILED host=${HOST} rc=127 reason=ssh-bin-missing"; exit 1; fi
  mkdir -p "${WORK}/smoke-bin" && ln -sf "$ssh_path" "${WORK}/smoke-bin/ssh"
  out="$(PATH="${WORK}/smoke-bin:${PATH}" node "${SCRIPT_DIR}/kovo-runtime-smoke.mts" --host "$HOST" \
    --remote-repo "$REMOTE_REPO" --record --json </dev/null 2>"${WORK}/smoke.err")" || rc=$?
  verdict="$(printf '%s\n' "$out" | tail -n1)"
  if (( rc == 0 )) && [[ "$verdict" == *'"ok":true'* ]]; then
    emit "RUNTIME_SMOKE_OK host=${HOST} $(printf '%s' "$verdict" | grep -o '"runtime":"[a-z]*"' | tr -d '"' | tr ':' '=')"
    return 0
  fi
  reason="$(printf '%s' "$verdict" | grep -o '"reason":"[^"]*"' | sed 's/^"reason":"//; s/"$//' || true)"
  [[ -n "$reason" ]] || reason="$(tail -n1 "${WORK}/smoke.err" 2>/dev/null || true)"
  reason="$(printf '%s' "${reason:-no-verdict}" | tr -c 'A-Za-z0-9._:/=,-' '_' | cut -c1-160)"
  emit "RUNTIME_SMOKE_FAILED host=${HOST} rc=${rc} reason=${reason}"
  exit 1
}

post_sync_checks() {
  (( BROWSER_PARITY == 1 )) && browser_parity
  # The runtime smoke runs first: PREFLIGHT_OK stays the terminal success line pool-join gates on.
  (( PREFLIGHT == 1 )) && runtime_smoke && node_preflight
  return 0
}

if (( CHECKS_ONLY == 1 )); then
  post_sync_checks
  exit 0
fi

# 1. Remote state: "<head-sha|-> <bare:true|false>".
probe_rc=0
probe_sh="${REMOTE_ENTER}; printf '%s %s\n' \"\$(git rev-parse --verify --quiet 'HEAD^{commit}' || echo -)\" "\
"\"\$(git rev-parse --is-bare-repository)\""
probe="$(remote "$probe_sh" </dev/null 2>"${WORK}/probe.err")" || probe_rc=$?
if (( probe_rc == 255 )); then
  emit "UNREACHABLE host=${HOST} reason=ssh-exit-255"
  exit "$UNREACHABLE_EXIT"
fi
read -r REMOTE_SHA REMOTE_BARE <<<"${probe:-}" || true
# A checkout the primitive refused (missing, contains $HOME, not its own repo root): its typed reason, never a fallback.
refused="$(sed -n 's/^checkout_enter=\([a-z-]*\) .*/\1/p' "${WORK}/probe.err" | tail -n1)"
if (( probe_rc != 0 )) && [[ -n "$refused" ]]; then
  emit "FAILED host=${HOST} reason=${refused} rc=${probe_rc} repo=${REMOTE_REPO}"
  exit 1
fi
if (( probe_rc != 0 )) || [[ ! "${REMOTE_SHA:-}" =~ ^([0-9a-f]{40}|[0-9a-f]{64}|-)$ ]]; then
  emit "FAILED host=${HOST} reason=remote-probe-failed rc=${probe_rc} repo=${REMOTE_REPO}"
  exit 1
fi

if [[ "$REMOTE_SHA" == "$LOCAL_SHA" ]]; then
  emit "ALREADY_SYNCED host=${HOST} ref=${REF} sha=${LOCAL_SHA:0:12} bytes=0"
  post_sync_checks
  exit 0
fi

# 2. Plan.
MODE="full"
if [[ "$REMOTE_SHA" != "-" ]] && git cat-file -e "${REMOTE_SHA}^{commit}" 2>/dev/null; then
  if git merge-base --is-ancestor "$REMOTE_SHA" "$LOCAL_SHA"; then
    MODE="incremental"
  elif git merge-base --is-ancestor "$LOCAL_SHA" "$REMOTE_SHA"; then
    emit "REMOTE_AHEAD host=${HOST} ref=${REF} local=${LOCAL_SHA:0:12} remote=${REMOTE_SHA:0:12} (never rewinds)"
    exit 1
  elif (( FORCE == 0 )); then
    emit "NON_FAST_FORWARD host=${HOST} ref=${REF} local=${LOCAL_SHA:0:12} remote=${REMOTE_SHA:0:12} reason=non_fast_forward (diverged; pass --force to overwrite)"
    exit 1
  fi
fi
REMOTE_SHORT="$([[ "$REMOTE_SHA" == "-" ]] && echo none || echo "${REMOTE_SHA:0:12}")"
if (( DRY_RUN == 1 )); then
  if [[ "$MODE" == "incremental" ]]; then
    range="${REMOTE_SHA:0:12}..${REF}"
    commits="$(git rev-list --count "${REMOTE_SHA}..${LOCAL_SHA}")"
  else
    range="${REF}"
    commits="$(git rev-list --count "$LOCAL_SHA")"
  fi
  emit "PLAN host=${HOST} ref=${REF} mode=${MODE} remote=${REMOTE_SHORT} local=${LOCAL_SHA:0:12} range=${range} commits=${commits} repo=${REMOTE_REPO} (dry-run: nothing sent)"
  exit 0
fi

# 3. Bundle locally (scratch off /tmp), stream over ssh stdin, verify + fetch + CAS reset remotely.
BUNDLE="${WORK}/sync.bundle"
BUNDLE_ARGS=("$REF_FULL")
[[ "$MODE" == "incremental" ]] && BUNDLE_ARGS=("^${REMOTE_SHA}" "$REF_FULL")
if ! git bundle create "$BUNDLE" "${BUNDLE_ARGS[@]}" >/dev/null 2>&1; then
  emit "FAILED host=${HOST} ref=${REF} mode=${MODE} reason=local-bundle-create-failed"
  exit 1
fi
BYTES="$(wc -c <"$BUNDLE" | tr -d ' ')"

OLD="$([[ "$REMOTE_SHA" == "-" ]] && echo "" || echo "$REMOTE_SHA")"
SYNC_REF="refs/kovo-warm-sync/${REF}"
# Fast-forward-only guard (runs remotely, after the fetch so unknown-locally remote heads are checkable):
# remote HEAD must be unborn or an ancestor of the bundle tip, else exit 5 with zero reset.
FF_GUARD=''
if (( FORCE == 0 )); then
  FF_GUARD='[ -z "$cur" ] || git merge-base --is-ancestor "$cur" '"'${LOCAL_SHA}'"' || '\
'{ git update-ref -d '"'${SYNC_REF}'"' || true; echo non_fast_forward >&2; exit 5; }; '
fi
# Mirror of an already-gated ref: bundles carry no refs/notes/merge-gate, so skip repo hooks (a node checkout with
# core.hooksPath=.githooks would have main-guard refuse the main update) on the ref move only.
if [[ "$REMOTE_BARE" == "true" ]]; then
  APPLY="git -c core.hooksPath=/dev/null update-ref HEAD '${LOCAL_SHA}'${OLD:+ '${OLD}'}"
else
  APPLY="git -c core.hooksPath=/dev/null reset -q --hard '${LOCAL_SHA}'"
fi
# shellcheck disable=SC2016 # $vars below expand on the REMOTE host
REMOTE_SCRIPT='set -e; '"${REMOTE_ENTER}"'; b="$(git rev-parse --absolute-git-dir)/kovo-warm-sync.$$.bundle"; '\
'trap '"'"'rm -f "$b"'"'"' EXIT; cat >"$b"; git bundle verify -q "$b" >/dev/null 2>&1; '\
'git fetch -q --no-tags --force "$b" '"'${REF_FULL}:${SYNC_REF}'"'; '\
'cur="$(git rev-parse --verify --quiet "HEAD^{commit}" || true)"; '\
'[ "$cur" = '"'${OLD}'"' ] || { echo "remote_moved:$cur" >&2; exit 3; }; '\
'[ "$(git rev-parse '"'${SYNC_REF}'"')" = '"'${LOCAL_SHA}'"' ] || { echo bundle_tip_mismatch >&2; exit 4; }; '\
"${FF_GUARD}${APPLY}"

apply_rc=0
remote "$REMOTE_SCRIPT" <"$BUNDLE" >/dev/null 2>"${WORK}/remote.err" || apply_rc=$?
if (( apply_rc == 255 )); then
  emit "UNREACHABLE host=${HOST} reason=ssh-exit-255-during-apply mode=${MODE}"
  exit "$UNREACHABLE_EXIT"
fi
if (( apply_rc == 5 )); then
  emit "NON_FAST_FORWARD host=${HOST} ref=${REF} mode=${MODE} remote=${REMOTE_SHORT} local=${LOCAL_SHA:0:12} reason=non_fast_forward (unrelated remote history; pass --force to overwrite)"
  exit 1
fi
if (( apply_rc != 0 )); then
  reason="$(err_tail "${WORK}/remote.err")"
  emit "FAILED host=${HOST} ref=${REF} mode=${MODE} rc=${apply_rc} reason=${reason:-remote-apply-failed}"
  exit 1
fi
emit "SYNCED host=${HOST} ref=${REF} mode=${MODE} ${REMOTE_SHORT}..${LOCAL_SHA:0:12} bytes=${BYTES}"
post_sync_checks
