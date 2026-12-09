#!/usr/bin/env bash
# pool-join: declarative, idempotent enrollment of a fresh Tailscale Linux worker box into the compute pool.
#
# Usage:
#   bash scripts/pool-join.sh <ssh-target> [--name <node-name>] [--pool-config <path>] [--foundry-dir <path>]
#                             [--targets <csv>] [--ref <guardian-ref>] [--foundry-ref <foundry-ref>]
#                             [--repo-dir <guardian-checkout>] [--register-only] [--dry-run]
#
#   <ssh-target>   passwordless SSH alias of the box (Tailscale MagicDNS name / ~/.ssh/config Host). It is also
#                  the pool entry's `host`, so it must satisfy the scheduler's node-name charset (no user@).
#   --name         pool node name (default: <ssh-target>; `local` is reserved for this host).
#   --pool-config  pool registry to upsert (default: ${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json, the file
#                  scripts/pool-scheduler.mjs reads). A missing registry is seeded from the scheduler's DEFAULT_POOL
#                  so enrolling a node never drops the nodes the pool already uses implicitly.
#   --foundry-dir  local foundry checkout (default: <repo>/foundry, else ~/guardian-lab/foundry).
#   --targets      warm-farm apps to bring up on the node (`foundry/scripts/warm-oss-farm.sh up --targets <csv>`).
#   --ref          guardian ref to sync (default: main); --foundry-ref: foundry ref to sync (default: main).
#   --repo-dir     local guardian checkout to sync from (default: the checkout holding this script).
#   --register-only  only step 4 (pool registration); no SSH at all.
#   --dry-run      print the ordered step plan + the generated pool entry; no SSH, no local writes.
#
# Steps (each re-runnable; a converged node is a no-op):
#   1. preflight  ONE BatchMode SSH probe: CPUs, RAM, `docker info`, node (>= package.json engines), git, codex, and the
#                 filesystem type + reflink CoW support of the remote $HOME (CoW + codex are advisory: WARN, not fatal).
#   2. bootstrap  mkdir + chmod 700 ~/guardian-lab/{repo,foundry} and ~/guardian-data/credentials (left empty: no
#                 credential is ever copied), `git init` where absent, then a secret-free git-bundle sync of the
#                 guardian and foundry refs through scripts/sync-warm-farm.sh (committed history only,
#                 fast-forward only; no working tree, no git config, no remotes, no tokens).
#   3. deps       `npm ci` only when node_modules is missing or the package-lock.json sha256 stamp changed; build
#                 kovo-worker:v4 only when it is missing or its kovo.worker.source_hash label != the worker/ hash.
#   4. register   atomic upsert (temp file + fsync + rename, via node) of the node entry; other nodes and unknown
#                 keys are preserved, the result is validated with the scheduler's own parser before the rename.
#   5. warm-farm  optional (--targets): `bash scripts/warm-oss-farm.sh up --targets <csv>` in the remote foundry.
#   6. verify     ONE SSH readback, then a `NODE | CPUS | RAM | DOCKER | GUARDIAN | FOUNDRY | REGISTERED` summary.
#
# Local scratch: none (sync-warm-farm.sh keeps its bundle under ${KOVO_TMPDIR:-~/.cache/kovo/tmp}).
# Env:   KOVO_SSH_BIN (ssh binary; tests inject a shim), KOVO_SSH_CONNECT_TIMEOUT (default 5), KOVO_STATE_DIR.
# Output: `pool-join: <STEP|STATUS> key=value...` lines on stdout; remote build/install chatter goes to stderr.
# Exit:  0 ready / registered / dry-run plan, 1 step failure or node not ready, 2 usage, 75 SSH unreachable.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SSH_BIN="${KOVO_SSH_BIN:-ssh}"
CONNECT_TIMEOUT="${KOVO_SSH_CONNECT_TIMEOUT:-5}"
[[ "$CONNECT_TIMEOUT" =~ ^[0-9]+$ ]] || CONNECT_TIMEOUT=5
UNREACHABLE_EXIT=75
REMOTE_REPO='~/guardian-lab/repo'
REMOTE_FOUNDRY='~/guardian-lab/foundry'
NAME_RE='^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'

TARGET="" NAME="" POOL_CONFIG="" FOUNDRY_DIR="" TARGETS="" REF="main" FOUNDRY_REF="main" REPO_DIR=""
DRY_RUN=0 REGISTER_ONLY=0

usage() { sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
die_usage() {
  printf 'pool-join: %s\n\n' "$1" >&2
  usage >&2
  exit 2
}
emit() { printf 'pool-join: %s\n' "$*"; }
fail() {
  emit "FAILED $*"
  exit 1
}
need_value() { [[ $# -ge 2 && -n "$2" ]] || die_usage "$1 requires a value"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --name) need_value "$@"; NAME="$2"; shift 2 ;;
    --pool-config) need_value "$@"; POOL_CONFIG="$2"; shift 2 ;;
    --foundry-dir) need_value "$@"; FOUNDRY_DIR="$2"; shift 2 ;;
    --targets) need_value "$@"; TARGETS="$2"; shift 2 ;;
    --ref) need_value "$@"; REF="$2"; shift 2 ;;
    --foundry-ref) need_value "$@"; FOUNDRY_REF="$2"; shift 2 ;;
    --repo-dir) need_value "$@"; REPO_DIR="$2"; shift 2 ;;
    --register-only) REGISTER_ONLY=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h | --help) usage; exit 0 ;;
    -*) die_usage "unknown option: $1" ;;
    *)
      [[ -z "$TARGET" ]] || die_usage "unexpected extra argument: $1"
      TARGET="$1"
      shift
      ;;
  esac
done

[[ -n "$TARGET" ]] || die_usage "missing <ssh-target>"
[[ "$TARGET" =~ $NAME_RE ]] || die_usage "invalid <ssh-target> '${TARGET}' (SSH alias: [A-Za-z0-9._-], no user@)"
NAME="${NAME:-$TARGET}"
[[ "$NAME" =~ $NAME_RE ]] || die_usage "invalid --name '${NAME}'"
[[ "$NAME" != "local" ]] || die_usage "--name local is reserved for this host"
[[ -z "$TARGETS" || "$TARGETS" =~ ^[a-z0-9][a-z0-9._-]*(,[a-z0-9][a-z0-9._-]*)*$ ]] \
  || die_usage "invalid --targets '${TARGETS}' (comma-separated app names)"
for r in "$REF" "$FOUNDRY_REF"; do
  git check-ref-format --allow-onelevel "$r" 2>/dev/null || [[ "$r" == "HEAD" ]] || die_usage "invalid ref '${r}'"
done
if [[ -z "$POOL_CONFIG" ]]; then
  POOL_CONFIG="${KOVO_STATE_DIR:-${HOME}/.config/kovo}/compute-pool.json"
fi
if [[ -z "$REPO_DIR" ]]; then
  REPO_DIR="$(git -C "$SCRIPT_DIR/.." rev-parse --show-toplevel 2>/dev/null || (cd "$SCRIPT_DIR/.." && pwd))"
fi
if [[ -z "$FOUNDRY_DIR" ]]; then
  if [[ -d "$REPO_DIR/foundry/scripts" ]]; then FOUNDRY_DIR="$REPO_DIR/foundry"; else FOUNDRY_DIR="$HOME/guardian-lab/foundry"; fi
fi

# ---------------------------------------------------------------------------------------------------------------
# Step 4 helper: pool registry upsert (plan = read-only, write = atomic temp file + fsync + rename).
# ---------------------------------------------------------------------------------------------------------------
# shellcheck disable=SC2016 # JavaScript source, not shell
REGISTER_JS='
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, statSync, writeSync } from "node:fs"
import { dirname } from "node:path"
import { pathToFileURL } from "node:url"
const [mode, path, name, host, repoDir, schedulerPath] = process.argv.slice(1)
const { DEFAULT_POOL, loadPoolConfig } = await import(pathToFileURL(schedulerPath).href)
const die = (msg) => { process.stderr.write(`pool-join: FAILED step=register reason=${msg}\n`); process.exit(1) }
let text = null
try { text = readFileSync(path, "utf8") } catch (err) { if (err?.code !== "ENOENT") die(`unreadable ${err?.code ?? err}`) }
let doc
let seeded = false
let converted = false
const t = (text ?? "").trim()
if (!t) {
  doc = { nodes: DEFAULT_POOL.map(({ local, ...n }) => ({ ...n })) }
  seeded = true
} else if (t.startsWith("[") || t.startsWith("{")) {
  try { doc = JSON.parse(t) } catch { die("existing registry is not valid JSON; refusing to rewrite it") }
} else {
  doc = { nodes: t.split(/[\s,]+/).filter(Boolean) }
  converted = true
}
const list = Array.isArray(doc) ? doc : doc?.nodes
if (!Array.isArray(list)) die("existing registry is neither a JSON array nor {\"nodes\": [...]}; refusing to rewrite it")
const nameOf = (e) => (typeof e === "string" ? e.trim() : e?.name)
const idx = list.findIndex((e) => nameOf(e) === name)
const prev = idx < 0 ? undefined : list[idx]
const base = prev === undefined ? { name } : typeof prev === "string" ? { name } : { ...prev }
const reenabled = base.disabled === true
delete base.disabled
const entry = { ...base, host, interactive: typeof base.interactive === "boolean" ? base.interactive : false, repoDir }
let status = "added"
if (idx >= 0) {
  status = JSON.stringify(prev) === JSON.stringify(entry) ? "unchanged" : "updated"
  list[idx] = entry
} else {
  list.push(entry)
}
const out = `${JSON.stringify(doc, null, 2)}\n`
try { loadPoolConfig({ env: {}, exists: () => true, readFile: () => out }) } catch (err) { die(`merged registry fails scheduler validation (${err?.message ?? err})`) }
const writes = mode === "write" && (status !== "unchanged" || seeded || converted)
if (writes) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const fileMode = text === null ? 0o600 : statSync(path).mode & 0o777
  const tmp = `${path}.pool-join.${process.pid}.tmp`
  try {
    const fd = openSync(tmp, "wx", fileMode)
    try { writeSync(fd, out); fsyncSync(fd) } finally { closeSync(fd) }
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    die(`atomic write failed (${err?.code ?? err})`)
  }
}
const enabled = list.filter((e) => !(e && typeof e === "object" && e.disabled === true)).length
process.stdout.write(`${JSON.stringify({ status, seeded, converted, reenabled, written: writes, nodes: enabled, entry })}\n`)
'

REG_JSON=""
register() { # $1 = plan|write
  REG_JSON="$(node --input-type=module -e "$REGISTER_JS" "$1" "$POOL_CONFIG" "$NAME" "$TARGET" "$REMOTE_REPO" \
    "$SCRIPT_DIR/pool-scheduler.mjs")" || exit 1
  local fields
  fields="$(node -e 'const r = JSON.parse(process.argv[1]); console.log(`${r.status} ${r.nodes} ${r.seeded} ${r.written}`)' "$REG_JSON")"
  read -r REG_STATUS REG_NODES REG_SEEDED REG_WRITTEN <<<"$fields"
}

shadow_warning() {
  if [[ -n "${KOVO_COMPUTE_POOL:-}" ]]; then
    emit "WARN KOVO_COMPUTE_POOL is set in this shell; it takes precedence over ${POOL_CONFIG} for the scheduler"
  fi
}

if ((REGISTER_ONLY == 1)); then
  register "$([[ $DRY_RUN == 1 ]] && echo plan || echo write)"
  emit "REGISTER status=${REG_STATUS} node=${NAME} host=${TARGET} nodes=${REG_NODES} seeded=${REG_SEEDED} written=${REG_WRITTEN} pool-config=${POOL_CONFIG}"
  emit "ENTRY ${REG_JSON}"
  shadow_warning
  exit 0
fi

# ---------------------------------------------------------------------------------------------------------------
# Local resolution (no SSH).
# ---------------------------------------------------------------------------------------------------------------
resolve_sha() { git -C "$1" rev-parse --verify --quiet "${2}^{commit}" 2>/dev/null || true; }
GUARDIAN_SHA="$(resolve_sha "$REPO_DIR" "$REF")"
FOUNDRY_SHA=""
[[ -d "$FOUNDRY_DIR" ]] && FOUNDRY_SHA="$(resolve_sha "$FOUNDRY_DIR" "$FOUNDRY_REF")"
NODE_MIN="$(node -e 'const e = require(process.argv[1]).engines?.node ?? ""; const m = /(\d+\.\d+\.\d+)/.exec(e); console.log(m ? m[1] : "0.0.0")' \
  "$REPO_DIR/package.json" 2>/dev/null || echo 0.0.0)"
WARM_STEP="skipped (no --targets)"
[[ -n "$TARGETS" ]] && WARM_STEP="cd ${REMOTE_FOUNDRY} && bash scripts/warm-oss-farm.sh up --targets ${TARGETS}"

print_plan() {
  emit "PLAN node=${NAME} host=${TARGET} pool-config=${POOL_CONFIG}"
  emit "  1. preflight  ssh -o BatchMode=yes ${TARGET}: cpus, ram, docker info, node>=${NODE_MIN}, git, btrfs/reflink CoW + codex (advisory)"
  emit "  2. bootstrap  mkdir+chmod 700 ~/guardian-lab/{repo,foundry} ~/guardian-data/credentials; git init where absent;" \
    "git-bundle sync guardian ${REF}@${GUARDIAN_SHA:0:12} -> ${REMOTE_REPO}, foundry ${FOUNDRY_REF}@${FOUNDRY_SHA:0:12} -> ${REMOTE_FOUNDRY}" \
    "(scripts/sync-warm-farm.sh, committed history only)"
  emit "  3. deps       npm ci iff node_modules missing or package-lock.json sha256 changed;" \
    "build kovo-worker:v4 iff missing or kovo.worker.source_hash != worker/ hash"
  emit "  4. register   atomic temp-file+rename upsert of node ${NAME} into ${POOL_CONFIG}"
  emit "  5. warm-farm  ${WARM_STEP}"
  emit "  6. verify     readback -> NODE | CPUS | RAM | DOCKER | GUARDIAN | FOUNDRY | REGISTERED"
}

if ((DRY_RUN == 1)); then
  print_plan
  [[ -n "$GUARDIAN_SHA" ]] || emit "WARN guardian ref '${REF}' does not resolve in ${REPO_DIR}; a live run fails at step 2"
  [[ -n "$FOUNDRY_SHA" ]] || emit "WARN foundry ref '${FOUNDRY_REF}' does not resolve in ${FOUNDRY_DIR}; a live run fails at step 2"
  register plan
  emit "ENTRY ${REG_JSON}"
  shadow_warning
  emit "DRY_RUN no ssh, no local writes"
  exit 0
fi

[[ -n "$GUARDIAN_SHA" ]] || fail "step=local reason=guardian-ref-unresolved ref=${REF} repo=${REPO_DIR}"
[[ -n "$FOUNDRY_SHA" ]] || fail "step=local reason=foundry-ref-unresolved ref=${FOUNDRY_REF} foundry=${FOUNDRY_DIR}"
print_plan

# ---------------------------------------------------------------------------------------------------------------
# Remote execution: each step is ONE BatchMode SSH call running `bash -c '<script>'` (independent of the login shell).
# ---------------------------------------------------------------------------------------------------------------
squote() { printf "'%s'" "${1//\'/\'\\\'\'}"; }
REMOTE_OUT=""
remote_step() { # $1 = step label, $2 = bash script; stdout captured into REMOTE_OUT, stderr passed through
  local rc=0
  REMOTE_OUT="$("$SSH_BIN" -o BatchMode=yes -o ConnectTimeout="$CONNECT_TIMEOUT" -- "$TARGET" "bash -c $(squote "$2")" </dev/null)" || rc=$?
  if ((rc == 255)); then
    emit "UNREACHABLE node=${NAME} host=${TARGET} step=$1 reason=ssh-exit-255"
    exit "$UNREACHABLE_EXIT"
  fi
  ((rc == 0)) || fail "node=${NAME} step=$1 rc=${rc}"
}
kv() { # $1 = key; reads REMOTE_OUT `key=value` lines
  local line
  while IFS= read -r line; do
    [[ "$line" == "$1="* ]] && { printf '%s' "${line#*=}"; return 0; }
  done <<<"$REMOTE_OUT"
  return 0
}

# 1. preflight
PREFLIGHT_SH=': pool-join:preflight
printf "cpus=%s\n" "$(nproc 2>/dev/null || echo 0)"
printf "ram_kb=%s\n" "$(awk "/^MemTotal:/{print \$2}" /proc/meminfo 2>/dev/null || echo 0)"
if docker info >/dev/null 2>&1; then echo docker=ok; else echo docker=down; fi
printf "node=%s\n" "$(node --version 2>/dev/null || echo none)"
printf "git=%s\n" "$(git --version 2>/dev/null | awk "{print \$3}")"
printf "fstype=%s\n" "$(stat -f -c %T "$HOME" 2>/dev/null || echo unknown)"
d="$HOME/.cache/kovo/tmp"; mkdir -p "$d"; f="$(mktemp "$d/pool-join-cow.XXXXXX")"; printf x >"$f"
if cp --reflink=always "$f" "$f.cow" 2>/dev/null; then echo cow=reflink; else echo cow=none; fi
rm -f "$f" "$f.cow"
m="$HOME/.local/share/mise"
if (PATH="$HOME/.local/bin:$m/shims:$PATH"; command -v codex || [ -x "$m/command-wrappers/bin/codex" ]) >/dev/null 2>&1
then echo codex=ok; else echo codex=missing; fi'
remote_step preflight "$PREFLIGHT_SH"
CPUS="$(kv cpus)" RAM_KB="$(kv ram_kb)" DOCKER="$(kv docker)" NODE_V="$(kv node)" GIT_V="$(kv git)"
FSTYPE="$(kv fstype)" COW="$(kv cow)" CODEX="$(kv codex)"
[[ "$CPUS" =~ ^[0-9]+$ ]] || CPUS=0
[[ "$RAM_KB" =~ ^[0-9]+$ ]] || RAM_KB=0
problems=()
[[ "$DOCKER" == "ok" ]] || problems+=("docker-unreachable(add the ssh user to the docker group)")
[[ -n "$GIT_V" ]] || problems+=("git-missing")
if [[ "$NODE_V" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  lowest="$(printf '%s\n%s\n' "${BASH_REMATCH[1]}" "$NODE_MIN" | sort -V | head -n1)"
  [[ "$lowest" == "$NODE_MIN" ]] || problems+=("node-${NODE_V}-below-engines-${NODE_MIN}")
else
  problems+=("node-missing")
fi
emit "PREFLIGHT node=${NAME} cpus=${CPUS} ram_gb=$((RAM_KB / 1048576)) docker=${DOCKER:-unknown} node=${NODE_V:-none}" \
  "git=${GIT_V:-none} fstype=${FSTYPE:-unknown} cow=${COW:-none} codex=${CODEX:-missing}"
[[ "$CODEX" == "ok" ]] || emit "WARN node=${NAME} codex CLI not found (PATH, mise shims/wrapper); codex jobs never place here"
[[ "$COW" == "reflink" ]] || emit "WARN node=${NAME} no reflink CoW on remote \$HOME (fstype=${FSTYPE:-unknown}); warm-farm clones fall back to full copies"
((${#problems[@]} == 0)) || fail "node=${NAME} step=preflight reason=$(IFS=,; echo "${problems[*]}")"

# 2. bootstrap: directories (700), git init, then secret-free bundle sync through sync-warm-farm.sh.
BOOTSTRAP_SH=': pool-join:bootstrap
set -e; umask 077
for d in "$HOME/guardian-lab" "$HOME/guardian-lab/repo" "$HOME/guardian-lab/foundry" "$HOME/guardian-data" "$HOME/guardian-data/credentials"; do
  mkdir -p "$d"; chmod 700 "$d"
done
for r in repo foundry; do
  if git -C "$HOME/guardian-lab/$r" rev-parse --git-dir >/dev/null 2>&1; then echo "$r=existing"; else git -C "$HOME/guardian-lab/$r" init -q; echo "$r=initialized"; fi
done'
remote_step bootstrap "$BOOTSTRAP_SH"
emit "BOOTSTRAP node=${NAME} repo=$(kv repo) foundry=$(kv foundry) dirs=700"

sync_repo() { # $1 = label, $2 = local checkout, $3 = remote dir, $4 = ref
  local out rc=0 status
  out="$(cd "$2" && KOVO_SSH_BIN="$SSH_BIN" KOVO_SSH_CONNECT_TIMEOUT="$CONNECT_TIMEOUT" KOVO_WARM_FARM_HOST="" \
    bash "$SCRIPT_DIR/sync-warm-farm.sh" --host "$TARGET" --remote-repo "$3" --ref "$4" </dev/null)" || rc=$?
  status="$(sed -n 's/^sync-warm-farm: \([A-Z_]*\).*/\1/p' <<<"$out" | tail -n1)"
  emit "SYNC ${1} node=${NAME} status=${status:-none} rc=${rc}"
  case "$status" in
    SYNCED | ALREADY_SYNCED) return 0 ;;
    REMOTE_AHEAD)
      emit "WARN node=${NAME} ${1} checkout is ahead of local ${4}; left untouched"
      return 0
      ;;
    UNREACHABLE)
      emit "UNREACHABLE node=${NAME} host=${TARGET} step=sync-${1}"
      exit "$UNREACHABLE_EXIT"
      ;;
    *)
      [[ -z "$out" ]] || printf '%s\n' "$out" | tail -n1 >&2
      fail "node=${NAME} step=sync-${1} status=${status:-none} rc=${rc}"
      ;;
  esac
}
sync_repo guardian "$REPO_DIR" "$REMOTE_REPO" "$REF"
sync_repo foundry "$FOUNDRY_DIR" "$REMOTE_FOUNDRY" "$FOUNDRY_REF"

# 3. deps: npm ci on lockfile change, worker image on worker/ source-hash change.
DEPS_SH=': pool-join:deps
set -e; cd "$HOME/guardian-lab/repo"
h="$(sha256sum package-lock.json | cut -d" " -f1)"
stamp=node_modules/.kovo-pool-join-lock.sha256
if [ -d node_modules ] && [ "$(cat "$stamp" 2>/dev/null)" = "$h" ]; then echo npm=skip
else
  if command -v sandbox-dev >/dev/null 2>&1; then sandbox-dev npm ci --no-audit --no-fund >&2
  else npm ci --ignore-scripts --no-audit --no-fund >&2; fi
  printf "%s\n" "$h" >"$stamp"; echo npm=installed
fi
want="$(bash scripts/worker-source-hash.sh --print-hash)"
have="$(docker image inspect -f "{{ index .Config.Labels \"kovo.worker.source_hash\" }}" kovo-worker:v4 2>/dev/null || true)"
if [ "$have" = "$want" ]; then echo image=fresh; else bash scripts/worker-source-hash.sh --tag kovo-worker:v4 --tag kovo-worker:local >&2; echo image=built; fi
echo "worker_hash=$want"'
remote_step deps "$DEPS_SH"
WORKER_HASH="$(kv worker_hash)"
emit "DEPS node=${NAME} npm=$(kv npm) image=$(kv image) worker_hash=${WORKER_HASH:0:12}"

# 4. register
register write
emit "REGISTER status=${REG_STATUS} node=${NAME} host=${TARGET} nodes=${REG_NODES} seeded=${REG_SEEDED} written=${REG_WRITTEN} pool-config=${POOL_CONFIG}"
emit "ENTRY ${REG_JSON}"
shadow_warning

# 5. warm-farm (optional)
if [[ -n "$TARGETS" ]]; then
  remote_step warm-farm ": pool-join:warm-farm
set -e; cd \"\$HOME/guardian-lab/foundry\"; bash scripts/warm-oss-farm.sh up --targets ${TARGETS} >&2; echo warm=up"
  emit "WARM_FARM node=${NAME} targets=${TARGETS} status=$(kv warm)"
fi

# 6. verify
VERIFY_SH=': pool-join:verify
printf "guardian=%s\n" "$(git -C "$HOME/guardian-lab/repo" rev-parse --verify --quiet "HEAD^{commit}" || echo none)"
printf "foundry=%s\n" "$(git -C "$HOME/guardian-lab/foundry" rev-parse --verify --quiet "HEAD^{commit}" || echo none)"
if docker info >/dev/null 2>&1; then echo docker=ok; else echo docker=down; fi
printf "image=%s\n" "$(docker image inspect -f "{{ index .Config.Labels \"kovo.worker.source_hash\" }}" kovo-worker:v4 2>/dev/null || echo none)"
printf "creds_mode=%s\n" "$(stat -c %a "$HOME/guardian-data/credentials" 2>/dev/null || echo none)"'
remote_step verify "$VERIFY_SH"
V_GUARDIAN="$(kv guardian)" V_FOUNDRY="$(kv foundry)" V_DOCKER="$(kv docker)" V_IMAGE="$(kv image)" V_CREDS="$(kv creds_mode)"

not_ready=()
[[ "$V_DOCKER" == "ok" ]] || not_ready+=("docker")
[[ -n "$V_GUARDIAN" && "$V_GUARDIAN" != "none" ]] || not_ready+=("guardian-checkout")
[[ -n "$V_FOUNDRY" && "$V_FOUNDRY" != "none" ]] || not_ready+=("foundry-checkout")
[[ -n "$WORKER_HASH" && "$V_IMAGE" == "$WORKER_HASH" ]] || not_ready+=("worker-image")
[[ "$V_CREDS" == "700" ]] || not_ready+=("credentials-dir-mode")

printf '%-16s %-5s %-6s %-7s %-13s %-13s %s\n' NODE CPUS RAM DOCKER GUARDIAN FOUNDRY REGISTERED
printf '%-16s %-5s %-6s %-7s %-13s %-13s %s\n' "$NAME" "$CPUS" "$((RAM_KB / 1048576))G" "${V_DOCKER:-down}" \
  "${V_GUARDIAN:0:12}" "${V_FOUNDRY:0:12}" "$REG_STATUS"
if ((${#not_ready[@]} > 0)); then
  emit "NOT_READY node=${NAME} missing=$(IFS=,; echo "${not_ready[*]}")"
  exit 1
fi
emit "READY node=${NAME} host=${TARGET} guardian=${V_GUARDIAN:0:12} foundry=${V_FOUNDRY:0:12} registered=${REG_STATUS}"
