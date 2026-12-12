#!/usr/bin/env bash
# pool-join: declarative, idempotent enrollment of a fresh Tailscale Linux worker box into the compute pool.
#
# Usage:
#   bash scripts/pool-join.sh <ssh-target> [--name <node-name>] [--pool-config <path>] [--foundry-dir <path>]
#                             [--targets <csv>] [--ref <guardian-ref>] [--foundry-ref <foundry-ref>]
#                             [--repo-dir <guardian-checkout>] [--with-creds] [--allow-ahead] [--register-only] [--dry-run]
#
#   <ssh-target>   passwordless SSH alias of the box (Tailscale MagicDNS name / ~/.ssh/config Host). It is also
#                  the pool entry's `host`, so it must satisfy the scheduler's node-name charset (no user@).
#   --name         pool node name (default: <ssh-target>; `local` is reserved for this host).
#   --pool-config  pool registry to upsert (default: ${KOVO_STATE_DIR:-~/.config/kovo}/compute-pool.json, the file
#                  scripts/pool-scheduler.mjs reads). A missing registry is seeded from the scheduler's DEFAULT_POOL
#                  so enrolling a node never drops the nodes the pool already uses implicitly.
#   --foundry-dir  local foundry checkout (default: <repo>/foundry, else $KOVO_FOUNDRY_DIR, else ~/guardian-lab/foundry,
#                  else ~/foundry when that canonical checkout is absent and ~/foundry holds a git checkout).
#   --targets      warm-farm apps to bring up on the node (`foundry/scripts/warm-oss-farm.sh up --targets <csv>`).
#   --ref          guardian ref to sync (default: main); --foundry-ref: foundry ref to sync (default: main).
#   --repo-dir     local guardian checkout to sync from (default: the checkout holding this script).
#   --with-creds   step 5: `node scripts/kovo-pool-sync.mjs --nodes <ssh-target> --with-creds --with-image` (model
#                  profiles + owner-only credential files, keys on ssh stdin only); needs --ref == --foundry-ref branch.
#   --allow-ahead  step 2 leaves a node checkout that is AHEAD of the local ref untouched (WARN) instead of failing
#                  fast with NOT_READY before the minutes-long deps step.
#   --register-only  only step 4 (pool registration); no SSH at all.
#   --dry-run      print the ordered step plan + the generated pool entry; no SSH, no local writes.
#
# Steps (each re-runnable; a converged node is a no-op). Every remote step prepends pool-scheduler REMOTE_PATH_PREFIX
# (~/.local/bin + mise shims) to PATH, the same PATH pool jobs run with.
#   1. preflight  ONE BatchMode SSH probe; fatal: CPU/RAM below the floor (the heaviest headless JOB_PROFILES job on
#                 top of the headless RESERVES), `docker info`, node (>= package.json engines), git, rsync, claude,
#                 loginctl linger, /dev/kvm read+write, qemu-system-x86_64, ~/.npmrc (ignore-scripts + min-release-age)
#                 and ~/.config/uv/uv.toml (exclude-newer). Root-only gaps (packages, docker/kvm groups, linger, kvm
#                 module) also print ONE copy-paste `ssh -t <node> 'sudo ...'` REMEDIATE line. Reflink CoW of the
#                 remote $HOME is advisory (WARN). Codex is local-only (CODEX-LOCAL-ONLY): no remote codex probe.
#   2. bootstrap  mkdir + chmod 700 the node's repo + foundry dirs (and their lab root) and <data>/credentials (left empty unless
#                 --with-creds), `git init -b <branch>` where absent (an existing checkout on another unborn/renamable
#                 branch is realigned), then a secret-free git-bundle sync of the guardian and foundry refs through
#                 scripts/sync-warm-farm.sh (committed history only, fast-forward only; no git config, no remotes,
#                 no tokens). A REMOTE_AHEAD checkout -> NOT_READY (exit 1) unless --allow-ahead.
#   3. deps       `npm ci` only when node_modules is missing or the package-lock.json sha256 stamp changed; the same
#                 for worker/node_modules (`npm ci --prefix worker`, lockfile-exact `npm run worker:install`) when
#                 worker/node_modules/just-bash is missing or the worker/package-lock.json stamp changed (stamp shared
#                 with kovo-pool-sync.mjs); build kovo-worker:v4 only when it is missing or its kovo.worker.source_hash
#                 label != the worker/ hash.
#   4. node-check `sync-warm-farm.sh --host <ssh-target> --checks-only --browser-parity --preflight` (no second sync:
#                 Playwright headless-shell parity + scripts/preflight-node-capabilities.ts in the remote checkout as
#                 step 2 left it, incl. an --allow-ahead newer checkout); any failure -> NOT_READY.
#   5. creds      optional (--with-creds): kovo-pool-sync.mjs --nodes <ssh-target> --with-creds --with-image.
#   6. register   atomic upsert (temp file + fsync + rename, via node) of the node entry; other nodes and unknown
#                 keys are preserved, the result is validated with the scheduler's own parser before the rename.
#   7. warm-farm  optional (--targets): `bash scripts/warm-oss-farm.sh up --targets <csv>` in the remote foundry.
#   8. verify     ONE SSH readback (incl. `git symbolic-ref HEAD` == refs/heads/<branch> for both checkouts), then a
#                 `NODE | CPUS | RAM | DOCKER | GUARDIAN | FOUNDRY | REGISTERED` summary.
#
# Remote dirs: the node's layout (scripts/lib/kovo-paths.sh `kovo_path`, read from --pool-config): a re-join keeps a
#   custom `layout` / `repoDir`; a fresh node gets ~/guardian-lab/{repo,foundry} and ~/guardian-data.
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
# shellcheck source=scripts/lib/kovo-paths.sh
source "$SCRIPT_DIR/lib/kovo-paths.sh"
NAME_RE='^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'

TARGET="" NAME="" POOL_CONFIG="" FOUNDRY_DIR="" TARGETS="" REF="main" FOUNDRY_REF="main" REPO_DIR=""
DRY_RUN=0 REGISTER_ONLY=0 WITH_CREDS=0 ALLOW_AHEAD=0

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
    --with-creds) WITH_CREDS=1; shift ;;
    --allow-ahead) ALLOW_AHEAD=1; shift ;;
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
for r in "$REF" "$FOUNDRY_REF"; do # same charset sync-warm-farm.sh accepts (refs are interpolated into remote scripts)
  [[ "$r" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$ ]] && { git check-ref-format --allow-onelevel "$r" 2>/dev/null || [[ "$r" == "HEAD" ]]; } \
    || die_usage "invalid ref '${r}'"
done
if [[ -z "$POOL_CONFIG" ]]; then
  POOL_CONFIG="${KOVO_STATE_DIR:-${HOME}/.config/kovo}/compute-pool.json"
fi
if [[ -z "$REPO_DIR" ]]; then
  REPO_DIR="$(git -C "$SCRIPT_DIR/.." rev-parse --show-toplevel 2>/dev/null || (cd "$SCRIPT_DIR/.." && pwd))"
fi
if [[ -z "$FOUNDRY_DIR" ]]; then
  if [[ -d "$REPO_DIR/foundry/scripts" ]]; then FOUNDRY_DIR="$REPO_DIR/foundry"; else FOUNDRY_DIR="$(kovo_path foundry)" || exit 2; fi
  # Same home-layout fallback as kovo-pool-sync.mjs localFoundryRoot: an explicit KOVO_FOUNDRY_DIR is never overridden.
  if [[ -z "${KOVO_FOUNDRY_DIR:-}" && ! -d "$FOUNDRY_DIR" && -e "$HOME/foundry/.git" ]]; then FOUNDRY_DIR="$HOME/foundry"; fi
fi
# The node's remote layout (`~/...` or absolute): its registry entry when re-joining, else the canonical layout.
node_dir() { # $1 = layout key; an unreadable registry fails the run before any SSH (the register step would refuse it too)
  kovo_path "$1" --node "$NAME" --pool-config "$POOL_CONFIG" \
    || { printf 'pool-join: FAILED step=register reason=registry-layout-unresolved key=%s\n' "$1" >&2; return 1; }
}
REMOTE_REPO="$(node_dir repo)" || exit 1
REMOTE_FOUNDRY="$(node_dir foundry)" || exit 1
REMOTE_DATA="$(node_dir data)" || exit 1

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
// A re-join keeps the node layout: the legacy repoDir is only written when no layout.repo names the checkout.
const layoutRepo = base.layout && typeof base.layout === "object" && typeof base.layout.repo === "string"
const entry = { ...base, host, interactive: typeof base.interactive === "boolean" ? base.interactive : false, ...(layoutRepo ? {} : { repoDir }) }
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
branch_of() { # $1 = checkout, $2 = ref -> the branch a synced remote checkout sits on ("" for tags / HEAD / SHAs)
  local full
  full="$(git -C "$1" rev-parse --symbolic-full-name "$2" 2>/dev/null || true)"
  case "$full" in
    refs/heads/*) printf '%s' "${full#refs/heads/}" ;;
    refs/remotes/*/*) full="${full#refs/remotes/}"; printf '%s' "${full#*/}" ;;
  esac
}
GUARDIAN_SHA="$(resolve_sha "$REPO_DIR" "$REF")" GUARDIAN_BRANCH="$(branch_of "$REPO_DIR" "$REF")"
FOUNDRY_SHA="" FOUNDRY_BRANCH=""
if [[ -d "$FOUNDRY_DIR" ]]; then
  FOUNDRY_SHA="$(resolve_sha "$FOUNDRY_DIR" "$FOUNDRY_REF")" FOUNDRY_BRANCH="$(branch_of "$FOUNDRY_DIR" "$FOUNDRY_REF")"
fi
if ((WITH_CREDS == 1)) && [[ -z "$GUARDIAN_BRANCH" || "$GUARDIAN_BRANCH" != "$FOUNDRY_BRANCH" ]]; then
  die_usage "--with-creds needs --ref and --foundry-ref to name the same branch (kovo-pool-sync --branch)"
fi
# Local facts from the scheduler's own tables: engines floor, CPU/RAM floors, remote PATH prefix.
# shellcheck disable=SC2016 # JavaScript source, not shell
FACTS_JS='
import { readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"
const [pkgPath, schedulerPath] = process.argv.slice(1)
const { JOB_PROFILES, RESERVES, REMOTE_PATH_PREFIX } = await import(pathToFileURL(schedulerPath).href)
let engines = ""
try { engines = JSON.parse(readFileSync(pkgPath, "utf8")).engines?.node ?? "" } catch (err) { if (err?.code !== "ENOENT") throw err }
const min = /(\d+\.\d+\.\d+)/.exec(engines)?.[1] ?? "0.0.0"
const heavy = Object.values(JOB_PROFILES).filter((p) => p.headlessOnly)
const cores = Math.max(...heavy.map((p) => p.cores)) / (1 - RESERVES.headless.coresRatio)
const ramGb = Math.max(...heavy.map((p) => p.ramGb)) + RESERVES.headless.ramGb
console.log([min, Math.ceil(cores), Math.ceil(ramGb), REMOTE_PATH_PREFIX].join(" "))
'
FACTS="$(node --input-type=module -e "$FACTS_JS" "$REPO_DIR/package.json" "$SCRIPT_DIR/pool-scheduler.mjs")" \
  || fail "step=local reason=scheduler-facts-unresolved"
read -r NODE_MIN CPU_FLOOR RAM_FLOOR_GB PATH_PREFIX <<<"$FACTS"
[[ "$CPU_FLOOR" =~ ^[0-9]+$ && "$RAM_FLOOR_GB" =~ ^[0-9]+$ && "$PATH_PREFIX" =~ ^[A-Za-z0-9_.:/\$-]+$ ]] \
  || fail "step=local reason=scheduler-facts-invalid"
WARM_STEP="skipped (no --targets)"
[[ -n "$TARGETS" ]] && WARM_STEP="cd ${REMOTE_FOUNDRY} && bash scripts/warm-oss-farm.sh up --targets ${TARGETS}"
CREDS_STEP="skipped (no --with-creds)"
((WITH_CREDS == 1)) && CREDS_STEP="node scripts/kovo-pool-sync.mjs --nodes ${TARGET} --with-creds --with-image --branch ${GUARDIAN_BRANCH}"

print_plan() {
  emit "PLAN node=${NAME} host=${TARGET} pool-config=${POOL_CONFIG} foundry-dir=${FOUNDRY_DIR}"
  emit "  1. preflight  ssh -o BatchMode=yes ${TARGET} (PATH+=${PATH_PREFIX}): cpus>=${CPU_FLOOR}, ram>=${RAM_FLOOR_GB}G," \
    "docker info, node>=${NODE_MIN}, git, rsync, claude, linger, /dev/kvm rw, qemu-system-x86_64, ~/.npmrc, uv.toml;" \
    "btrfs/reflink CoW (advisory)"
  emit "  2. bootstrap  mkdir+chmod 700 ${REMOTE_REPO} ${REMOTE_FOUNDRY} ${REMOTE_DATA}/credentials;" \
    "git init -b ${GUARDIAN_BRANCH:-<default>}/${FOUNDRY_BRANCH:-<default>} where absent;" \
    "git-bundle sync guardian ${REF}@${GUARDIAN_SHA:0:12} -> ${REMOTE_REPO}, foundry ${FOUNDRY_REF}@${FOUNDRY_SHA:0:12} -> ${REMOTE_FOUNDRY}" \
    "(scripts/sync-warm-farm.sh, committed history only)"
  emit "  3. deps       npm ci iff node_modules missing or package-lock.json sha256 changed;" \
    "npm ci --prefix worker iff worker/node_modules/just-bash missing or worker/package-lock.json sha256 changed;" \
    "build kovo-worker:v4 iff missing or kovo.worker.source_hash != worker/ hash"
  emit "  4. node-check scripts/sync-warm-farm.sh --host ${TARGET} --checks-only --browser-parity --preflight" \
    "(PREFLIGHT_FAILED -> NOT_READY)"
  emit "  5. creds      ${CREDS_STEP}"
  emit "  6. register   atomic temp-file+rename upsert of node ${NAME} into ${POOL_CONFIG}"
  emit "  7. warm-farm  ${WARM_STEP}"
  emit "  8. verify     readback (HEAD == refs/heads/<branch>) -> NODE | CPUS | RAM | DOCKER | GUARDIAN | FOUNDRY | REGISTERED"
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
remote_dir_sh() { if [[ "$1" == "~/"* ]]; then printf '"$HOME"/%s' "$(squote "${1#\~/}")"; else squote "$1"; fi; }
# Remote layout assignments, line 2 of every step that touches the node's dirs.
DIRS_SH="repo_dir=$(remote_dir_sh "$REMOTE_REPO") foundry_dir=$(remote_dir_sh "$REMOTE_FOUNDRY") data_dir=$(remote_dir_sh "$REMOTE_DATA")"
REMOTE_OUT=""
remote_step() { # $1 = step label, $2 = bash script (`: pool-join:<step>` marker line first); stdout -> REMOTE_OUT
  local rc=0 script="${2%%$'\n'*}"$'\n'"export PATH=\"${PATH_PREFIX}:\$PATH\""$'\n'"${2#*$'\n'}"
  REMOTE_OUT="$("$SSH_BIN" -o BatchMode=yes -o ConnectTimeout="$CONNECT_TIMEOUT" -- "$TARGET" "bash -c $(squote "$script")" \
    </dev/null)" || rc=$?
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
have() { if command -v "$1" >/dev/null 2>&1; then echo "$2=ok"; else echo "$2=missing"; fi; }
have rsync rsync; have claude claude; have qemu-system-x86_64 qemu
u="$(id -un)"; printf "user=%s\n" "$u"
if [ -e "/var/lib/systemd/linger/$u" ]; then echo linger=yes
else printf "linger=%s\n" "$(loginctl show-user "$u" -p Linger --value 2>/dev/null || echo unknown)"; fi
if [ ! -e /dev/kvm ]; then echo kvm=absent; elif [ -r /dev/kvm ] && [ -w /dev/kvm ]; then echo kvm=rw; else echo kvm=denied; fi
kvs() { grep -Eq "^[[:space:]]*$2[[:space:]]*=" "$1" 2>/dev/null; }
if kvs "$HOME/.npmrc" ignore-scripts && kvs "$HOME/.npmrc" min-release-age; then echo npmrc=ok; else echo npmrc=missing; fi
if kvs "$HOME/.config/uv/uv.toml" exclude-newer; then echo uvtoml=ok; else echo uvtoml=missing; fi
for p in pacman apt-get dnf; do if command -v "$p" >/dev/null 2>&1; then echo "pkg=$p"; break; fi; done'
remote_step preflight "$PREFLIGHT_SH"
CPUS="$(kv cpus)" RAM_KB="$(kv ram_kb)" DOCKER="$(kv docker)" NODE_V="$(kv node)" GIT_V="$(kv git)"
FSTYPE="$(kv fstype)" COW="$(kv cow)" RSYNC="$(kv rsync)" CLAUDE="$(kv claude)" QEMU="$(kv qemu)" RUSER="$(kv user)"
LINGER="$(kv linger)" KVM="$(kv kvm)" NPMRC="$(kv npmrc)" UVTOML="$(kv uvtoml)" PKG="$(kv pkg)"
[[ "$CPUS" =~ ^[0-9]+$ ]] || CPUS=0
[[ "$RAM_KB" =~ ^[0-9]+$ ]] || RAM_KB=0
[[ "$RUSER" =~ ^[a-z_][a-z0-9_.-]{0,31}$ ]] || RUSER='$USER'
problems=() root_fix=() pkgs=() groups=()
((CPUS >= CPU_FLOOR)) || problems+=("cpus-${CPUS}-below-${CPU_FLOOR}")
((RAM_KB / 1048576 >= RAM_FLOOR_GB)) || problems+=("ram-$((RAM_KB / 1048576))G-below-${RAM_FLOOR_GB}G")
[[ "$DOCKER" == "ok" ]] || { problems+=("docker-unreachable"); groups+=(docker); }
[[ -n "$GIT_V" ]] || problems+=("git-missing")
[[ "$CLAUDE" == "ok" ]] || problems+=("claude-missing")
[[ "$NPMRC" == "ok" ]] || problems+=("npmrc-missing(ignore-scripts=true,min-release-age=7)")
[[ "$UVTOML" == "ok" ]] || problems+=("uv-toml-missing(exclude-newer)")
[[ "$RSYNC" == "ok" ]] || { problems+=("rsync-missing"); pkgs+=(rsync); }
[[ "$QEMU" == "ok" ]] || { problems+=("qemu-system-x86_64-missing"); pkgs+=(qemu-system-x86); }
case "$KVM" in
  rw) ;;
  denied) problems+=("kvm-not-rw"); groups+=(kvm) ;;
  *) problems+=("kvm-absent"); root_fix+=("(sudo modprobe kvm_intel || sudo modprobe kvm_amd)") ;;
esac
[[ "$LINGER" == "yes" ]] || { problems+=("linger-off"); root_fix+=("sudo loginctl enable-linger ${RUSER}"); }
((${#groups[@]} == 0)) || root_fix=("sudo usermod -aG $(IFS=,; echo "${groups[*]}") ${RUSER}" "${root_fix[@]}")
if ((${#pkgs[@]} > 0)); then
  case "$PKG" in
    pacman) root_fix=("sudo pacman -S --needed --noconfirm ${pkgs[*]}" "${root_fix[@]}") ;;
    apt-get) root_fix=("sudo apt-get install -y ${pkgs[*]}" "${root_fix[@]}") ;;
    dnf) root_fix=("sudo dnf install -y ${pkgs[*]}" "${root_fix[@]}") ;;
    *) root_fix=("sudo <package-manager> install ${pkgs[*]}" "${root_fix[@]}") ;;
  esac
fi
if [[ "$NODE_V" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  lowest="$(printf '%s\n%s\n' "${BASH_REMATCH[1]}" "$NODE_MIN" | sort -V | head -n1)"
  [[ "$lowest" == "$NODE_MIN" ]] || problems+=("node-${NODE_V}-below-engines-${NODE_MIN}")
else
  problems+=("node-missing")
fi
emit "PREFLIGHT node=${NAME} cpus=${CPUS} ram_gb=$((RAM_KB / 1048576)) docker=${DOCKER:-unknown} node=${NODE_V:-none}" \
  "git=${GIT_V:-none} rsync=${RSYNC:-missing} claude=${CLAUDE:-missing} linger=${LINGER:-unknown} kvm=${KVM:-absent}" \
  "qemu=${QEMU:-missing} npmrc=${NPMRC:-missing} uv_toml=${UVTOML:-missing} fstype=${FSTYPE:-unknown} cow=${COW:-none}"
[[ "$COW" == "reflink" ]] || emit "WARN node=${NAME} no reflink CoW on remote \$HOME (fstype=${FSTYPE:-unknown}); warm-farm clones fall back to full copies"
if ((${#root_fix[@]} > 0)); then
  emit "REMEDIATE node=${NAME} root-only prerequisites missing; run this once, then re-run pool-join:"
  fix="$(printf '%s && ' "${root_fix[@]}")"
  printf "ssh -t %s '%s'\n" "$TARGET" "${fix% && }"
fi
((${#problems[@]} == 0)) || fail "node=${NAME} step=preflight reason=$(IFS=,; echo "${problems[*]}")"

# 2. bootstrap: directories (700), git init, then secret-free bundle sync through sync-warm-farm.sh.
# A fresh checkout is created ON the synced branch (`git init -b`): sync-warm-farm.sh resets the unborn HEAD, so
# a plain `git init` would leave the node on init.defaultBranch (master) instead of main.
# shellcheck disable=SC2016 # $vars expand on the REMOTE host
BOOTSTRAP_SH=": pool-join:bootstrap
${DIRS_SH}
repo_branch=$(squote "$GUARDIAN_BRANCH") foundry_branch=$(squote "$FOUNDRY_BRANCH")"'
set -e; umask 077
for d in "$(dirname "$repo_dir")" "$repo_dir" "$(dirname "$foundry_dir")" "$foundry_dir" "$data_dir" "$data_dir/credentials"; do
  [ "$d" = "$HOME" ] && continue
  mkdir -p "$d"; chmod 700 "$d"
done
init_checkout() { # $1 = repo|foundry, $2 = branch the sync lands on ("" = git default), $3 = checkout dir
  d="$3"
  if ! git -C "$d" rev-parse --git-dir >/dev/null 2>&1; then
    if [ -n "$2" ]; then git -C "$d" init -q -b "$2"; else git -C "$d" init -q; fi
    echo "$1=initialized"; return 0
  fi
  cur="$(git -C "$d" symbolic-ref -q HEAD || true)"
  if [ -n "$2" ] && [ -n "$cur" ] && [ "$cur" != "refs/heads/$2" ] && ! git -C "$d" show-ref --verify --quiet "refs/heads/$2"; then
    if git -C "$d" rev-parse --verify --quiet "HEAD^{commit}" >/dev/null; then git -C "$d" branch -m "${cur#refs/heads/}" "$2"
    else git -C "$d" symbolic-ref HEAD "refs/heads/$2"; fi
    echo "$1=realigned"; return 0
  fi
  echo "$1=existing"
}
init_checkout repo "$repo_branch" "$repo_dir"
init_checkout foundry "$foundry_branch" "$foundry_dir"'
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
      if ((ALLOW_AHEAD == 0)); then # fail fast: never after minutes of deps installs (step 4 used to reject it)
        emit "NOT_READY node=${NAME} step=sync-${1} missing=sync-${1}(REMOTE_AHEAD of local ${4}; pass --allow-ahead)"
        exit 1
      fi
      emit "WARN node=${NAME} ${1} checkout is ahead of local ${4}; left untouched (--allow-ahead)"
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
DEPS_SH=": pool-join:deps
${DIRS_SH}"'
set -e; cd "$repo_dir"
h="$(sha256sum package-lock.json | cut -d" " -f1)"
stamp=node_modules/.kovo-pool-join-lock.sha256
if [ -d node_modules ] && [ "$(cat "$stamp" 2>/dev/null)" = "$h" ]; then echo npm=skip
else
  if command -v sandbox-dev >/dev/null 2>&1; then sandbox-dev npm ci --no-audit --no-fund >&2
  else npm ci --ignore-scripts --no-audit --no-fund >&2; fi
  printf "%s\n" "$h" >"$stamp"; echo npm=installed
fi
# worker/node_modules: worker/bridge.ts compiles against it (TS2307 just-bash without it); stamp shared with kovo-pool-sync.
wh="$(sha256sum worker/package-lock.json | cut -d" " -f1)"
wstamp=worker/node_modules/.kovo-worker-lock.sha256
if [ -d worker/node_modules/just-bash ] && [ "$(cat "$wstamp" 2>/dev/null)" = "$wh" ]; then echo worker_npm=skip
else
  if command -v sandbox-dev >/dev/null 2>&1; then sandbox-dev npm ci --prefix worker --no-audit --no-fund >&2
  else npm ci --prefix worker --ignore-scripts --no-audit --no-fund >&2; fi
  [ -d worker/node_modules/just-bash ] \
    || { echo "pool-join: worker/node_modules/just-bash missing after npm ci --prefix worker" >&2; exit 1; }
  printf "%s\n" "$wh" >"$wstamp"; echo worker_npm=installed
fi
want="$(bash scripts/worker-source-hash.sh --print-hash)"
have="$(docker image inspect -f "{{ index .Config.Labels \"kovo.worker.source_hash\" }}" kovo-worker:v4 2>/dev/null || true)"
if [ "$have" = "$want" ]; then echo image=fresh; else bash scripts/worker-source-hash.sh --tag kovo-worker:v4 --tag kovo-worker:local >&2; echo image=built; fi
echo "worker_hash=$want"'
remote_step deps "$DEPS_SH"
WORKER_HASH="$(kv worker_hash)"
emit "DEPS node=${NAME} npm=$(kv npm) worker_npm=$(kv worker_npm) image=$(kv image) worker_hash=${WORKER_HASH:0:12}"

# 4. node-check: step 2 settled the checkout (synced, or --allow-ahead left it newer), so only the checks run here.
nc_out="" nc_rc=0
nc_out="$(cd "$REPO_DIR" && KOVO_SSH_BIN="$SSH_BIN" KOVO_SSH_CONNECT_TIMEOUT="$CONNECT_TIMEOUT" KOVO_WARM_FARM_HOST="" \
  bash "$SCRIPT_DIR/sync-warm-farm.sh" --host "$TARGET" --remote-repo "$REMOTE_REPO" --ref "$REF" --checks-only \
  --browser-parity --preflight </dev/null)" || nc_rc=$?
nc_last="$(sed -n 's/^sync-warm-farm: \([A-Z_]*\)\(.*\)/\1\2/p' <<<"$nc_out" | tail -n1)"
nc_status="${nc_last%% *}"
emit "NODE_CHECK node=${NAME} status=${nc_status:-none} rc=${nc_rc}"
[[ "$nc_status" != "UNREACHABLE" ]] || { emit "UNREACHABLE node=${NAME} host=${TARGET} step=node-check"; exit "$UNREACHABLE_EXIT"; }
if ((nc_rc != 0)) || [[ "$nc_status" != "PREFLIGHT_OK" ]]; then
  nc_codes="$(sed -n 's/.* codes=\([A-Za-z0-9_,-]*\).*/\1/p' <<<"$nc_last")"
  emit "NOT_READY node=${NAME} step=node-check missing=node-check(${nc_status:-none}${nc_codes:+:${nc_codes}}) (not registered)"
  exit 1
fi

# 5. creds (optional): model profiles + owner-only credential files, only to a node that passed node-check.
if ((WITH_CREDS == 1)); then
  cr_rc=0
  (cd "$REPO_DIR" && KOVO_SSH_BIN="$SSH_BIN" node "$SCRIPT_DIR/kovo-pool-sync.mjs" --nodes "$TARGET" --with-creds --with-image \
    --branch "$GUARDIAN_BRANCH" </dev/null >&2) || cr_rc=$?
  emit "CREDS node=${NAME} status=$([[ $cr_rc == 0 ]] && echo synced || echo failed) rc=${cr_rc}"
  ((cr_rc == 0)) || { emit "NOT_READY node=${NAME} step=creds missing=creds-sync (not registered)"; exit 1; }
fi

# 6. register
register write
emit "REGISTER status=${REG_STATUS} node=${NAME} host=${TARGET} nodes=${REG_NODES} seeded=${REG_SEEDED} written=${REG_WRITTEN} pool-config=${POOL_CONFIG}"
emit "ENTRY ${REG_JSON}"
shadow_warning

# 7. warm-farm (optional)
if [[ -n "$TARGETS" ]]; then
  remote_step warm-farm ": pool-join:warm-farm
${DIRS_SH}
set -e; cd \"\$foundry_dir\"; bash scripts/warm-oss-farm.sh up --targets ${TARGETS} >&2; echo warm=up"
  emit "WARM_FARM node=${NAME} targets=${TARGETS} status=$(kv warm)"
fi

# 8. verify
VERIFY_SH=": pool-join:verify
${DIRS_SH}"'
printf "guardian=%s\n" "$(git -C "$repo_dir" rev-parse --verify --quiet "HEAD^{commit}" || echo none)"
printf "foundry=%s\n" "$(git -C "$foundry_dir" rev-parse --verify --quiet "HEAD^{commit}" || echo none)"
printf "guardian_head=%s\n" "$(git -C "$repo_dir" symbolic-ref -q HEAD || echo detached)"
printf "foundry_head=%s\n" "$(git -C "$foundry_dir" symbolic-ref -q HEAD || echo detached)"
if docker info >/dev/null 2>&1; then echo docker=ok; else echo docker=down; fi
printf "image=%s\n" "$(docker image inspect -f "{{ index .Config.Labels \"kovo.worker.source_hash\" }}" kovo-worker:v4 2>/dev/null || echo none)"
printf "creds_mode=%s\n" "$(stat -c %a "$data_dir/credentials" 2>/dev/null || echo none)"'
remote_step verify "$VERIFY_SH"
V_GUARDIAN="$(kv guardian)" V_FOUNDRY="$(kv foundry)" V_DOCKER="$(kv docker)" V_IMAGE="$(kv image)" V_CREDS="$(kv creds_mode)"
V_GUARDIAN_HEAD="$(kv guardian_head)" V_FOUNDRY_HEAD="$(kv foundry_head)"
emit "BRANCH node=${NAME} guardian=${V_GUARDIAN_HEAD:-none} foundry=${V_FOUNDRY_HEAD:-none}"

not_ready=()
[[ "$V_DOCKER" == "ok" ]] || not_ready+=("docker")
[[ -n "$V_GUARDIAN" && "$V_GUARDIAN" != "none" ]] || not_ready+=("guardian-checkout")
[[ -n "$V_FOUNDRY" && "$V_FOUNDRY" != "none" ]] || not_ready+=("foundry-checkout")
[[ -n "$WORKER_HASH" && "$V_IMAGE" == "$WORKER_HASH" ]] || not_ready+=("worker-image")
[[ "$V_CREDS" == "700" ]] || not_ready+=("credentials-dir-mode")
[[ -z "$GUARDIAN_BRANCH" || "$V_GUARDIAN_HEAD" == "refs/heads/${GUARDIAN_BRANCH}" ]] || not_ready+=("guardian-branch")
[[ -z "$FOUNDRY_BRANCH" || "$V_FOUNDRY_HEAD" == "refs/heads/${FOUNDRY_BRANCH}" ]] || not_ready+=("foundry-branch")

printf '%-16s %-5s %-6s %-7s %-13s %-13s %s\n' NODE CPUS RAM DOCKER GUARDIAN FOUNDRY REGISTERED
printf '%-16s %-5s %-6s %-7s %-13s %-13s %s\n' "$NAME" "$CPUS" "$((RAM_KB / 1048576))G" "${V_DOCKER:-down}" \
  "${V_GUARDIAN:0:12}" "${V_FOUNDRY:0:12}" "$REG_STATUS"
if ((${#not_ready[@]} > 0)); then
  emit "NOT_READY node=${NAME} missing=$(IFS=,; echo "${not_ready[*]}")"
  exit 1
fi
emit "READY node=${NAME} host=${TARGET} guardian=${V_GUARDIAN:0:12} foundry=${V_FOUNDRY:0:12} registered=${REG_STATUS}"
