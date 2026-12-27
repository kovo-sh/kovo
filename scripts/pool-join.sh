#!/usr/bin/env bash
# pool-join: declarative, idempotent enrollment of a fresh Tailscale Linux worker box into the compute pool.
#
# Usage:
#   bash scripts/pool-join.sh <ssh-target> [--name <node-name>] [--pool-config <path>] [--foundry-dir <path>]
#                             [--targets <csv>] [--ref <guardian-ref>] [--foundry-ref <foundry-ref>]
#                             [--repo-dir <guardian-checkout>] [--with-creds] [--allow-ahead] [--register-only] [--dry-run]
#   bash scripts/pool-join.sh --setup-bench-slice   # step 3's user-slice + rootless Podman setup on THIS host only
#   bash scripts/pool-join.sh --unpack-snapshot-host | --check   # snapshot-host bundle on THIS host only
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
#                  profiles + owner-only credentials, bytes on ssh stdin only, plus 0600 state files from
#                  ~/.config/kovo: anthropic-cyber.env and the two lab admission manifests,
#                  frozen-blind-targets.json and oss-corpus-manifest.json); needs --ref == --foundry-ref branch.
#   --allow-ahead  step 2 leaves a node checkout that is AHEAD of the local ref untouched (WARN) instead of failing
#                  fast with NOT_READY before the minutes-long deps step.
#   --register-only  only step 4 (pool registration); no SSH at all.
#   --dry-run      print the ordered step plan + the generated pool entry; no SSH, no local writes.
#   --setup-bench-slice  run scripts/lib/kovo-bench-slice.sh here (no SSH, no registry) and exit with its status.
#   --unpack-snapshot-host  download, SHA-256 verify and unpack the pinned QEMU, musl socat launcher and guest image into
#                  ~/.kovo/vm here, then `docker build` the fork guest image beside them (vm-guest-image.ts; no
#                  container is run). No sudo, no SSH; what is verified already is a no-op. Exit 1 when it cannot.
#   --check        read-only: /dev/kvm access + SHA-256 of that bundle and guest image here -> one SNAPSHOT_HOST line
#                  (kvm_snapshot | cold_docker_only reason=<code>). Writes nothing. Exit 0 only for kvm_snapshot.
#
# Steps (each re-runnable; a converged node is a no-op). Every remote step prepends pool-scheduler REMOTE_PATH_PREFIX
# (~/.local/bin + mise shims) to PATH, the same PATH pool jobs run with.
#   1. preflight  ONE BatchMode SSH probe; fatal: CPU/RAM below the floor (the heaviest headless JOB_PROFILES job on
#                 top of the headless RESERVES), `docker info`, node (>= package.json engines), git, rsync, claude,
#                 loginctl linger, /dev/kvm read+write, ~/.npmrc (ignore-scripts + min-release-age)
#                 and ~/.config/uv/uv.toml (exclude-newer). Root-only gaps (packages, docker/kvm groups, linger, kvm
#                 module) also print ONE copy-paste `ssh -t <node> 'sudo ...'` REMEDIATE line. Reflink CoW of the
#                 remote $HOME and a system qemu-system-x86_64 are advisory (WARN). No remote codex probe (CODEX-LOCAL-ONLY).
#                 SANDBOX-RULE runtime (advisory): rootless Podman, cgroup v2 + memory/cpu/pids delegated to the user
#                 manager, user namespaces, subuid/subgid -> one `SANDBOX runtime=<SandboxRuntime>` line (classified by
#                 scripts/lib/pool-registry.mts; step 6 records it as the entry's `sandboxRuntime`) and, for any gap, a
#                 second REMEDIATE line. Every REMEDIATE line is PRINT-ONLY: pool-join never runs sudo, locally or remote.
#   2. bootstrap  mkdir + chmod 700 the node's repo + foundry dirs (and their lab root) and <data>/credentials (left empty unless
#                 --with-creds), `git init -b <branch>` where absent (an existing checkout on another unborn/renamable
#                 branch is realigned; each checkout must be its own repo root and never (contain) the node $HOME:
#                 rc=6 reason=checkout-contains-home), then a secret-free git-bundle sync of the guardian and foundry refs through
#                 scripts/sync-warm-farm.sh (committed history only, fast-forward only; no git config, no remotes,
#                 no tokens). A REMOTE_AHEAD checkout -> NOT_READY (exit 1) unless --allow-ahead.
#                 Headless GUI hygiene (fail-open, idempotent): `systemctl --user disable --now` desktop/dictation/menu
#                 user units, then `pkill -x -u <uid>` stray GUI daemons by exact name -> one GUI_HYGIENE line. Skipped
#                 for a registry `interactive: true` node and whenever the remote machine-id equals this coordinator's
#                 (an alias looping back to the interactive desktop is never touched).
#   3. deps       `npm ci` only when node_modules is missing or the package-lock.json sha256 stamp changed; the same
#                 for worker/node_modules (`npm ci --prefix worker`, lockfile-exact `npm run worker:install`) when
#                 worker/node_modules/just-bash is missing or the worker/package-lock.json stamp changed (stamp shared
#                 with kovo-pool-sync.mjs), both under the shared <git-dir>/kovo-sync-npm.lock (waited for, like
#                 pool-sync-deps repair; a sync's detached install holds it); build kovo-worker:v4 only when it is missing or its kovo.worker.source_hash
#                 label != the worker/ hash. Then scripts/lib/kovo-bench-slice.sh (idempotent, user-level, no root):
#                 kovo.slice children at 8:1 CPUWeight (gates 800, workers 100, advisory 50, kovo-bench 50) and rootless
#                 Podman in kovo-bench.slice (containers.conf cgroup_manager=systemd, podman.service/.socket Slice=,
#                 KOVO_BENCH_SLICE) -> one BENCH_SLICE line. Then `--unpack-snapshot-host` on the node; a failure only
#                 WARNs, since such a node still runs cold Docker (step 4 reports it as cold_docker_only).
#   4. node-check `sync-warm-farm.sh --host <ssh-target> --checks-only --browser-parity --preflight` (no second sync:
#                 Playwright headless-shell parity + scripts/preflight-node-capabilities.ts in the remote checkout as
#                 step 2 left it, incl. an --allow-ahead newer checkout); any failure -> NOT_READY.
#   5. creds      optional (--with-creds): kovo-pool-sync.mjs syncs credentials and lab manifests before registration.
#   6. register   locked upsert (pool-registry-write: lock, re-read, temp file + fsync + rename) of the node entry;
#                 other nodes and unknown keys are preserved, the result is validated with the scheduler's own parser before the rename.
#                 The node gets ONLY its own entry as ~/.config/kovo/compute-pool.json (0600, atomic) so nodeRole -> headless.
#                 Then one `SANDBOX_POOL consumer=<c> kinds=<JOB_PROFILES> nodes=<eligible>` line per container
#                 consumer, discovered from the registry (loadPoolConfig + sandboxEligibleNodes).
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
# Desktop/dictation/menu user daemons a headless worker must not run (step 2 GUI hygiene).
GUI_HYGIENE_UNITS=(superwhisper.service omarchy-menu-server.service waybar.service mako.service swayosd.service
  hypridle.service hyprpaper.service elephant.service walker.service)
GUI_HYGIENE_PROCS=(superwhisper waybar mako swayosd-server hypridle hyprpaper walker elephant Hyprland)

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
# shellcheck disable=SC2016 # JavaScript source, not shell
SNAPSHOT_HOST_JS='
import * as fs from "node:fs/promises"
import { homedir } from "node:os"
import { join } from "node:path"
import { pathToFileURL } from "node:url"
const [mode, artifactsPath, guestImagePath] = process.argv.slice(1)
const { checkSnapshotHost, ensureSnapshotHost } = await import(pathToFileURL(artifactsPath).href)
const { provisionVmGuestImage, readVmGuestImage } = await import(pathToFileURL(guestImagePath).href)
const kovoHome = join(homedir(), ".kovo")
if (mode === "unpack") {
  const r = await ensureSnapshotHost({ fs, fetch, log: (l) => console.error(l) }, { kovoHome, onProgress: () => {} })
  if (r.kind === "failed") { console.log(`pool-join: FAILED step=snapshot-host reason=${r.reason}`); process.exit(1) }
  try { await provisionVmGuestImage({ kovoHome, env: process.env, signal: new AbortController().signal }) }
  catch (err) { console.log(`pool-join: FAILED step=guest-image reason=${err.message}`); process.exit(1) }
}
const r = await checkSnapshotHost({ fs }, { kovoHome })
const image = await readVmGuestImage(kovoHome)
const gaps = r.kind === "kvm_snapshot" ? [] : [...r.gaps]
if (image.kind !== "provisioned") gaps.push({ reason: "guest_image_not_provisioned", detail: image.detail })
const ready = gaps.length === 0
console.log(`pool-join: SNAPSHOT_HOST status=${ready ? "kvm_snapshot" : `cold_docker_only reason=${gaps[0].reason}`}`)
for (const g of gaps) console.log(`pool-join:   GAP ${g.reason} ${g.detail}`)
if (mode === "check" && !ready) process.exitCode = 1
'
snapshot_host() { # $1 = unpack|check
  exec node --input-type=module -e "$SNAPSHOT_HOST_JS" "$1" "$SCRIPT_DIR/../packages/cli/src/runtime/vm-artifacts.mjs" \
    "$SCRIPT_DIR/../src/server/runtime/lab/vm/vm-guest-image.ts"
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
    --setup-bench-slice) [[ $# -eq 1 ]] || die_usage "--setup-bench-slice takes no other argument"; exec bash "$SCRIPT_DIR/lib/kovo-bench-slice.sh" ;;
    --unpack-snapshot-host) [[ $# -eq 1 ]] || die_usage "$1 takes no other argument"; snapshot_host unpack ;;
    --check) [[ $# -eq 1 ]] || die_usage "$1 takes no other argument"; snapshot_host check ;;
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
# Step 4 helper: pool registry upsert (plan = read-only, write = pool-registry-write's locked read-modify-write).
# ---------------------------------------------------------------------------------------------------------------
# shellcheck disable=SC2016 # JavaScript source, not shell
REGISTER_JS='
import { pathToFileURL } from "node:url"
const [mode, path, name, host, repoDir, schedulerPath, sandboxRuntime, writerPath] = process.argv.slice(1)
const { loadPoolConfig } = await import(pathToFileURL(schedulerPath).href)
const { readPoolRegistryText, updatePoolRegistry } = await import(pathToFileURL(writerPath).href)
class Refusal extends Error {}
const die = (msg) => { throw new Refusal(msg) }
// The upsert of the registry text read (under the registry lock when writing): pool-registry-write owns the write.
function upsert(text) {
  let doc
  let seeded = false
  let converted = false
  const t = (text ?? "").trim()
  if (!t) {
    // The registry-absent pool, resolved by loadPoolConfig itself (never a second hardcoded node list).
    doc = { nodes: loadPoolConfig({ env: {}, exists: () => false }).map(({ local, ...n }) => ({ ...n })) }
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
  // Only a step-1 probe sets sandboxRuntime; --register-only / --dry-run keep the recorded value.
  if (sandboxRuntime) entry.sandboxRuntime = sandboxRuntime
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
  const enabled = list.filter((e) => !(e && typeof e === "object" && e.disabled === true)).length
  const result = { status, seeded, converted, reenabled, written: writes, nodes: enabled, entry }
  return writes ? { kind: "write", text: out, result } : { kind: "keep", result }
}
let result
try {
  if (mode === "write") result = updatePoolRegistry(path, upsert)
  else {
    let text = null
    try { text = readPoolRegistryText(path) } catch (err) { die(`unreadable ${err?.code ?? err}`) }
    result = upsert(text).result
  }
} catch (err) {
  const why = err instanceof Refusal ? err.message : `write failed (${err?.code ?? err?.message ?? err})`
  process.stderr.write(`pool-join: FAILED step=register reason=${why}\n`)
  process.exit(1)
}
process.stdout.write(`${JSON.stringify(result)}\n`)
'

REG_JSON="" REG_INTERACTIVE=0 SANDBOX_RUNTIME=""
register() { # $1 = plan|write
  REG_JSON="$(node --input-type=module -e "$REGISTER_JS" "$1" "$POOL_CONFIG" "$NAME" "$TARGET" "$REMOTE_REPO" \
    "$SCRIPT_DIR/pool-scheduler.mjs" "$SANDBOX_RUNTIME" "$SCRIPT_DIR/lib/pool-registry-write.mts")" || exit 1
  local fields
  fields="$(node -e 'const r = JSON.parse(process.argv[1]); console.log(`${r.status} ${r.nodes} ${r.seeded} ${r.written} ${r.entry.interactive === true ? 1 : 0}`)' "$REG_JSON")"
  read -r REG_STATUS REG_NODES REG_SEEDED REG_WRITTEN REG_INTERACTIVE <<<"$fields"
}

# Registry-driven container placement view: per consumer, the JOB_PROFILES kinds and the nodes able to host them.
# shellcheck disable=SC2016 # JavaScript source, not shell
SANDBOX_POOL_JS='
import { readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"
const [registryPath, profilesPath, poolConfig] = process.argv.slice(1)
const { SANDBOX_CONSUMERS, loadPoolConfig, sandboxEligibleNodes } = await import(pathToFileURL(registryPath).href)
const { JOB_PROFILES } = await import(pathToFileURL(profilesPath).href)
const nodes = loadPoolConfig({ env: {}, exists: () => true, readFile: () => readFileSync(poolConfig, "utf8") })
for (const consumer of SANDBOX_CONSUMERS.filter((c) => c !== "none")) {
  const kinds = Object.keys(JOB_PROFILES).filter((k) => JOB_PROFILES[k].sandbox === consumer)
  const eligible = sandboxEligibleNodes(nodes, consumer).map((n) => n.name)
  console.log(`SANDBOX_POOL consumer=${consumer} kinds=${kinds.join(",")} nodes=${eligible.join(",") || "none"}`)
}
'
sandbox_pool_report() {
  [[ -s "$POOL_CONFIG" ]] || return 0 # a plan against a not-yet-seeded registry has nothing to discover
  local out line
  out="$(node --input-type=module -e "$SANDBOX_POOL_JS" "$SCRIPT_DIR/lib/pool-registry.mts" \
    "$SCRIPT_DIR/lib/pool-profiles.mjs" "$POOL_CONFIG")" || fail "step=register reason=sandbox-pool-unresolved"
  while IFS= read -r line; do emit "$line"; done <<<"$out"
}

# The node's own single-entry registry (scripts/lib/pool-node-registry.mts): what nodeRole() reads on the node.
OWN_REGISTRY="$(node "$SCRIPT_DIR/lib/pool-node-registry.mts" path)" || fail "step=local reason=node-registry-path-unresolved"
own_registry() { # $1 = doc|script, from REG_JSON
  node "$SCRIPT_DIR/lib/pool-node-registry.mts" "$1" "$REG_JSON" || fail "node=${NAME} step=registry-ship reason=entry-invalid"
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
  sandbox_pool_report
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
# One git floor for both preflights (relative worktree paths; older git bounces worktree repair).
GIT_MIN="$(node "$SCRIPT_DIR/preflight-node-capabilities.ts" --print-git-min)" \
  || fail "step=local reason=git-floor-unresolved"
[[ "$GIT_MIN" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "step=local reason=git-floor-invalid"
[[ "$CPU_FLOOR" =~ ^[0-9]+$ && "$RAM_FLOOR_GB" =~ ^[0-9]+$ && "$PATH_PREFIX" =~ ^[A-Za-z0-9_.:/\$-]+$ ]] \
  || fail "step=local reason=scheduler-facts-invalid"
WARM_STEP="skipped (no --targets)"
[[ -n "$TARGETS" ]] && WARM_STEP="cd ${REMOTE_FOUNDRY} && bash scripts/warm-oss-farm.sh up --targets ${TARGETS}"
CREDS_STEP="skipped (no --with-creds)"
((WITH_CREDS == 1)) && CREDS_STEP="node scripts/kovo-pool-sync.mjs --nodes ${TARGET} --with-creds --with-image --branch ${GUARDIAN_BRANCH}"
# Canonical state root (never KOVO_STATE_DIR), the path cli-lab-seed reads on every node.
# shellcheck disable=SC2016 # JavaScript source, not shell
CANONICAL_STATE_DIR="$(node --input-type=module -e '
const { resolveKovoStateDir } = await import(process.argv[1])
console.log(resolveKovoStateDir({ HOME: process.env.HOME }))
' "$SCRIPT_DIR/lib/kovo-state-dir.mts")" || fail "step=local reason=state-dir-unresolved"
FROZEN_BLIND_TARGETS="$CANONICAL_STATE_DIR/frozen-blind-targets.json"

frozen_targets_warning() {
  [[ -s "$FROZEN_BLIND_TARGETS" ]] || emit "WARN ${FROZEN_BLIND_TARGETS} missing on this coordinator;" \
    "--with-creds cannot sync it (mode 0600) and lab admission on node=${NAME} fails closed"
}

print_plan() {
  emit "PLAN node=${NAME} host=${TARGET} pool-config=${POOL_CONFIG} foundry-dir=${FOUNDRY_DIR}"
  emit "  1. preflight  ssh -o BatchMode=yes ${TARGET} (PATH+=${PATH_PREFIX}): cpus>=${CPU_FLOOR}, ram>=${RAM_FLOOR_GB}G," \
    "docker info, node>=${NODE_MIN}, git>=${GIT_MIN}, rsync, claude, linger, /dev/kvm rw, ~/.npmrc, uv.toml;" \
    "system qemu-system-x86_64, btrfs/reflink CoW (advisory); rootless podman + cgroup v2 memory/cpu/pids delegation + userns + subuid/subgid" \
    "-> sandboxRuntime (advisory, print-only REMEDIATE)"
  emit "  2. bootstrap  mkdir+chmod 700 ${REMOTE_REPO} ${REMOTE_FOUNDRY} ${REMOTE_DATA}/credentials;" \
    "git init -b ${GUARDIAN_BRANCH:-<default>}/${FOUNDRY_BRANCH:-<default>} where absent;" \
    "git-bundle sync guardian ${REF}@${GUARDIAN_SHA:0:12} -> ${REMOTE_REPO}, foundry ${FOUNDRY_REF}@${FOUNDRY_SHA:0:12} -> ${REMOTE_FOUNDRY}" \
    "(scripts/sync-warm-farm.sh, committed history only);" \
    "headless GUI hygiene: disable ${GUI_HYGIENE_UNITS[*]}; pkill -x ${GUI_HYGIENE_PROCS[*]}" \
    "(skipped for interactive nodes and this coordinator)"
  emit "  3. deps       npm ci iff node_modules missing or package-lock.json sha256 changed;" \
    "npm ci --prefix worker iff worker/node_modules/just-bash missing or worker/package-lock.json sha256 changed;" \
    "build kovo-worker:v4 iff missing or kovo.worker.source_hash != worker/ hash;" \
    "scripts/lib/kovo-bench-slice.sh (kovo.slice 8:1 CPUWeight + rootless Podman Slice=kovo-bench.slice);" \
    "unpack the SHA-256-verified snapshot-host bundle into ~/.kovo/vm (no sudo; failure only WARNs)"
  emit "  4. node-check scripts/sync-warm-farm.sh --host ${TARGET} --checks-only --browser-parity --preflight" \
    "(PREFLIGHT_FAILED -> NOT_READY)"
  emit "  5. creds      ${CREDS_STEP}"
  if ((WITH_CREDS == 1)); then
    emit "               sync ${CANONICAL_STATE_DIR}/{frozen-blind-targets,oss-corpus-manifest}.json when present (0600)"
  fi
  emit "  6. register   atomic temp-file+rename upsert of node ${NAME} into ${POOL_CONFIG};" \
    "ship ${TARGET}:${OWN_REGISTRY} = {\"nodes\": [own entry]} (0600; nodeRole -> headless)"
  emit "  7. warm-farm  ${WARM_STEP}"
  emit "  8. verify     readback (HEAD == refs/heads/<branch>) -> NODE | CPUS | RAM | DOCKER | GUARDIAN | FOUNDRY | REGISTERED"
}

if ((DRY_RUN == 1)); then
  print_plan
  [[ -n "$GUARDIAN_SHA" ]] || emit "WARN guardian ref '${REF}' does not resolve in ${REPO_DIR}; a live run fails at step 2"
  [[ -n "$FOUNDRY_SHA" ]] || emit "WARN foundry ref '${FOUNDRY_REF}' does not resolve in ${FOUNDRY_DIR}; a live run fails at step 2"
  frozen_targets_warning
  register plan
  emit "ENTRY ${REG_JSON}"
  OWN_REGISTRY_DOC="$(own_registry doc)" || exit 1
  emit "NODE_REGISTRY plan host=${TARGET} path=${OWN_REGISTRY} mode=0600 doc=${OWN_REGISTRY_DOC}"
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
# Remote layout assignments + the shared checkout-entry primitive (scripts/lib/remote-checkout-enter.sh, verbatim): the
# preamble of every step that touches the node's dirs. Every git call there runs after `kovo_checkout_enter <dir>`.
ENTER_LIB="$SCRIPT_DIR/lib/remote-checkout-enter.sh"
[[ -r "$ENTER_LIB" ]] || fail "node=${NAME} step=local reason=checkout-primitive-missing path=${ENTER_LIB}"
DIRS_SH="repo_dir=$(remote_dir_sh "$REMOTE_REPO") foundry_dir=$(remote_dir_sh "$REMOTE_FOUNDRY") data_dir=$(remote_dir_sh "$REMOTE_DATA")
$(cat "$ENTER_LIB")"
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
uid="$(id -u)"
if ! command -v podman >/dev/null 2>&1; then echo podman=missing
else
  case "$(timeout 30 podman info --format "{{.Host.Security.Rootless}}" 2>/dev/null)" in
    true) echo podman=rootless ;; false) echo podman=rootful ;; *) echo podman=down ;;
  esac
fi
if [ "$(stat -f -c %T /sys/fs/cgroup 2>/dev/null)" = cgroup2fs ]; then echo cgroup=v2; else echo cgroup=v1; fi
ctl="$(cat "/sys/fs/cgroup/user.slice/user-$uid.slice/user@$uid.service/cgroup.controllers" 2>/dev/null || true)"
printf "cgroup_delegate=%s\n" "$(echo $ctl | tr " " ",")"
mu="$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo 0)"
uc="$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo 1)"
if [ "$mu" -gt 0 ] 2>/dev/null && [ "$uc" = 1 ]; then echo userns=enabled; else echo userns=disabled; fi
if grep -Eq "^($u|$uid):" /etc/subuid 2>/dev/null && grep -Eq "^($u|$uid):" /etc/subgid 2>/dev/null
then echo subids=allocated; else echo subids=missing; fi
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
if [[ "$GIT_V" =~ ^([0-9]+\.[0-9]+(\.[0-9]+)?) ]]; then
  git_v="${BASH_REMATCH[1]}" && [[ "$git_v" == *.*.* ]] || git_v+=".0" # sort -V: 2.48 < 2.48.0
  lowest="$(printf '%s\n%s\n' "$git_v" "$GIT_MIN" | sort -V | head -n1)"
  [[ "$lowest" == "$GIT_MIN" ]] || problems+=("git-${GIT_V}-below-${GIT_MIN}")
else
  problems+=("git-missing")
fi
[[ "$CLAUDE" == "ok" ]] || problems+=("claude-missing")
[[ "$NPMRC" == "ok" ]] || problems+=("npmrc-missing(ignore-scripts=true,min-release-age=7)")
[[ "$UVTOML" == "ok" ]] || problems+=("uv-toml-missing(exclude-newer)")
[[ "$RSYNC" == "ok" ]] || { problems+=("rsync-missing"); pkgs+=(rsync); }
case "$KVM" in
  rw) ;;
  denied) problems+=("kvm-not-rw"); groups+=(kvm) ;;
  *) problems+=("kvm-absent"); root_fix+=("(sudo modprobe kvm_intel || sudo modprobe kvm_amd)") ;;
esac
[[ "$LINGER" == "yes" ]] || { problems+=("linger-off"); root_fix+=("sudo loginctl enable-linger ${RUSER}"); }
((${#groups[@]} == 0)) || root_fix=("sudo usermod -aG $(IFS=,; echo "${groups[*]}") ${RUSER}" "${root_fix[@]}")
case "$PKG" in
  pacman) pkg_install="pacman -S --needed --noconfirm" ;;
  apt-get) pkg_install="apt-get install -y" ;;
  dnf) pkg_install="dnf install -y" ;;
  *) pkg_install="<package-manager> install" ;;
esac
((${#pkgs[@]} == 0)) || root_fix=("sudo ${pkg_install} ${pkgs[*]}" "${root_fix[@]}")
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
# Snapshot forks run the pinned bundle of step 3; the scheduler's `kvm` capability probe gates jobs that need this one.
[[ "$QEMU" == "ok" ]] || emit "WARN node=${NAME} no system qemu-system-x86_64; the release VM smoke cannot run there"
if ((${#root_fix[@]} > 0)); then
  emit "REMEDIATE node=${NAME} root-only prerequisites missing; run this once, then re-run pool-join:"
  fix="$(printf '%s && ' "${root_fix[@]}")"
  printf "ssh -t %s '%s'\n" "$TARGET" "${fix% && }"
fi
# SANDBOX-RULE runtime (advisory, never fatal): pool-registry classifies the probe; gaps become print-only fixes.
# shellcheck disable=SC2016 # JavaScript source, not shell
SANDBOX_JS='
import { pathToFileURL } from "node:url"
const [registryPath, probeText] = process.argv.slice(1)
const { classifySandboxRuntime, parseSandboxProbe, sandboxGaps } = await import(pathToFileURL(registryPath).href)
const pair = (l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]
const kv = Object.fromEntries(probeText.split("\n").filter((l) => l.includes("=")).map(pair))
const probe = parseSandboxProbe(kv)
console.log(`${classifySandboxRuntime(probe)} ${sandboxGaps(probe).join(",") || "none"}`)
'
SANDBOX_OUT="$(node --input-type=module -e "$SANDBOX_JS" "$SCRIPT_DIR/lib/pool-registry.mts" "$REMOTE_OUT")" \
  || fail "node=${NAME} step=preflight reason=sandbox-classify-failed"
read -r SANDBOX_RUNTIME SANDBOX_GAPS <<<"$SANDBOX_OUT"
emit "SANDBOX node=${NAME} runtime=${SANDBOX_RUNTIME} podman=$(kv podman) cgroup=$(kv cgroup)" \
  "cgroup_delegate=$(kv cgroup_delegate) userns=$(kv userns) subids=$(kv subids) gaps=${SANDBOX_GAPS}"
rootless_fix=() rootless_notes=() delegate_fix=0
delegate_conf=/etc/systemd/system/user@.service.d/delegate.conf
userns_conf=/etc/sysctl.d/90-kovo-userns.conf userns_keys="user.max_user_namespaces=28633\\nkernel.unprivileged_userns_clone=1"
IFS=, read -r -a sandbox_gaps <<<"$SANDBOX_GAPS"
for gap in "${sandbox_gaps[@]}"; do
  case "$gap" in
    none) ;;
    podman-missing) rootless_fix+=("sudo ${pkg_install} podman") ;;
    podman-down) rootless_fix+=("podman system migrate") ;;
    podman-rootful) rootless_notes+=("podman runs rootful: enroll the node through a non-root ssh user") ;;
    cgroup-v1) rootless_notes+=("cgroup v1: boot with systemd.unified_cgroup_hierarchy=1, then re-run pool-join") ;;
    delegate-missing-*) delegate_fix=1 ;;
    userns-disabled)
      rootless_fix+=("printf \"${userns_keys}\\n\" | sudo tee ${userns_conf} >/dev/null")
      rootless_fix+=("sudo sysctl -e --system >/dev/null")
      ;;
    subids-missing) rootless_fix+=("sudo usermod --add-subuids 100000-165535 --add-subgids 100000-165535 ${RUSER}") ;;
    *) rootless_notes+=("unrecognised sandbox gap ${gap}") ;;
  esac
done
if ((delegate_fix == 1)); then
  rootless_fix+=("sudo mkdir -p ${delegate_conf%/*}")
  rootless_fix+=("printf \"[Service]\\nDelegate=cpu memory pids\\n\" | sudo tee ${delegate_conf} >/dev/null")
  rootless_fix+=("sudo systemctl daemon-reload")
  rootless_notes+=("Delegate= applies to new user managers: end every ${RUSER} session (or reboot) after the fix")
fi
if ((${#rootless_fix[@]} + ${#rootless_notes[@]} > 0)); then
  emit "REMEDIATE node=${NAME} rootless sandbox incomplete (gaps=${SANDBOX_GAPS}); untrusted targets are refused on" \
    "runtime=${SANDBOX_RUNTIME}. Print-only (pool-join never runs it); run once, then re-run pool-join:"
  for note in "${rootless_notes[@]}"; do emit "  NOTE ${note}"; done
  if ((${#rootless_fix[@]} > 0)); then
    fix="$(printf '%s && ' "${rootless_fix[@]}")"
    emit "  FIX $(printf "ssh -t %s '%s'" "$TARGET" "${fix% && }")" # advisory: never the ONE fatal root-only line
  fi
fi
((${#problems[@]} == 0)) || fail "node=${NAME} step=preflight reason=$(IFS=,; echo "${problems[*]}")"

# Headless GUI hygiene (part of step 2): desktop daemons burn CPU on a headless worker. Exact unit / process names
# only (pkill -x matches the 15-char comm, so a longer daemon is covered by its unit); Hyprland goes last.
register plan # read-only: REG_INTERACTIVE from the node's registry entry (a fresh node is headless)
COORD_MACHINE_ID="$(cat /etc/machine-id 2>/dev/null || true)"
[[ "$COORD_MACHINE_ID" =~ ^[0-9a-f]{32}$ ]] || COORD_MACHINE_ID=""
# shellcheck disable=SC2016 # $vars expand on the REMOTE host
GUI_HYGIENE_SH="gui_units='${GUI_HYGIENE_UNITS[*]}' gui_procs='${GUI_HYGIENE_PROCS[*]}'
coord_mid='${COORD_MACHINE_ID}' interactive='${REG_INTERACTIVE}'"'
gui_hygiene() { # fail-open: every mutation is best-effort; prints gui_hygiene=<status> + stop counters
  if [ "$interactive" = 1 ]; then echo gui_hygiene=skipped-interactive; return 0; fi
  mid="$(cat "${KOVO_MACHINE_ID_FILE:-/etc/machine-id}" 2>/dev/null || true)"
  if [ -z "$coord_mid" ] || [ -z "$mid" ] || [ "$mid" = "$coord_mid" ]; then echo gui_hygiene=skipped-coordinator; return 0; fi
  units=0 procs=0 uid="$(id -u)"
  if command -v systemctl >/dev/null 2>&1; then
    export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$uid}"
    for u in $gui_units; do
      if systemctl --user is-enabled --quiet "$u" 2>/dev/null || systemctl --user is-active --quiet "$u" 2>/dev/null; then
        if systemctl --user disable --now "$u" >/dev/null 2>&1; then units=$((units + 1)); fi
      fi
    done
  fi
  if command -v pkill >/dev/null 2>&1; then
    for p in $gui_procs; do
      if pkill -x -u "$uid" -- "$p" >/dev/null 2>&1; then procs=$((procs + 1)); fi
    done
  fi
  printf "gui_hygiene=checked\ngui_units_stopped=%s\ngui_procs_stopped=%s\n" "$units" "$procs"
}
gui_hygiene || echo gui_hygiene=failed'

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
refuse() { echo "pool-join: FAILED step=bootstrap reason=$KOVO_CHECKOUT_ERR key=$1 dir=$2" >&2; exit "$3"; }
init_checkout() { # $1 = repo|foundry, $2 = branch the sync lands on ("" = the default branch), $3 = checkout dir
  # Entered through the primitive: a dir that is (or contains) $HOME is refused (rc 6, never a git init / sync over the
  # node home) and discovery never adopts an enclosing repo; a dir that is not yet its own repo (rc 4) gets its own
  # `git init` and is re-entered, so it is verified as its own repo root before anything else runs.
  rc=0; kovo_checkout_enter "$3" || rc=$?
  if [ "$rc" = 4 ]; then
    if [ -n "$2" ]; then git init -q -b "$2"; else git init -q; fi
    kovo_checkout_enter "$3" || refuse "$1" "$3" $?
    echo "$1=initialized"; return 0
  fi
  [ "$rc" = 0 ] || refuse "$1" "$3" "$rc"
  cur="$(git symbolic-ref -q HEAD || true)"
  if [ -n "$2" ] && [ -n "$cur" ] && [ "$cur" != "refs/heads/$2" ] && ! git show-ref --verify --quiet "refs/heads/$2"; then
    if git rev-parse --verify --quiet "HEAD^{commit}" >/dev/null; then git branch -m "${cur#refs/heads/}" "$2"
    else git symbolic-ref HEAD "refs/heads/$2"; fi
    echo "$1=realigned"; return 0
  fi
  echo "$1=existing"
}
init_checkout repo "$repo_branch" "$repo_dir"
init_checkout foundry "$foundry_branch" "$foundry_dir"
'"${GUI_HYGIENE_SH}"
remote_step bootstrap "$BOOTSTRAP_SH"
emit "BOOTSTRAP node=${NAME} repo=$(kv repo) foundry=$(kv foundry) dirs=700"
emit "GUI_HYGIENE node=${NAME} status=$(kv gui_hygiene) units_stopped=$(kv gui_units_stopped)" \
  "procs_stopped=$(kv gui_procs_stopped)"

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

# 3. deps: npm ci on lockfile change under the shared install lock (pool-sync-deps REMOTE_DEPS_INSTALL_SH), worker
# image on worker/ source-hash change.
DEPS_INSTALL_SH="$(node --input-type=module -e 'const { pathToFileURL } = await import("node:url")
process.stdout.write((await import(pathToFileURL(process.argv[1]).href)).REMOTE_DEPS_INSTALL_SH)' \
  "$SCRIPT_DIR/lib/pool-sync-deps.mts")" || fail "node=${NAME} step=deps reason=install-script-unresolved"
DEPS_SH=": pool-join:deps
${DIRS_SH}"'
set -e; kovo_checkout_enter "$repo_dir" || exit $?
'"${DEPS_INSTALL_SH}"'
want="$(bash scripts/worker-source-hash.sh --print-hash)"
have="$(docker image inspect -f "{{ index .Config.Labels \"kovo.worker.source_hash\" }}" kovo-worker:v4 2>/dev/null || true)"
if [ "$have" = "$want" ]; then echo image=fresh; else bash scripts/worker-source-hash.sh --tag kovo-worker:v4 --tag kovo-worker:local >&2; echo image=built; fi
echo "worker_hash=$want"
if bash scripts/pool-join.sh --unpack-snapshot-host >&2; then echo snapshot_host=unpacked; else echo snapshot_host=failed; fi
bash scripts/lib/kovo-bench-slice.sh'
remote_step deps "$DEPS_SH"
WORKER_HASH="$(kv worker_hash)"
emit "DEPS node=${NAME} npm=$(kv npm) worker_npm=$(kv worker_npm) image=$(kv image) worker_hash=${WORKER_HASH:0:12}"
emit "BENCH_SLICE node=${NAME} slice=$(kv bench_slice) gate_floor=$(kv gate_floor) changed=$(kv changed)" \
  "containers_conf=$(kv containers_conf) daemon_reload=$(kv daemon_reload)"
case "$(kv daemon_reload)" in ok | skipped) ;; *) emit "WARN node=${NAME} user systemd not reloaded; slice config applies next login" ;; esac

emit "SNAPSHOT_HOST node=${NAME} bundle=$(kv snapshot_host)"
[[ "$(kv snapshot_host)" != "failed" ]] || emit "WARN node=${NAME} snapshot-host bundle not unpacked; cold Docker only"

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

# 5. creds (optional): let pool-sync verify credentials and both manifests before the node is registered.
if ((WITH_CREDS == 1)); then
  frozen_targets_warning
  cr_rc=0
  foundry_root="$(cd "$FOUNDRY_DIR" && pwd)" || fail "node=${NAME} step=creds reason=foundry-dir-unresolved"
  (cd "$REPO_DIR" && KOVO_SSH_BIN="$SSH_BIN" KOVO_SYNC_REPO="$PWD" KOVO_FOUNDRY_DIR="$foundry_root" \
    node "$SCRIPT_DIR/kovo-pool-sync.mjs" --nodes "$TARGET" --with-creds --with-image \
    --branch "$GUARDIAN_BRANCH" </dev/null >&2) || cr_rc=$?
  emit "CREDS node=${NAME} status=$([[ $cr_rc == 0 ]] && echo synced || echo failed) rc=${cr_rc}"
  ((cr_rc == 0)) || { emit "NOT_READY node=${NAME} step=creds missing=creds-sync (not registered)"; exit 1; }
fi

# 6. register
register write
emit "REGISTER status=${REG_STATUS} node=${NAME} host=${TARGET} nodes=${REG_NODES} seeded=${REG_SEEDED} written=${REG_WRITTEN} pool-config=${POOL_CONFIG}"
emit "ENTRY ${REG_JSON}"
OWN_REGISTRY_SH="$(own_registry script)" || exit 1
remote_step registry-ship "$OWN_REGISTRY_SH"
emit "NODE_REGISTRY node=${NAME} host=${TARGET} path=${OWN_REGISTRY} probe=$(kv NODE_REGISTRY)"
[[ "$(kv NODE_REGISTRY)" == *" 600" ]] || fail "node=${NAME} step=registry-ship reason=unverified"
sandbox_pool_report
shadow_warning

# 7. warm-farm (optional)
if [[ -n "$TARGETS" ]]; then
  remote_step warm-farm ": pool-join:warm-farm
${DIRS_SH}
set -e; kovo_checkout_enter \"\$foundry_dir\" || exit \$?; bash scripts/warm-oss-farm.sh up --targets ${TARGETS} >&2; echo warm=up"
  emit "WARM_FARM node=${NAME} targets=${TARGETS} status=$(kv warm)"
fi

# 8. verify
VERIFY_SH=": pool-join:verify
${DIRS_SH}"'
# Read-only, but still each in its own subshell entered through the primitive (never the HEAD of an enclosing repo).
checkout_head() { kovo_checkout_enter "$1" 2>/dev/null && git rev-parse --verify --quiet "HEAD^{commit}" || echo none; }
checkout_branch() { kovo_checkout_enter "$1" 2>/dev/null && { git symbolic-ref -q HEAD || echo detached; } || echo none; }
printf "guardian=%s\nfoundry=%s\n" "$(checkout_head "$repo_dir")" "$(checkout_head "$foundry_dir")"
printf "guardian_head=%s\nfoundry_head=%s\n" "$(checkout_branch "$repo_dir")" "$(checkout_branch "$foundry_dir")"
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
