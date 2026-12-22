#!/usr/bin/env node
/**
 * sync-remote-main: incremental post-merge sync of refs/heads/<branch> to every remote pool node
 * (KOVO_COMPUTE_POOL / compute-pool.json / DEFAULT_POOL, via pool-scheduler.mjs). Per node:
 *   1. ONE ssh call reads the remote branch SHA, checked-out ref, and recorded package-lock hashes.
 *   2. equal -> UP_TO_DATE; remote ancestor -> incremental bundle `^remote target`; remote unknown or
 *      missing -> full bundle; remote ahead -> REMOTE_AHEAD (never rewinds); diverged -> DIVERGED (--force).
 *   3. scp bundle, `git fetch --force <bundle> ...:refs/remotes/local-sync/<branch>`, CAS on the branch ref
 *      (a concurrent remote move fails closed: remote_moved), then move the WORKING TREE: `reset --hard` when the
 *      branch is checked out; a clean, fast-forward detached HEAD is re-attached (`checkout -B <branch>`), also when
 *      the ref is already current but HEAD is stale (mode=reattach, no bundle). Dirty / non-fast-forward detached
 *      HEAD -> SYNC_DETACHED; HEAD on another named branch -> SYNC_WORKTREE_STALE. Every applied sync asserts
 *      `HEAD == target` remotely, so SYNCED / UP_TO_DATE always mean the checkout itself runs the target commit.
 *   4. Detached, non-fatal `sandbox-dev npm ci` (else `npm ci --ignore-scripts`) ONLY when a lockfile hash drifted;
 *      success re-records `<git-dir>/kovo-sync-deps` and pool-join's `node_modules/.kovo-pool-join-lock.sha256`.
 * Scratch: the local bundle under resolveKovoTmpDir() (never /tmp); the remote copy under the node's scratch dir
 * (registry `layout.tmp`, else its `${KOVO_TMPDIR:-~/.cache/kovo/tmp}`; kovo-paths), never inside the remote `$GIT_DIR`.
 * Checkout entry: every remote script ships scripts/lib/remote-checkout-enter.sh verbatim and enters the repo only through
 * `kovo_checkout_enter` (git discovery pinned to the checkout, never an enclosing repo nor the node $HOME); a refusal
 * fails closed with its typed reason (remote_repo_missing / remote_checkout_contains_home / ..._toplevel_mismatch).
 * Targets: `--host` still consults the registry (its layout / repo), falling back to the canonical layout.
 * A per-host lockfile coalesces back-to-back merges (busy -> COALESCED + pending request, re-synced by the
 * holder). `--async` re-spawns detached (-> sync-remote.log). Exit: 0 ok/skip, 1 host error, 2 usage.
 * Low priority: the heavy git work (local `git bundle create` via `lowPriorityArgv`; remote `git fetch`,
 * `reset --hard`, and the detached `npm ci` via `$LP` in the apply script) runs under `nice -n 10 ionice -c 2 -n 7`
 * when those tools exist (bare command otherwise), so background syncs never spike interactive latency.
 * Bounded: every ssh/scp/git step has a SYNC_STEP_TIMEOUT_MS wall clock and ssh keepalives (a silent peer drops in
 * ~60s), and the host lock is heartbeated before each step.
 */
import { spawn } from 'node:child_process'
import { accessSync, constants as fsConstants } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, realpathSync } from 'node:fs'
import { rmSync, statSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  PoolConfigError,
  REMOTE_PATH_PREFIX,
  loadPoolConfig,
  remotePathExpr,
  shellQuote,
  validateBranchName,
  validateRemoteRepoDir,
  validateSha,
} from './pool-scheduler.mjs'
import { bootIdentity, ownerAlive } from './lib/boot-safe-lock.mts'
import { createLockFile, readLockFile, removeLockIf, replaceLockIf } from './lib/file-lock.mts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { findRemoteNode, remoteLayoutDir, remoteTmpExpr, resolveLocalPath } from './lib/kovo-paths.mts'
// One installer per tree: the coordinator's root-deps repair runs the same command under the same lock.
import { NPM_INSTALL_LOCK, REMOTE_NPM_CI_SH, ROOT_DEPS_STAMP, npmInstallLockReapSh } from './lib/pool-sync-deps.mts'
import { BUILD_INPUT_RE_SRC } from './lib/build-inputs.mts'
import { BUILD_SHA_STAMP, REMOTE_DEFERRED_GC_SH, TRANSIENT_FETCH_GIT_CONFIG_SH } from './lib/remote-bundle-fetch.mts'
import { remoteBuildInstallLines } from './lib/remote-bundle-fetch.mts'

export const USAGE_EXIT_CODE = 2
export const DEFAULT_CONNECT_TIMEOUT_SEC = 4
export const STALE_LOCK_MS = 10 * 60_000
/** Hard wall clock per ssh/scp/git step, below STALE_LOCK_MS: the holder heartbeats its lock before every step, so a
 * live sync never looks stale to a peer, and a hung step fails (`timedOut`) instead of pinning the lock forever. */
export const SYNC_STEP_TIMEOUT_MS = 8 * 60_000
export const MAX_COALESCE_ROUNDS = 5
export const LOCK_FILES = Object.freeze(['package-lock.json', 'worker/package-lock.json'])
/** Build stamp: one definition in scripts/lib/remote-bundle-fetch.mts (merge-batch reads it here). */
export { BUILD_SHA_STAMP }
const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
/** Remote `$GIT_DIR` from the query: absolute, shell/scp-safe charset (it names the remote bundle path). */
const REMOTE_GIT_DIR_RE = /^\/[A-Za-z0-9._/+-]+$/
/** pool-join.sh's root-lockfile stamp (sha256 of package-lock.json), refreshed after a root install. */
const POOL_JOIN_NPM_STAMP_SH = `mkdir -p node_modules && sha256sum package-lock.json | cut -d" " -f1 > ${ROOT_DEPS_STAMP}`
const SCRIPT_PATH = fileURLToPath(import.meta.url)
/** The shared remote checkout-entry primitive (POSIX sh, defines `kovo_checkout_enter`), shipped verbatim. */
const REMOTE_CHECKOUT_ENTER_SH = readFileSync(new URL('./lib/remote-checkout-enter.sh', import.meta.url), 'utf8').trimEnd()
/** Apply-script exit when the checkout entry is refused (the typed reason is its `checkout_enter=` stderr line). */
const APPLY_ENTER_REFUSED_EXIT = 8
/** `git -c` arg skipping repo hooks (main-guard reference-transaction) on host-managed mirror ref updates. */
const NO_HOOKS_GIT_CONFIG_SH = '-c core.hooksPath=/dev/null'
/** Entry refusals that mean "no checkout there" (the rest are unsafe checkouts: contains $HOME, foreign repo root). */
const ENTER_MISSING = new Set(['checkout-missing', 'checkout-not-repo'])
const USAGE = `usage: node scripts/sync-remote-main.mjs [--sha <sha>] [--branch main] [--host <host>] [--remote-repo <path>] [--async] [--dry-run] [--force] [--json]\n`

export function stateDir(env = process.env) {
  return resolveLocalPath('state', { node: null, env })
}

export function parseArgs(argv) {
  const opts = { branch: 'main', async: false, dryRun: false, force: false, json: false, help: false }
  const takes = { '--sha': 'sha', '--branch': 'branch', '--host': 'host', '--remote-repo': 'remoteRepo' }
  const flags = { '--async': 'async', '--dry-run': 'dryRun', '--force': 'force', '--json': 'json', '-h': 'help', '--help': 'help' }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (flags[a]) opts[flags[a]] = true
    else if (!takes[a]) throw new PoolConfigError(`unknown argument ${JSON.stringify(a)}`)
    else if (i + 1 >= argv.length) throw new PoolConfigError(`${a} requires a value`)
    else opts[takes[a]] = argv[++i]
  }
  validateBranchName(opts.branch)
  if (opts.sha !== undefined) validateSha(opts.sha, '--sha')
  if (opts.host !== undefined && !HOST_RE.test(opts.host)) throw new PoolConfigError(`invalid --host ${JSON.stringify(opts.host)}`)
  if (opts.remoteRepo !== undefined) validateRemoteRepoDir(opts.remoteRepo)
  return opts
}

/**
 * Remote targets: --host narrows to that node (still read from the registry, so its layout applies; an unregistered
 * host gets the canonical layout), otherwise every non-local pool node. repo: --remote-repo > layout.repo > canonical.
 */
export function resolveTargets(opts, { env = process.env, loadPool = loadPoolConfig } = {}) {
  const registry = loadPool({ env })
  const nodes = opts.host
    ? [findRemoteNode(registry, opts.host) ?? { name: opts.host, host: opts.host, local: false }]
    : registry.filter((n) => !n.local)
  return nodes.map((n) => ({
    name: n.name,
    host: n.host ?? n.name,
    repoDir: remoteLayoutDir(n, 'repo', opts.remoteRepo ?? null),
    ...(n.layout?.tmp ? { tmpDir: n.layout.tmp } : {}),
  }))
}

/**
 * Default runner: { code, stdout, stderr, timedOut? }, never rejects. Past `timeoutMs` the child is SIGKILLed and the
 * step settles at once (code null, timedOut) even if a grandchild (scp's ssh) still holds the pipes.
 */
export function defaultRun(cmd, args, { env = process.env, timeoutMs = SYNC_STEP_TIMEOUT_MS } = {}) {
  return new Promise((r) => {
    let child
    try {
      child = spawn(cmd, args, { env, stdio: ['ignore', 'pipe', 'pipe'] })
    } catch (err) {
      r({ code: null, stdout: '', stderr: String(err?.code ?? err) })
      return
    }
    let [stdout, stderr] = ['', '']
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      for (const s of [child.stdout, child.stderr]) s.destroy()
      r({ code: null, stdout, stderr: `${stderr}\nstep_timeout after ${timeoutMs}ms`.slice(-4096), timedOut: true })
    }, timeoutMs)
    child.stdout.on('data', (c) => (stdout += c))
    child.stderr.on('data', (c) => (stderr = (stderr + c).slice(-4096)))
    child.on('error', (err) => (clearTimeout(timer), r({ code: null, stdout, stderr: String(err?.code ?? err) })))
    child.on('close', (code) => (clearTimeout(timer), r({ code, stdout, stderr })))
  })
}

/** ConnectTimeout bounds the handshake; keepalives (15s x 4) drop a peer that goes silent mid-step. */
const SSH_KEEPALIVE_OPTS = Object.freeze(['-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=4'])
const sshOpts = (sec) => ['-o', `ConnectTimeout=${sec}`, '-o', 'BatchMode=yes', ...SSH_KEEPALIVE_OPTS]

/** Remote shell prelude: `$LP` = `nice -n 10 ionice -c 2 -n 7` when both exist on the node, else empty. */
export const REMOTE_LOW_PRIORITY_SH =
  'LP=; command -v nice >/dev/null 2>&1 && command -v ionice >/dev/null 2>&1 && LP="nice -n 10 ionice -c 2 -n 7"'

const onPathCache = new Map()
/** PATH lookup for an executable, probed once per binary per process. */
function onPath(bin, env = process.env) {
  if (!onPathCache.has(bin)) {
    const hit = String(env.PATH ?? '')
      .split(delimiter)
      .some((dir) => {
        if (!dir) return false
        try {
          accessSync(join(dir, bin), fsConstants.X_OK)
          return true
        } catch (err) {
          if (err?.code !== 'ENOENT' && err?.code !== 'EACCES' && err?.code !== 'ENOTDIR') throw err
          return false // not executable in this PATH entry; keep looking
        }
      })
    onPathCache.set(bin, hit)
  }
  return onPathCache.get(bin)
}

/** `{ cmd, args }` prefixed with `nice -n 10` / `ionice -c 2 -n 7` (each only when on PATH, Linux only). */
export function lowPriorityArgv(cmd, args, { platform = process.platform, has = onPath } = {}) {
  if (platform !== 'linux') return { cmd, args }
  const prefix = [...(has('nice') ? ['nice', '-n', '10'] : []), ...(has('ionice') ? ['ionice', '-c', '2', '-n', '7'] : [])]
  return prefix.length ? { cmd: prefix[0], args: [...prefix.slice(1), cmd, ...args] } : { cmd, args }
}

/** `BUILD=<stamp of the checkout's build/>` (empty = none): read by the query and after every apply. */
const BUILD_STAMP_ECHO_SH = `echo "BUILD=$(head -n1 ${BUILD_SHA_STAMP} 2>/dev/null | tr -d '[:space:]')"`

export function buildQueryScript({ repoDir, branch, tmpDir = null }) {
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    REMOTE_CHECKOUT_ENTER_SH,
    `kovo_checkout_enter ${remotePathExpr(repoDir)} 2>/dev/null || { echo "REPO=$KOVO_CHECKOUT_ERR"; exit 0; }`,
    'echo REPO=ok',
    `echo "SHA=$(git rev-parse -q --verify ${shellQuote(`refs/heads/${branch}^{commit}`)} || echo none)"`,
    'echo "CHECKED_OUT=$(git symbolic-ref -q HEAD || echo detached)"',
    'echo "GIT_DIR=$(git rev-parse --absolute-git-dir)"',
    // Bundle staging dir: the node's scratch root (created here), never the repo's $GIT_DIR.
    `T=${remoteTmpExpr(tmpDir ? { tmp: tmpDir } : {})}; mkdir -p "$T" && echo "TMP=$T"`,
    'echo "HEAD=$(git rev-parse -q --verify \'HEAD^{commit}\' || echo none)"',
    BUILD_STAMP_ECHO_SH,
    // Tracked edits only (untracked build/ + node_modules links are expected); a failing status is never "clean".
    'ST="$(git status --porcelain --untracked-files=no 2>/dev/null)" &&',
    '  { [ -z "$ST" ] && echo CLEAN=yes || echo CLEAN=no; } || echo CLEAN=unknown',
    'S="$(git rev-parse --git-dir)/kovo-sync-deps"',
    // Recorded hashes = stamp from the last successful npm ci, else the installed tree's lockfiles.
    `if [ -s "$S" ]; then echo "DEPS=$(cat "$S")"; else echo "DEPS=${LOCK_FILES.map((f) => `$(git hash-object ${shellQuote(f)} 2>/dev/null || echo none)`).join(',')}"; fi`,
  ].join('\n')
}

export function parseQuery(stdout) {
  const kv = Object.fromEntries(String(stdout).split('\n').map((l) => l.trim().match(/^([A-Z_]+)=(.*)$/)).filter(Boolean).map((m) => [m[1], m[2]]))
  if (/^checkout-[a-z-]+$/.test(kv.REPO ?? '')) return { repo: 'refused', reason: kv.REPO }
  if (kv.REPO !== 'ok') return null
  const sha = /^[0-9a-f]{40}$/.test(kv.SHA ?? '') ? kv.SHA : null
  const deps = (kv.DEPS ?? '').split(',')
  const safeDir = (v) => (REMOTE_GIT_DIR_RE.test(v ?? '') && !v.split('/').includes('..') ? v : null)
  const gitDir = safeDir(kv.GIT_DIR)
  const head = /^[0-9a-f]{40}$/.test(kv.HEAD ?? '') ? kv.HEAD : null
  const checkedOut = kv.CHECKED_OUT ?? 'detached'
  const tmp = kv.TMP === undefined ? {} : { tmpDir: safeDir(kv.TMP) }
  const build = kv.BUILD === undefined ? {} : { build: parseBuildStamp(kv.BUILD) }
  const lockHashes = LOCK_FILES.map((_, i) => deps[i] || 'none')
  return { repo: 'ok', sha, checkedOut, head, clean: kv.CLEAN === 'yes', gitDir, ...tmp, ...build, deps: lockHashes }
}

/** A `BUILD=` value: the full sha the remote build/ was stamped with, else null (absent / malformed stamp). */
const parseBuildStamp = (v) => (/^[0-9a-f]{40}$/.test(v ?? '') ? v : null)

/** Can the remote working tree be moved to the target? null = yes, else the fail-closed error code. */
function worktreeBlocker(remote, branch) {
  if (remote.checkedOut === `refs/heads/${branch}`) return null
  if (remote.checkedOut !== 'detached') return 'SYNC_WORKTREE_STALE' // another named (agents/*) branch: never moved
  return remote.clean ? null : 'SYNC_DETACHED'
}

/** Typed result error for a refused checkout entry (`checkout-contains-home` -> `remote_checkout_contains_home`). */
const enterError = (reason) => (ENTER_MISSING.has(reason) ? 'remote_repo_missing' : `remote_${reason.replaceAll('-', '_')}`)

/** Apply-script result -> result error (6/7 = the in-script worktree guards, 8 = checkout entry refused). */
function applyError({ code, stderr }) {
  if (code === APPLY_ENTER_REFUSED_EXIT) return enterError(/^checkout_enter=(checkout-[a-z-]+) /m.exec(stderr)?.[1] ?? 'checkout-refused')
  if (code === 5) return 'remote_moved'
  if (code === 6) return 'SYNC_DETACHED'
  if (code === 7) return 'SYNC_WORKTREE_STALE'
  return 'apply_failed'
}

/** Decide UP_TO_DATE / incremental / full / skip from remote + local ancestry. */
export async function planSync({ remote, targetSha, repoRoot, run, force = false }) {
  if (remote.sha === targetSha) return { status: 'UP_TO_DATE' }
  if (!remote.sha) return { status: 'SYNC', mode: 'full', prereq: null }
  const git = (...a) => run('git', ['-C', repoRoot, ...a])
  if ((await git('cat-file', '-e', `${remote.sha}^{commit}`)).code !== 0) return { status: 'SYNC', mode: 'full', prereq: null }
  if ((await git('merge-base', '--is-ancestor', remote.sha, targetSha)).code === 0) return { status: 'SYNC', mode: 'incremental', prereq: remote.sha }
  if ((await git('merge-base', '--is-ancestor', targetSha, remote.sha)).code === 0) return { status: 'REMOTE_AHEAD' }
  if (!force) return { status: 'DIVERGED' }
  const mb = await git('merge-base', remote.sha, targetSha)
  const base = mb.stdout.trim()
  return /^[0-9a-f]{40}$/.test(base) ? { status: 'SYNC', mode: 'incremental', prereq: base } : { status: 'SYNC', mode: 'full', prereq: null }
}

export async function localLockHashes({ repoRoot, targetSha, run }) {
  const out = []
  for (const f of LOCK_FILES) {
    const r = await run('git', ['-C', repoRoot, 'rev-parse', '-q', '--verify', `${targetSha}:${f}`])
    out.push(r.code === 0 ? r.stdout.trim() : 'none')
  }
  return out
}

export function depsDrift(local, remoteDeps) {
  return LOCK_FILES.map((_, i) => local[i] !== 'none' && local[i] !== remoteDeps[i])
}

/**
 * Remote apply script. `remoteBundle: null` = the branch ref is already at the target (stale detached HEAD only):
 * skip the fetch and re-attach straight to the target commit. The working tree only ever moves when HEAD is the
 * branch (`reset --hard`) or a clean detached ancestor of the target (`checkout -B`); anything else exits 6/7, and
 * the final guard exits 7 unless `HEAD == target`.
 */
export function buildApplyScript({ repoDir, branch, remoteBundle, bundleRef, oldSha, targetSha, checkedOut, drift, stamp }) {
  const br = shellQuote(`refs/heads/${branch}`)
  const onBranch = checkedOut === `refs/heads/${branch}`
  const src = remoteBundle ? shellQuote(`refs/remotes/local-sync/${branch}`) : shellQuote(targetSha)
  const enter = `kovo_checkout_enter ${remotePathExpr(repoDir)} || exit ${APPLY_ENTER_REFUSED_EXIT}`
  const fetch = remoteBundle
    ? [
        `B=${shellQuote(remoteBundle)}; trap 'rm -f "$B"' EXIT`,
        enter,
        `$LP git ${TRANSIENT_FETCH_GIT_CONFIG_SH} fetch --force -q "$B" ${shellQuote(`${bundleRef}:refs/remotes/local-sync/${branch}`)}`,
        `[ "$(git rev-parse ${src})" = ${shellQuote(targetSha)} ] || { echo sync_ref_mismatch >&2; exit 4; }`,
      ]
    : [enter]
  const stale = (code, tag) => `{ echo ${tag} >&2; exit ${code}; }`
  // Host-managed mirror of already-gated main: bundles never carry refs/notes/merge-gate, so a checkout with
  // core.hooksPath=.githooks would refuse the main ref update (main-guard). Bypass hooks on the ref moves only.
  const moveTree = onBranch
    ? [`$LP git ${NO_HOOKS_GIT_CONFIG_SH} reset -q --hard ${src}`]
    : [
        // Detached: only a clean, fast-forward HEAD is re-attached (never strands local commits or edits).
        `ST="$(git status --porcelain --untracked-files=no)"; [ -z "$ST" ] || ${stale(6, 'SYNC_DETACHED')}`,
        `git merge-base --is-ancestor HEAD ${src} || ${stale(6, 'SYNC_DETACHED')}`,
        `$LP git ${NO_HOOKS_GIT_CONFIG_SH} checkout -q -B ${shellQuote(branch)} ${src}`,
      ]
  const lines = [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    REMOTE_LOW_PRIORITY_SH,
    REMOTE_CHECKOUT_ENTER_SH,
    'set -e',
    ...fetch,
    // HEAD must still be the branch or detached (an agents/* branch is never reset), as seen by the query.
    `[ "$(git symbolic-ref -q HEAD || echo detached)" = ${shellQuote(onBranch ? `refs/heads/${branch}` : 'detached')} ] ||`,
    `  ${stale(7, 'SYNC_WORKTREE_STALE')}`,
    // Compare-and-swap: a concurrent writer moved the branch since the query -> fail closed.
    `CUR="$(git rev-parse -q --verify ${br} || true)"; [ "$CUR" = ${shellQuote(oldSha ?? '')} ] || { echo remote_moved >&2; exit 5; }`,
    ...moveTree,
    `[ "$(git rev-parse HEAD)" = ${shellQuote(targetSha)} ] || ${stale(7, 'SYNC_WORKTREE_STALE')}`,
    'G="$(git rev-parse --git-dir)"',
  ]
  if (onBranch && oldSha) {
    // BH7-11: the checkout moved under build/. Carry the stamp forward ONLY when it proves build/ came
    // from the old tip and no client/SSR build input changed; otherwise it stays stale (never re-linked).
    const old = shellQuote(oldSha)
    const stampFile = shellQuote(BUILD_SHA_STAMP)
    lines.push(
      `if [ -f ${stampFile} ] && [ "$(head -n1 ${stampFile} 2>/dev/null | tr -d '[:space:]')" = ${old} ] && ` +
        `! git diff --name-only ${old} ${shellQuote(targetSha)} | grep -Eq ${shellQuote(BUILD_INPUT_RE_SRC)}; then ` +
        `printf '%s\\n' ${shellQuote(targetSha)} > ${stampFile}; fi`,
    )
  }
  lines.push(BUILD_STAMP_ECHO_SH)
  // Transient fetches never auto-gc (remote-bundle-fetch.mts): the checkout is gc'd here, detached + low priority.
  if (remoteBundle) lines.push(REMOTE_DEFERRED_GC_SH)
  const stampCmd = `printf '%s\\n' ${shellQuote(stamp.join(','))} > "$G/kovo-sync-deps"`
  if (!drift.some(Boolean)) return [...lines, stampCmd, 'echo NPM=skipped'].join('\n')
  const ci = LOCK_FILES.map((f, i) => {
    if (!drift[i]) return null
    const dir = f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '.'
    return `(cd ${shellQuote(dir)} && ${REMOTE_NPM_CI_SH}${dir === '.' ? ` && ${POOL_JOIN_NPM_STAMP_SH}` : ''})`
  }).filter(Boolean)
  // Shared mkdir install lock (pool-sync-deps repair waits on it): never two `npm ci` in one tree; held -> skip.
  const L = `"$G/${NPM_INSTALL_LOCK}"`
  const reapStale = npmInstallLockReapSh(L)
  const bg = `${reapStale}; mkdir ${L} 2>/dev/null || exit 0; trap 'rmdir ${L}' EXIT; ${ci.join(' && ')} && ${stampCmd}`
  const nohup = `$LP nohup sh -c ${shellQuote(`G="$1"; ${bg}`)} sh "$G" </dev/null >"$G/kovo-sync-npm.log" 2>&1 &`
  return [...lines, nohup, 'echo NPM=triggered'].join('\n')
}

/**
 * Per-host lock: { acquired: true, refresh, release } or { acquired: false } after recording a pending request.
 * Lock text `<pid> <heartbeat-ms> <nonce> <bootId> <pidStart>` (`-` = unreadable; boot-safe-lock.mts identity of this
 * host's holder, so a PID recycled after a reboot is a dead holder). A dead or stale holder is stolen, and
 * refresh/release only touch the lock while it is still ours: each re-judges the lock on disk under the shared reclaim
 * guard (file-lock.mts).
 */
export function acquireHostLock(host, { dir, sha = '', now = Date.now(), isAlive = ownerAlive, recordPending = true } = {}) {
  mkdirSync(dir, { recursive: true })
  const path = join(dir, `sync-remote-${host}.lock`)
  const nonce = randomBytes(6).toString('hex')
  const me = bootIdentity(process.pid)
  const stamp = ts => `${process.pid} ${ts} ${nonce} ${me.bootId ?? '-'} ${me.pidStart ?? '-'}\n`
  const ours = cur => cur.text.trim().split(/\s+/)[2] === nonce
  const busy = cur => {
    const [pid, ts] = cur.text.trim().split(/\s+/).map(Number)
    return Number.isFinite(pid) && isAlive(pid, lockOwner(cur.text)) && Number.isFinite(ts) && now - ts < STALE_LOCK_MS
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    if (createLockFile(path, stamp(now))) {
      // refresh: heartbeat (fresh ts) so a peer never takes over the lock from a live holder mid-sync.
      const refresh = () => replaceLockIf(path, ours, stamp(Date.now()))
      return { acquired: true, path, refresh, release: () => void removeLockIf(path, ours) }
    }
    const cur = readLockFile(path)
    if (cur !== null && busy(cur)) {
      if (recordPending) writeFileSync(`${path}.pending`, `${sha}\n`)
      return { acquired: false, path }
    }
    if (cur !== null) removeLockIf(path, c => !busy(c)) // stale or dead holder: take over once
  }
  return { acquired: false, path }
}

/** Consume a pending request: undefined = none, '' = re-resolve branch tip, else requested sha. */
export function takePending(lockPath) {
  const p = `${lockPath}.pending`
  if (!existsSync(p)) return undefined
  const v = readFileSafe(p).trim()
  rmSync(p, { force: true })
  return v
}

function readFileSafe(p) {
  try {
    return readFileSync(p, 'utf8')
  } catch (err) {
    if (err?.code === 'ENOENT') return '' // lock/pending vanished between checks: treat as empty
    throw err
  }
}

/** The holder identity stamped in a host lock (fields 4-5); null on a pre-boot-id lock (PID probe alone). */
function lockOwner(text) {
  const [, , , bootId, pidStart] = text.trim().split(/\s+/)
  if (bootId === undefined || pidStart === undefined) return null
  const field = v => (v === '-' ? null : v)
  return { host: hostname(), bootId: field(bootId), pidStart: field(pidStart) }
}

async function resolveTarget({ sha, branch, repoRoot, run }) {
  const ref = sha ? `${sha}^{commit}` : `refs/heads/${branch}^{commit}`
  let r = await run('git', ['-C', repoRoot, 'rev-parse', '-q', '--verify', ref])
  if (r.code !== 0 && !sha) r = await run('git', ['-C', repoRoot, 'rev-parse', '-q', '--verify', 'HEAD^{commit}'])
  const out = r.stdout.trim()
  if (r.code !== 0 || !/^[0-9a-f]{40}$/.test(out)) throw new PoolConfigError(`cannot resolve local ${sha ?? branch}`)
  return out
}

/**
 * One local build/ tarball per sync run, shared by every host: `get(sha)` packs `<repoRoot>/build` once when it is
 * valid for `sha` (merge-batch buildReusable: stamp is sha or an ancestor with no build-input change since), else
 * resolves `{ tarball: null, reason }`. The tar runs inside the resolved dir, so a concurrent build/ swap never mixes.
 */
export function createBuildPacker({ repoRoot, run, tmpRoot }) {
  const packs = new Map()
  let dir = null
  const stamp = () => readFileSafe(join(repoRoot, BUILD_SHA_STAMP)).split('\n')[0].trim()
  const pack = async (sha) => {
    // Lazy: merge-batch-build-cache imports this module (top-level await), so it is loaded only once we are evaluated.
    const { buildReusable } = await import('./lib/merge-batch-build-cache.mts')
    const before = stamp()
    const reusable = buildReusable(repoRoot, sha, sha)
    if (!reusable.ok) return { tarball: null, reason: `local_build_stale: ${reusable.reason}` }
    const live = join(repoRoot, 'build')
    if (!existsSync(join(live, 'server', 'server.js')) || !existsSync(join(live, 'client'))) {
      return { tarball: null, reason: 'local_build_incomplete' }
    }
    dir ??= mkdtempSync(join(tmpRoot, 'kovo-sync-build-'))
    const tarball = join(dir, `${sha}.tgz`)
    const tar = lowPriorityArgv('tar', ['-C', realpathSync(live), '-czf', tarball, '.'])
    const t = await run(tar.cmd, tar.args)
    if (t.code !== 0) return { tarball: null, reason: `local_tar_exit_${t.code}: ${String(t.stderr).trim().slice(-200)}` }
    if (stamp() !== before) return { tarball: null, reason: 'local_build_moved' }
    return { tarball, bytes: statSync(tarball).size }
  }
  return {
    get: (sha) => (packs.has(sha) || packs.set(sha, pack(sha)), packs.get(sha)),
    dispose: () => dir && rmSync(dir, { recursive: true, force: true }),
  }
}

/**
 * Stamp the remote build/ for `targetSha` after the checkout runs it: `current` when its stamp already is the target
 * (incl. the apply's carry-forward), else ship the packed local build/ (remote-bundle-fetch remoteBuildInstallLines).
 * Never fails the sync: an unshippable / failed install leaves the stamp stale, so gates rebuild as before.
 */
async function syncBuild(target, remoteBuild, tmpDir, { targetSha, run, connectSec, sshBin, scpBin, buildPacker }) {
  if (remoteBuild === targetSha) return { build: 'current' }
  let packed
  try {
    packed = await buildPacker.get(targetSha)
  } catch (err) {
    return { build: 'error', buildReason: `local_pack_threw: ${String(err?.message ?? err).slice(0, 200)}` }
  }
  if (!packed.tarball) return { build: 'skipped', buildReason: packed.reason }
  const remoteTar = `${tmpDir}/kovo-build-${target.host}-${process.pid}-${Date.now()}.tgz`
  const s = await run(scpBin, ['-q', ...sshOpts(connectSec), '--', packed.tarball, `${target.host}:${remoteTar}`])
  if (s.code !== 0) return { build: 'error', buildReason: 'build_scp_error', buildBytes: packed.bytes }
  const script = [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    REMOTE_LOW_PRIORITY_SH,
    REMOTE_CHECKOUT_ENTER_SH,
    'set -e',
    `kovo_checkout_enter ${remotePathExpr(target.repoDir)} || exit ${APPLY_ENTER_REFUSED_EXIT}`,
    ...remoteBuildInstallLines({ tarball: remoteTar, targetSha, tmpRoot: tmpDir }),
  ].join('\n')
  const a = await run(sshBin, [...sshOpts(connectSec), '--', target.host, script])
  const out = String(a.stdout)
  const installed = parseBuildStamp(/^BUILD=(.*)$/m.exec(out)?.[1])
  const pruned = out.split('\n').filter((l) => l.startsWith('BUILD_PRUNED=')).length
  if (a.code !== 0 || installed !== targetSha) {
    const reason = a.code === 0 ? `build_stamp_mismatch:${installed ?? 'none'}` : `build_install_exit:${a.code}`
    return { build: 'error', buildReason: `${reason} ${String(a.stderr).trim().slice(-200)}`.trim(), buildBytes: packed.bytes }
  }
  return { build: 'shipped', buildBytes: packed.bytes, buildPruned: pruned }
}

/**
 * One sync pass for one target node. Never throws; returns a structured result. Once the remote checkout runs the
 * target (UP_TO_DATE / SYNCED), its build/ is stamped for it too (syncBuild; never on --dry-run).
 */
export async function syncHost(target, ctx) {
  const { branch, targetSha, repoRoot, dryRun, force, run, connectSec, sshBin, scpBin, tmpRoot } = ctx
  const started = Date.now()
  const base = { host: target.host, repoDir: target.repoDir, targetSha }
  const done = (o) => ({ ...base, ...o, ms: Date.now() - started })
  // `stamp` = the remote build/ stamp now that the checkout runs the target (query or apply `BUILD=` line).
  const atTarget = async (o, stamp) => {
    const build = await syncBuild(target, parseBuildStamp(stamp), remote.tmpDir, ctx)
    return done({ ...o, ...build })
  }
  const applied = (stdout) => /^BUILD=(.*)$/m.exec(String(stdout))?.[1]
  const query = buildQueryScript({ repoDir: target.repoDir, branch, tmpDir: target.tmpDir ?? null })
  const q = await run(sshBin, [...sshOpts(connectSec), '--', target.host, query])
  const remote = q.code === 0 ? parseQuery(q.stdout) : null
  if (!remote) return done({ status: 'ERROR', error: q.code === 0 ? 'unparseable_query' : 'ssh_unreachable' })
  if (remote.repo === 'refused') return done({ status: 'ERROR', error: enterError(remote.reason) })
  if (!remote.gitDir) return done({ status: 'ERROR', error: 'unsafe_remote_git_dir' })
  if (!remote.tmpDir) return done({ status: 'ERROR', error: 'unsafe_remote_tmp_dir' })
  const plan = await planSync({ remote, targetSha, repoRoot, run, force })
  const local = await localLockHashes({ repoRoot, targetSha, run })
  const drift = depsDrift(local, remote.deps)
  const info = { remoteSha: remote.sha, remoteHead: remote.head, depsDrift: Object.fromEntries(LOCK_FILES.map((f, i) => [f, drift[i]])) }
  if (plan.status !== 'SYNC' && plan.status !== 'UP_TO_DATE') return done({ status: plan.status, ...info })
  // UP_TO_DATE / SYNCED must mean the working tree runs the target: a current ref under a stale HEAD is not synced.
  if (plan.status === 'UP_TO_DATE' && remote.head === targetSha) {
    return dryRun ? done({ status: 'UP_TO_DATE', ...info }) : atTarget({ status: 'UP_TO_DATE', ...info }, remote.build)
  }
  const blocker = worktreeBlocker(remote, branch)
  if (blocker) return done({ status: 'ERROR', error: blocker, checkedOut: remote.checkedOut, ...info })
  const npmCi = drift.some(Boolean) ? 'would_trigger' : 'skipped'
  const applyArgs = { repoDir: target.repoDir, branch, oldSha: remote.sha, targetSha, checkedOut: remote.checkedOut, drift, stamp: local }
  if (plan.status === 'UP_TO_DATE') {
    // Ref already current, detached HEAD stale (e.g. an earlier update-ref-only sync): re-attach, no bundle.
    if (dryRun) return done({ status: 'PLANNED', mode: 'reattach', npmCi, ...info })
    const script = buildApplyScript({ ...applyArgs, remoteBundle: null, bundleRef: null })
    const a = await run(sshBin, [...sshOpts(connectSec), '--', target.host, script])
    if (a.code !== 0) return done({ status: 'ERROR', error: applyError(a), mode: 'reattach', ...info })
    const npm = /NPM=triggered/.test(a.stdout) ? 'triggered' : 'skipped'
    return atTarget({ status: 'SYNCED', mode: 'reattach', npmCi: npm, ...info }, applied(a.stdout))
  }
  const bundleRef = `refs/kovo-sync/${target.host}-${process.pid}`
  const bundleRange = `${plan.prereq ? `^${plan.prereq} ` : ''}${targetSha}`
  if (dryRun) return done({ status: 'PLANNED', mode: plan.mode, prereq: plan.prereq, bundleRange, npmCi, ...info })
  const dir = mkdtempSync(join(tmpRoot, 'kovo-sync-'))
  const bundle = join(dir, 'main.bundle')
  const remoteBundle = `${remote.tmpDir}/kovo-sync-${target.host}-${process.pid}-${Date.now()}.bundle`
  try {
    const git = (...a) => run('git', ['-C', repoRoot, ...a])
    if ((await git('update-ref', bundleRef, targetSha)).code !== 0) return done({ status: 'ERROR', error: 'bundle_failed', ...info })
    const bundleArgs = ['-C', repoRoot, 'bundle', 'create', '-q', bundle, ...(plan.prereq ? [`^${plan.prereq}`] : []), bundleRef]
    const bundleCmd = lowPriorityArgv('git', bundleArgs)
    const b = await run(bundleCmd.cmd, bundleCmd.args)
    await git('update-ref', '-d', bundleRef)
    if (b.code !== 0) return done({ status: 'ERROR', error: 'bundle_failed', ...info })
    const bundleBytes = statSync(bundle).size
    const s = await run(scpBin, ['-q', ...sshOpts(connectSec), '--', bundle, `${target.host}:${remoteBundle}`])
    if (s.code !== 0) return done({ status: 'ERROR', error: 'scp_failed', mode: plan.mode, bundleBytes, ...info })
    const script = buildApplyScript({ ...applyArgs, remoteBundle, bundleRef })
    const a = await run(sshBin, [...sshOpts(connectSec), '--', target.host, script])
    if (a.code !== 0) return done({ status: 'ERROR', error: applyError(a), mode: plan.mode, bundleBytes, ...info })
    const npm = /NPM=triggered/.test(a.stdout) ? 'triggered' : 'skipped'
    return await atTarget({ status: 'SYNCED', mode: plan.mode, bundleBytes, npmCi: npm, ...info }, applied(a.stdout))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** Lock + coalescing loop around syncHost (dry-run skips the lock). */
export async function syncHostCoalesced(target, ctx) {
  if (ctx.dryRun) return syncHost(target, { ...ctx, targetSha: await resolveTarget(ctx) })
  let sha = ctx.sha
  let res = { host: target.host, repoDir: target.repoDir, status: 'COALESCED', ms: 0 }
  let rounds = 0
  for (;;) {
    const lock = acquireHostLock(target.host, { dir: ctx.lockDir, sha: sha ?? '', recordPending: rounds === 0 })
    if (!lock.acquired) return res
    const held = { ...ctx, run: (...a) => (lock.refresh(), ctx.run(...a)) }
    try {
      for (; rounds < MAX_COALESCE_ROUNDS; ) {
        res = { ...(await syncHost(target, { ...held, targetSha: await resolveTarget({ ...held, sha }) })), rounds: ++rounds }
        const pending = takePending(lock.path)
        if (pending === undefined) break
        sha = pending || undefined
      }
    } finally {
      lock.release()
    }
    // A request that landed between the last pending check and release: re-take the lock once more.
    if (rounds >= MAX_COALESCE_ROUNDS || !existsSync(`${lock.path}.pending`)) return res
    sha = takePending(lock.path) || undefined
  }
}

export async function syncRemoteMain(opts, deps = {}) {
  const env = deps.env ?? process.env
  const run = deps.run ?? ((cmd, args, o) => defaultRun(cmd, args, { env, ...o }))
  const repoRoot = deps.repoRoot ?? env.KOVO_SYNC_REPO ?? resolve(fileURLToPath(new URL('..', import.meta.url)))
  const targets = resolveTargets(opts, { env, loadPool: deps.loadPool })
  const { branch, sha, dryRun, force } = opts
  const ctx = { branch, sha, dryRun, force, repoRoot, run, connectSec: DEFAULT_CONNECT_TIMEOUT_SEC, sshBin: env.KOVO_SSH_BIN || 'ssh' }
  const tmpRoot = deps.tmpRoot ?? resolveKovoTmpDir(env)
  Object.assign(ctx, { scpBin: env.KOVO_SCP_BIN || 'scp', tmpRoot, lockDir: deps.lockDir ?? stateDir(env) })
  ctx.buildPacker = createBuildPacker({ repoRoot, run, tmpRoot })
  let results
  try {
    results = await Promise.all(
      targets.map((t) =>
        syncHostCoalesced(t, ctx).catch((err) => {
          const error = String(err?.message ?? err).slice(0, 200)
          return { host: t.host, repoDir: t.repoDir, status: 'ERROR', error }
        }),
      ),
    )
  } finally {
    ctx.buildPacker.dispose()
  }
  const ok = results.every((r) => r.status !== 'ERROR')
  return { ok, branch: opts.branch, dryRun: opts.dryRun, results, exitCode: ok ? 0 : 1 }
}

/** Re-spawn detached without --async; output appended to <stateDir>/sync-remote.log. */
export function spawnAsync(argv, { env = process.env, spawnFn = spawn } = {}) {
  const dir = stateDir(env)
  mkdirSync(dir, { recursive: true })
  const logPath = join(dir, 'sync-remote.log')
  const fd = openSync(logPath, 'a')
  const child = spawnFn(process.execPath, [SCRIPT_PATH, ...argv.filter((a) => a !== '--async')], { detached: true, stdio: ['ignore', fd, fd], env })
  closeSync(fd)
  child.unref()
  return { status: 'SPAWNED', pid: child.pid, logPath }
}

async function main(argv = process.argv.slice(2)) {
  let opts
  try {
    opts = parseArgs(argv)
  } catch (err) {
    process.stderr.write(`[sync-remote-main] ${err?.message ?? err}\n${USAGE}`)
    process.exitCode = USAGE_EXIT_CODE
    return
  }
  if (opts.help) return void process.stdout.write(USAGE)
  if (opts.async) {
    const r = spawnAsync(argv)
    process.stdout.write(opts.json ? `${JSON.stringify(r)}\n` : `[sync-remote-main] spawned pid=${r.pid} log=${r.logPath}\n`)
    return
  }
  const res = await syncRemoteMain(opts)
  if (opts.json) process.stdout.write(`${JSON.stringify(res)}\n`)
  else {
    process.stdout.write(`[sync-remote-main] ${new Date().toISOString()}\n`)
    for (const r of res.results) {
      const build = r.build ? `build=${r.build}${r.buildReason ? `(${r.buildReason})` : ''}` : null
      const extra = [r.mode, r.bundleBytes !== undefined ? `${r.bundleBytes}B` : null, r.npmCi ? `npm=${r.npmCi}` : null, build, r.error]
        .filter(Boolean)
        .join(' ')
      process.stdout.write(`[sync-remote-main] ${r.host}: ${r.status}${extra ? ` (${extra})` : ''} ${r.ms ?? 0}ms\n`)
    }
  }
  process.exitCode = res.exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stderr.write(`[sync-remote-main] fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  })
}
