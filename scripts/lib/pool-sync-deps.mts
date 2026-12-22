/**
 * Root `node_modules` parity for pool nodes: one primitive shared by the coordinator (`kovo-pool-sync.mjs`), the
 * remote checkout (this file run as a CLI inside the synced guardian checkout), and the node capability preflight.
 *
 * Parity = the checkout's `package-lock.json` SHA-256 equals the expected hash, `node_modules` holds the lockfile
 * stamp `node_modules/.kovo-pool-join-lock.sha256` (the ONE root stamp, shared with pool-join.sh step 3,
 * sync-remote-main.mjs and dev-bootstrap.sh) with that hash, and every required package sentinel
 * (`node_modules/<name>/package.json`; callers pass the root package.json's declared dependencies) is installed.
 *
 * Repair (`--repair`) runs only on stamp / sentinel / node_modules drift, never on a lockfile mismatch (that is repo
 * drift: the git sync owns it). It is the same installer as sync-remote-main.mjs's detached install: ONE command
 * (`REMOTE_NPM_CI_SH`, = pool-join.sh step 3) under ONE lock (the `NPM_INSTALL_LOCK` mkdir lock in the git dir), so a
 * coordinator repair right after a sync never runs a second `npm ci` in the same tree. Under the lock parity is
 * re-checked first (a sync install that held it may already have converged the tree); otherwise `npm ci` runs, the
 * lockfile hash is re-verified unchanged, the stamp is written atomically, and parity is re-checked. One `ROOT_DEPS_RESULT=<json>` line reports the outcome (npm output
 * goes to `<git-dir>/kovo-pool-sync-root-deps.log`, never to stdout).
 *
 * CLI: node scripts/lib/pool-sync-deps.mts [--repair] [--expected-hash <sha256>] [--sentinel <pkg>]...
 * Exit: 0 parity (after any repair), 1 drift / repair failure, 2 usage error.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmdirSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { REMOTE_PATH_PREFIX, remoteDirExpr } from './kovo-paths.mts'
import { shellQuote } from './pool-remote-run.mts'

const ROOT_LOCK_FILE = 'package-lock.json'
/** pool-join.sh's root lockfile stamp (sha256 of package-lock.json); every root installer refreshes it. */
export const ROOT_DEPS_STAMP = join('node_modules', '.kovo-pool-join-lock.sha256')
export const ROOT_DEPS_RESULT_MARKER = 'ROOT_DEPS_RESULT='
/**
 * The ONE remote `npm ci` (pool-join.sh step 3 runs the same): `sandbox-dev` isolates lifecycle scripts when present,
 * otherwise they are disabled. sync-remote-main.mjs runs it per lockfile dir; repair runs it for the root.
 */
export const REMOTE_NPM_CI_SH =
  'if command -v sandbox-dev >/dev/null 2>&1; then sandbox-dev npm ci --no-audit --no-fund; ' +
  'else npm ci --ignore-scripts --no-audit --no-fund; fi'
/** The ONE install lock: an mkdir lock directory in the checkout's git dir, held around every `npm ci` in the tree. */
export const NPM_INSTALL_LOCK = 'kovo-sync-npm.lock'
/** kovo-cap: physical: a lock directory older than this belongs to a dead holder and is stolen (both installers). */
export const NPM_INSTALL_LOCK_STALE_MIN = 30
/** kovo-cap: physical: poll period while a peer installer holds the lock. */
const NPM_INSTALL_LOCK_POLL_MS = 250
/** Remote sh: remove the install lock directory `lock` (a shell word) when it is older than the steal age. */
export const npmInstallLockReapSh = (lock: string): string =>
  `find ${lock} -maxdepth 0 -mmin +${NPM_INSTALL_LOCK_STALE_MIN} -exec rmdir {} + 2>/dev/null`
const WORKER_DEPS_STAMP = 'worker/node_modules/.kovo-worker-lock.sha256'
/**
 * Remote sh (cwd = the checkout): wait for, then take, the shared `NPM_INSTALL_LOCK` with `acquireInstallLock`'s
 * protocol (held -> poll, older than the steal age -> stolen); an EXIT trap releases it. Every remote installer that
 * must not skip (pool-join.sh step 3, kovo-pool-sync's worker-deps repair) takes it before its `npm ci`.
 */
export const NPM_INSTALL_LOCK_TAKE_SH = [
  `L="$(git rev-parse --absolute-git-dir)/${NPM_INSTALL_LOCK}"`,
  `until mkdir "$L" 2>/dev/null; do ${npmInstallLockReapSh('"$L"')} || :; sleep ${NPM_INSTALL_LOCK_POLL_MS / 1000}; done`,
  `trap 'rmdir "$L"' EXIT`,
].join('\n')
/**
 * pool-join.sh step 3's remote root + worker install (cwd = the checkout, `set -e`): wait for, then take, the shared
 * `NPM_INSTALL_LOCK` (`NPM_INSTALL_LOCK_TAKE_SH`), so a re-join never runs a second `npm ci` beside a sync's detached
 * install; under it, run `REMOTE_NPM_CI_SH` for each tree whose stamp drifted, write the stamp, and release. Prints
 * `npm=skip|installed` and `worker_npm=skip|installed`.
 */
export const REMOTE_DEPS_INSTALL_SH = [
  NPM_INSTALL_LOCK_TAKE_SH,
  `h="$(sha256sum package-lock.json | cut -d" " -f1)"; stamp=${ROOT_DEPS_STAMP}`,
  'if [ -d node_modules ] && [ "$(cat "$stamp" 2>/dev/null)" = "$h" ]; then echo npm=skip',
  `else { ${REMOTE_NPM_CI_SH}; } >&2; printf "%s\\n" "$h" >"$stamp"; echo npm=installed; fi`,
  `wh="$(sha256sum worker/package-lock.json | cut -d" " -f1)"; wstamp=${WORKER_DEPS_STAMP}`,
  'if [ -d worker/node_modules/just-bash ] && [ "$(cat "$wstamp" 2>/dev/null)" = "$wh" ]; then echo worker_npm=skip',
  `else (cd worker && ${REMOTE_NPM_CI_SH}) >&2`,
  '  [ -d worker/node_modules/just-bash ] \\',
  '    || { echo "pool-join: worker/node_modules/just-bash missing after npm ci --prefix worker" >&2; exit 1; }',
  '  printf "%s\\n" "$wh" >"$wstamp"; echo worker_npm=installed',
  'fi',
  `rmdir "$L"; trap - EXIT`,
].join('\n')
const SHA256_RE = /^[0-9a-f]{64}$/
const PACKAGE_NAME_RE = /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/
export const ROOT_DEPS_CLI = 'scripts/lib/pool-sync-deps.mts'
/** kovo-cap: physical: a git blob read into memory (lockfiles are ~0.2 MB; spawnSync defaults to 1 MiB). */
const GIT_BLOB_MAX_BYTES = 256 * 1024 * 1024

/** Drift reasons. `lock_*` are repo drift (git sync repairs them); the rest `npm ci` repairs. */
export type RootDepsDrift =
  | 'lock_missing'
  | 'lock_mismatch'
  | 'modules_missing'
  | 'stamp_missing'
  | 'stamp_stale'
  | 'sentinel_missing'
export type RootDepsParity =
  | { readonly status: 'pass'; readonly hash: string; readonly sentinels: number }
  | {
      readonly status: 'drift'
      readonly reason: RootDepsDrift
      readonly hash: string | null
      readonly missing: readonly string[]
    }
export type RootDepsAction = 'none' | 'installed' | 'refused' | 'failed'
export interface RootDepsResult {
  readonly action: RootDepsAction
  readonly before: RootDepsParity
  readonly after: RootDepsParity
  readonly error: string | null
}
export interface RootDepsInput {
  readonly repoDir: string
  /** The coordinator's lockfile hash; null checks the checkout against its own lockfile. */
  readonly expectedHash: string | null
  readonly requiredSentinels: readonly string[]
}

const REPAIRABLE: ReadonlySet<RootDepsDrift> = new Set([
  'modules_missing',
  'stamp_missing',
  'stamp_stale',
  'sentinel_missing',
])
export const isRepairableDrift = (reason: RootDepsDrift): boolean => REPAIRABLE.has(reason)

const sha256 = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex')

/** A repo file's bytes: the working tree, or the committed blob at `rev`. null when the path is absent. */
function readRepoFile(repoDir: string, rel: string, rev: string | null): Buffer | null {
  if (rev === null) {
    const p = join(repoDir, rel)
    return existsSync(p) ? readFileSync(p) : null
  }
  const git = (args: readonly string[]) =>
    spawnSync('git', ['-C', repoDir, ...args], { maxBuffer: GIT_BLOB_MAX_BYTES })
  const ls = git(['ls-tree', '--name-only', rev, '--', rel])
  if (ls.status !== 0) throw new Error(`git ls-tree ${rev} failed in ${repoDir} (rc=${ls.status})`)
  if (ls.stdout.toString().trim() === '') return null
  const blob = git(['cat-file', 'blob', `${rev}:${rel}`])
  if (blob.status !== 0) throw new Error(`git cat-file ${rev}:${rel} failed (rc=${blob.status})`)
  return blob.stdout
}

/** SHA-256 of the root `package-lock.json` (working tree, or the blob at `rev`); null when there is none. */
export function computeRootLockHash(repoDir: string, rev: string | null = null): string | null {
  const bytes = readRepoFile(repoDir, ROOT_LOCK_FILE, rev)
  return bytes === null ? null : sha256(bytes)
}

/** Package sentinels: every `dependencies` + `devDependencies` name the root package.json declares. */
export function declaredRootPackages(repoDir: string, rev: string | null = null): string[] {
  const bytes = readRepoFile(repoDir, 'package.json', rev)
  if (bytes === null) return []
  const pkg: unknown = JSON.parse(bytes.toString('utf8'))
  const names = (field: string): string[] => {
    const deps = typeof pkg === 'object' && pkg !== null ? Reflect.get(pkg, field) : undefined
    return typeof deps === 'object' && deps !== null ? Object.keys(deps) : []
  }
  return assertPackageNames([...new Set([...names('dependencies'), ...names('devDependencies')])])
}

export interface RootDepsSpec {
  readonly expectedHash: string
  readonly requiredSentinels: readonly string[]
}

/**
 * What a sync to `rev` checks on every node: null when the commit has no root lockfile; `skipped` when the commit
 * predates this primitive (each node runs its own synced copy of this CLI, so there is nothing to run there).
 */
export function rootDepsSpec(
  repoDir: string,
  rev: string,
): RootDepsSpec | { skipped: string } | null {
  const expectedHash = computeRootLockHash(repoDir, rev)
  if (expectedHash === null) return null
  if (readRepoFile(repoDir, ROOT_DEPS_CLI, rev) === null)
    return { skipped: `root deps parity skipped: ${rev.slice(0, 12)} lacks ${ROOT_DEPS_CLI}` }
  return { expectedHash, requiredSentinels: declaredRootPackages(repoDir, rev) }
}

function assertPackageNames(names: readonly string[]): string[] {
  const bad = names.filter(n => !PACKAGE_NAME_RE.test(n))
  if (bad.length) throw new Error(`invalid package sentinel name(s): ${bad.join(', ')}`)
  return [...names].sort()
}

/** Read-only parity check of one checkout (first failing layer wins: lockfile, node_modules, stamp, sentinels). */
export function checkRootDepsParity(input: RootDepsInput): RootDepsParity {
  const sentinels = assertPackageNames(input.requiredSentinels)
  const hash = computeRootLockHash(input.repoDir)
  const drift = (reason: RootDepsDrift, missing: readonly string[] = []): RootDepsParity => ({
    status: 'drift',
    reason,
    hash,
    missing,
  })
  if (hash === null) return drift('lock_missing')
  if (input.expectedHash !== null && hash !== input.expectedHash) return drift('lock_mismatch')
  if (!existsSync(join(input.repoDir, 'node_modules'))) return drift('modules_missing')
  const stampPath = join(input.repoDir, ROOT_DEPS_STAMP)
  if (!existsSync(stampPath)) return drift('stamp_missing')
  if (readFileSync(stampPath, 'utf8').trim() !== hash) return drift('stamp_stale')
  const missing = sentinels.filter(
    n => !existsSync(join(input.repoDir, 'node_modules', n, 'package.json')),
  )
  if (missing.length) return drift('sentinel_missing', missing)
  return { status: 'pass', hash, sentinels: sentinels.length }
}

const sleepMs = (ms: number): void => {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
}
const errCode = (e: unknown): unknown => (e instanceof Error ? Reflect.get(e, 'code') : undefined)

/** Lock-directory age in ms; 0 when it vanished between mkdir and stat (the holder released: retry at once). */
function lockAgeMs(lockDir: string): number {
  try {
    return Date.now() - statSync(lockDir).mtimeMs
  } catch (e) {
    if (errCode(e) === 'ENOENT') return 0
    throw e
  }
}

/**
 * Wait for, then take, the shared install lock (same mkdir protocol as sync-remote-main's detached install, which
 * skips when it is held). Bounded by staleness: a holder older than `NPM_INSTALL_LOCK_STALE_MIN` is stolen.
 */
function acquireInstallLock(lockDir: string): () => void {
  for (;;) {
    try {
      mkdirSync(lockDir)
      return () => rmdirSync(lockDir)
    } catch (e) {
      if (errCode(e) !== 'EEXIST') throw e
    }
    const age = lockAgeMs(lockDir)
    if (age > NPM_INSTALL_LOCK_STALE_MIN * 60_000) rmdirSync(lockDir)
    else if (age > 0) sleepMs(NPM_INSTALL_LOCK_POLL_MS)
  }
}

/**
 * Lockfile-exact install under the shared install lock, then stamp + re-check. Never runs on lockfile drift. Callers:
 * this CLI's `--repair` and the pre-enqueue host-deps auto-heal (pre-enqueue-host-deps.mts).
 */
export function repairRootDeps(input: RootDepsInput): RootDepsResult {
  const before = checkRootDepsParity(input)
  const done = (
    action: RootDepsAction,
    error: string | null = null,
    after: RootDepsParity = action === 'none' || action === 'refused'
      ? before
      : checkRootDepsParity(input),
  ): RootDepsResult => ({ action, before, after, error })
  const refusal = (p: RootDepsParity): string | null =>
    p.status === 'drift' && (!isRepairableDrift(p.reason) || p.hash === null)
      ? `root_deps_${p.reason}`
      : null
  if (before.status === 'pass') return done('none')
  const refusedBefore = refusal(before)
  if (refusedBefore !== null) return done('refused', refusedBefore)
  const gd = spawnSync('git', ['-C', input.repoDir, 'rev-parse', '--absolute-git-dir'], {
    encoding: 'utf8',
  })
  if (gd.status !== 0) return done('failed', 'git_dir_unresolved')
  const gitDir = gd.stdout.trim()
  const release = acquireInstallLock(join(gitDir, NPM_INSTALL_LOCK))
  try {
    // A peer install (a sync's detached `npm ci`) may have held the lock and converged the tree meanwhile.
    const held = checkRootDepsParity(input)
    if (held.status === 'pass') return done('none', null, held)
    const refusedHeld = refusal(held)
    if (refusedHeld !== null) return done('refused', refusedHeld, held)
    const log = openSync(join(gitDir, 'kovo-pool-sync-root-deps.log'), 'w', 0o600)
    let r: ReturnType<typeof spawnSync>
    try {
      r = spawnSync('sh', ['-c', REMOTE_NPM_CI_SH], {
        cwd: input.repoDir,
        stdio: ['ignore', log, log],
      })
    } finally {
      closeSync(log)
    }
    if (r.error || r.status !== 0) return done('failed', `npm_ci_exit_${r.status ?? 'spawn'}`)
    if (computeRootLockHash(input.repoDir) !== held.hash) return done('failed', 'lock_mutated')
    const stamp = join(input.repoDir, ROOT_DEPS_STAMP)
    writeFileSync(`${stamp}.tmp`, `${held.hash}\n`)
    renameSync(`${stamp}.tmp`, stamp)
  } finally {
    release()
  }
  const result = done('installed')
  return result.after.status === 'pass' ? result : { ...result, error: 'unverified_after_install' }
}

/**
 * Remote shell script: cd into the node's checkout and run this module's CLI (`check` reads only, `repair`
 * installs on drift). `lowPrioritySh` (sync-remote-main's REMOTE_LOW_PRIORITY_SH) sets `$LP` so the install
 * runs under nice/ionice.
 */
export function buildRootDepsSyncCmd({
  remoteRepoDir,
  expectedHash,
  requiredSentinels,
  mode,
  lowPrioritySh,
}: {
  readonly remoteRepoDir: string
  readonly expectedHash: string
  readonly requiredSentinels: readonly string[]
  readonly mode: 'check' | 'repair'
  readonly lowPrioritySh: string
}): string {
  if (!SHA256_RE.test(expectedHash)) throw new Error('expectedHash must be a sha256 hex digest')
  const args = [
    ...(mode === 'repair' ? ['--repair'] : []),
    '--expected-hash',
    expectedHash,
    ...assertPackageNames(requiredSentinels).flatMap(n => ['--sentinel', n]),
  ]
  const missing = shellQuote(`${ROOT_DEPS_RESULT_MARKER}{"error":"remote_repo_missing"}`)
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    lowPrioritySh,
    `cd ${remoteDirExpr(remoteRepoDir)} 2>/dev/null || { echo ${missing}; exit 0; }`,
    `exec $LP node ${ROOT_DEPS_CLI} ${args.map(shellQuote).join(' ')}`,
  ].join('\n')
}

/** Parse the remote CLI's result line; `{ error }` when it is absent or malformed. */
export function parseRootDepsResult(stdout: string): RootDepsResult | { readonly error: string } {
  const line = String(stdout)
    .split('\n')
    .find(l => l.startsWith(ROOT_DEPS_RESULT_MARKER))
  if (line === undefined) return { error: 'no_result_line' }
  try {
    const v: unknown = JSON.parse(line.slice(ROOT_DEPS_RESULT_MARKER.length))
    if (typeof v !== 'object' || v === null) return { error: 'malformed_result' }
    if ('action' in v && 'before' in v && 'after' in v) return v as RootDepsResult
    const error = 'error' in v && typeof v.error === 'string' ? v.error : 'malformed_result'
    return { error }
  } catch (e) {
    return { error: `malformed_result:${e instanceof Error ? e.name : 'error'}` }
  }
}

/**
 * Fold a remote root-deps outcome into the guardian repo cell (repo drift / errors dominate). `check` reports
 * repairable drift as `drift`; a sync run that could not reach parity is an `error`.
 */
export function foldRootDeps<C extends { readonly state: string; readonly detail: string | null }>(
  cell: C,
  outcome: RootDepsResult | { readonly error: string } | null,
  { check }: { readonly check: boolean },
): C {
  if (outcome === null || (cell.state !== 'ok' && cell.state !== 'synced')) return cell
  if (!('after' in outcome))
    return { ...cell, state: 'error', detail: `root_deps_${outcome.error}` }
  const { after, action, error } = outcome
  if (after.status === 'pass')
    return action === 'installed'
      ? { ...cell, state: 'synced', detail: 'root_deps_installed' }
      : cell
  const detail = `root_deps_${after.reason}`
  if (check && isRepairableDrift(after.reason)) return { ...cell, state: 'drift', detail }
  return { ...cell, state: 'error', detail: error ? `${detail}:${error}` : detail }
}

function parseCli(argv: readonly string[]): RootDepsInput & { readonly repair: boolean } {
  let expectedHash: string | null = null
  let repair = false
  const sentinels: string[] = []
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    const value = (): string => {
      const v = argv[++i]
      if (v === undefined) throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '--repair') repair = true
    else if (a === '--expected-hash') expectedHash = value()
    else if (a === '--sentinel') sentinels.push(value())
    else throw new Error(`unknown argument: ${a}`)
  }
  if (expectedHash !== null && !SHA256_RE.test(expectedHash))
    throw new Error('--expected-hash must be a sha256 hex digest')
  return { repoDir: process.cwd(), expectedHash, requiredSentinels: sentinels, repair }
}

function main(argv: readonly string[]): number {
  let input: ReturnType<typeof parseCli>
  try {
    input = parseCli(argv)
    assertPackageNames(input.requiredSentinels)
  } catch (e) {
    process.stderr.write(`pool-sync-deps: ${e instanceof Error ? e.message : String(e)}\n`)
    return 2
  }
  const result: RootDepsResult = input.repair
    ? repairRootDeps(input)
    : (() => {
        const p = checkRootDepsParity(input)
        return { action: 'none', before: p, after: p, error: null }
      })()
  process.stdout.write(`${ROOT_DEPS_RESULT_MARKER}${JSON.stringify(result)}\n`)
  return result.after.status === 'pass' ? 0 : 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
