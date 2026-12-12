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
 * drift: the git sync owns it): `npm ci --ignore-scripts --no-audit --no-fund` (under `sandbox-dev` when on PATH)
 * holding `flock <git-dir>/kovo-root-deps.lock`, then the lockfile hash is re-verified unchanged, the stamp is
 * written atomically, and parity is re-checked. One `ROOT_DEPS_RESULT=<json>` line reports the outcome (npm output
 * goes to `<git-dir>/kovo-pool-sync-root-deps.log`, never to stdout).
 *
 * CLI: node scripts/lib/pool-sync-deps.mts [--repair] [--expected-hash <sha256>] [--sentinel <pkg>]...
 * Exit: 0 parity (after any repair), 1 drift / repair failure, 2 usage error.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  accessSync,
  closeSync,
  constants,
  existsSync,
  openSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from 'node:fs'
import { delimiter, join } from 'node:path'
import { REMOTE_PATH_PREFIX, remoteDirExpr } from './kovo-paths.mts'
import { shellQuote } from './pool-remote-run.mts'

const ROOT_LOCK_FILE = 'package-lock.json'
/** pool-join.sh's root lockfile stamp (sha256 of package-lock.json); every root installer refreshes it. */
export const ROOT_DEPS_STAMP = join('node_modules', '.kovo-pool-join-lock.sha256')
export const ROOT_DEPS_RESULT_MARKER = 'ROOT_DEPS_RESULT='
const ROOT_NPM_CI_ARGS = ['ci', '--ignore-scripts', '--no-audit', '--no-fund'] as const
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

function onPath(bin: string): boolean {
  return (process.env.PATH ?? '').split(delimiter).some(dir => {
    try {
      accessSync(join(dir, bin), constants.X_OK)
      return true
    } catch {
      return false // not in this PATH entry: keep looking
    }
  })
}

/** Lockfile-exact install under flock, then stamp + re-check. Never runs on lockfile (repo) drift. */
function repairRootDeps(input: RootDepsInput): RootDepsResult {
  const before = checkRootDepsParity(input)
  const done = (action: RootDepsAction, error: string | null = null): RootDepsResult => ({
    action,
    before,
    after: action === 'none' || action === 'refused' ? before : checkRootDepsParity(input),
    error,
  })
  if (before.status === 'pass') return done('none')
  if (!isRepairableDrift(before.reason) || before.hash === null)
    return done('refused', `root_deps_${before.reason}`)
  if (!onPath('flock')) return done('failed', 'flock_missing')
  const gd = spawnSync('git', ['-C', input.repoDir, 'rev-parse', '--absolute-git-dir'], {
    encoding: 'utf8',
  })
  if (gd.status !== 0) return done('failed', 'git_dir_unresolved')
  const gitDir = gd.stdout.trim()
  const npm = onPath('sandbox-dev') ? ['sandbox-dev', 'npm'] : ['npm']
  const log = openSync(join(gitDir, 'kovo-pool-sync-root-deps.log'), 'w', 0o600)
  let r: ReturnType<typeof spawnSync>
  try {
    const argv = [join(gitDir, 'kovo-root-deps.lock'), ...npm, ...ROOT_NPM_CI_ARGS]
    r = spawnSync('flock', argv, { cwd: input.repoDir, stdio: ['ignore', log, log] })
  } finally {
    closeSync(log)
  }
  if (r.error || r.status !== 0) return done('failed', `npm_ci_exit_${r.status ?? 'spawn'}`)
  if (computeRootLockHash(input.repoDir) !== before.hash) return done('failed', 'lock_mutated')
  const stamp = join(input.repoDir, ROOT_DEPS_STAMP)
  writeFileSync(`${stamp}.tmp`, `${before.hash}\n`)
  renameSync(`${stamp}.tmp`, stamp)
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
