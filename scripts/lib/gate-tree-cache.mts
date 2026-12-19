/**
 * Content-addressed merge-gate PASS cache for scripts/merge-batch.mjs (C29-LATENCY S3).
 *
 * A PASS of the gate on a merged tip is recorded as a git note on the tip's TREE object under
 * `refs/notes/gate-cache`. A later gate on any commit with the identical tree skips the redundant
 * worker-gate.sh run — but only when every key component matches exactly:
 *   - the tip tree SHA (`<tip>^{tree}`),
 *   - the base tree SHA (the gate diffs against KOVO_CONTRACT_BASE, so the same tip on another base is a miss),
 *   - the gate fingerprint (cache version + gate command + tip-tree blob ids of the scripts it names),
 *   - the installed-dependency digest: sha256 of the npm hidden lockfiles (`node_modules/.package-lock.json`,
 *     `worker/node_modules/.package-lock.json`) of the checkout whose dependency trees the gate worktree links
 *     (a host `npm ci` onto other packages invalidates every PASS recorded against the old trees),
 *   - the gate host toolchain (`gateToolchain`): installed TypeScript version, this process's Node version and the
 *     UTC date bucket, so a PASS never outlives the day it ran on (a `tests/QUARANTINE.json` entry that expires at
 *     the day boundary re-gates instead of riding a stale PASS),
 * re-derived into a sha256 digest that must also match. Only PASS verdicts are cached (a flaky FAIL never
 * sticks): a full gate run's, or an attested residual gate's (pre-enqueue-tree-attestation.mts: the gate's own
 * selection over the exact tree), never a FAST_IMPACT_P0 closure's. `KOVO_GATE_CACHE_BYPASS=1` forces a fresh gate run (the fresh PASS is still recorded).
 *
 * `git(cwd, args, { env, allowFail })` => `{ ok, out, err }` is injected by the caller.
 */
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

export const GATE_CACHE_REF = 'refs/notes/gate-cache'
export const GATE_CACHE_VERSION = 'gate-cache-v3'
export const GATE_CACHE_BYPASS_ENV = 'KOVO_GATE_CACHE_BYPASS'
/**
 * Distinct (base tree, gate) entries kept per tip tree; the oldest are pruned first. Bounds the size of one tree's
 * `refs/notes/gate-cache` note blob (it is rewritten in full on every PASS), not a work/recall budget.
 */
// kovo-cap: physical:GATE_CACHE_NOTE_ENTRIES_PER_TREE
const MAX_ENTRIES_PER_TREE = 16
const ENTRY_RE =
  /^gate-cache: PASS ([0-9a-f]{64}) tree=([0-9a-f]{40,64}) base-tree=([0-9a-f]{40,64}) gate=([0-9a-f]{64}) ts=(\S+) node=(\S+) day=(\d{4}-\d{2}-\d{2}) deps=([0-9a-f]{64})(?: |$)/
/** npm hidden lockfiles describing the dependency trees a gate worktree links (scripts/lib/link-worktree-deps.mts). */
const INSTALLED_LOCKFILES = [
  'node_modules/.package-lock.json',
  'worker/node_modules/.package-lock.json',
]
/** The installed compiler's manifest (the version `incremental-tsc.mts` keys its cache on). */
const TYPESCRIPT_MANIFEST = 'node_modules/typescript/package.json'
/** Repo-relative script paths named by the gate command (e.g. `bash scripts/worker-gate.sh`). */
const GATE_SCRIPT_RE =
  /(?:^|[\s'"=])((?:scripts|tests|foundry)\/[A-Za-z0-9._/-]+\.(?:sh|mjs|ts|js))/g

/** Result of one injected git invocation. */
interface GitResult {
  ok: boolean
  out: string
  err?: string
}
/** Injected git runner: `git(cwd, args, { env, allowFail })`. */
type GitRunner = (
  cwd: string,
  args: string[],
  opts: { env?: NodeJS.ProcessEnv | undefined; allowFail?: boolean },
) => GitResult
/**
 * Gate-host toolchain identity shared by this cache and the pre-enqueue tree attestation: installed-deps digest,
 * TypeScript version (`absent` when not installed), Node version and UTC date bucket (`YYYY-MM-DD`).
 */
export interface GateToolchain {
  deps: string
  ts: string
  node: string
  day: string
}
/** Strict cache key: tip tree, base tree, gate fingerprint, gate-host toolchain and their combined digest. */
interface GateCacheKey extends GateToolchain {
  tree: string
  baseTree: string
  gate: string
  digest: string
}
type GateCacheLookup = { hit: true; entry: string } | { hit: false; reason: 'bypass' | 'miss' }

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

function treeOf(git: GitRunner, repo: string, sha: string): string {
  const r = git(repo, ['rev-parse', '--verify', '--quiet', `${sha}^{tree}`], { allowFail: true })
  if (!r.ok || !r.out) throw new Error(`gate-cache: ${sha} does not resolve to a tree`)
  return r.out
}

/** Gate fingerprint: cache version + exact gate command + the tip-tree blob id of every script it names. */
export function gateFingerprint(
  git: GitRunner,
  repo: string,
  tipSha: string,
  gateCmd: string,
): string {
  const scripts = [...new Set([...String(gateCmd).matchAll(GATE_SCRIPT_RE)].map(m => m[1]!))].sort()
  const blobs = scripts.map(p => {
    const r = git(repo, ['rev-parse', '--verify', '--quiet', `${tipSha}:${p}`], { allowFail: true })
    return `${p}=${r.ok && r.out ? r.out : 'absent'}`
  })
  return sha256([GATE_CACHE_VERSION, gateCmd, ...blobs].join('\n'))
}

/** sha256 over each installed lockfile's sha256 (`absent` when the tree is not installed) in checkout `repo`. */
function installedDepsDigest(repo: string): string {
  const parts = INSTALLED_LOCKFILES.map(rel => {
    try {
      return `${rel}=${sha256(readFileSync(join(repo, rel), 'utf8'))}`
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return `${rel}=absent`
      throw err
    }
  })
  return sha256(parts.join('\n'))
}

/** Installed TypeScript version in checkout `repo` (`absent` when the compiler is not installed). */
export function installedTypeScriptVersion(repo: string): string {
  let text: string
  try {
    text = readFileSync(join(repo, TYPESCRIPT_MANIFEST), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 'absent'
    throw err
  }
  const { version } = JSON.parse(text) as { version?: unknown }
  if (typeof version !== 'string' || !/^\S+$/.test(version))
    throw new Error(`gate-cache: ${TYPESCRIPT_MANIFEST} has no version`)
  return version
}

/** UTC calendar day of `now` (`YYYY-MM-DD`): the expiry granularity of `tests/QUARANTINE.json` entries. */
export function utcDayBucket(now: number): string {
  return new Date(now).toISOString().slice(0, 10)
}

/** The toolchain of the checkout `repo` whose dependency trees gate worktrees link, at `now`. */
export function gateToolchain(repo: string, now: number = Date.now()): GateToolchain {
  return {
    deps: installedDepsDigest(repo),
    ts: installedTypeScriptVersion(repo),
    node: process.version,
    day: utcDayBucket(now),
  }
}

/**
 * Full cache key for gating `tipSha` against `baseSha` with `gateCmd` (`now`: the clock of the day bucket). Throws
 * when either SHA is unresolvable.
 */
export function gateCacheKey(
  git: GitRunner,
  repo: string,
  {
    baseSha,
    tipSha,
    gateCmd,
    now = Date.now(),
  }: { baseSha: string; tipSha: string; gateCmd: string; now?: number },
): GateCacheKey {
  const tree = treeOf(git, repo, tipSha)
  const baseTree = treeOf(git, repo, baseSha)
  const gate = gateFingerprint(git, repo, tipSha, gateCmd)
  const tc = gateToolchain(repo, now)
  const parts = [GATE_CACHE_VERSION, tree, baseTree, gate, tc.deps, tc.ts, tc.node, tc.day]
  return { tree, baseTree, gate, ...tc, digest: sha256(parts.join('|')) }
}

function readEntries(git: GitRunner, repo: string, tree: string): string[] {
  const r = git(repo, ['notes', `--ref=${GATE_CACHE_REF}`, 'show', tree], { allowFail: true })
  return r.ok ? r.out.split('\n').filter(l => ENTRY_RE.test(l)) : []
}

/** Strict lookup: a hit needs an entry whose digest, trees, gate fingerprint and whole toolchain ALL match `key`. */
export function lookupGateCache(
  git: GitRunner,
  repo: string,
  key: GateCacheKey,
  env: NodeJS.ProcessEnv = process.env,
): GateCacheLookup {
  if (env[GATE_CACHE_BYPASS_ENV] === '1') return { hit: false, reason: 'bypass' }
  for (const line of readEntries(git, repo, key.tree)) {
    const m = ENTRY_RE.exec(line)
    const exact = m && m[1] === key.digest && m[2] === key.tree && m[3] === key.baseTree
    const toolchain =
      m && m[5] === key.ts && m[6] === key.node && m[7] === key.day && m[8] === key.deps
    if (exact && toolchain && m[4] === key.gate) return { hit: true, entry: line }
  }
  return { hit: false, reason: 'miss' }
}

/**
 * How a gate PASS was reached: `full` = the gate's own fast-lane selection ran in full; `attested_residual` = the same
 * gate (every static check, tsc) over the residual of an exact-tree / delta PRE_ENQUEUE_CHECK attestation
 * (pre-enqueue-tree-attestation.mts): the merge gate's own verdict on this tree, so it is cached too (before this
 * kind existed the default gate skipped it, and since nearly every batch attests, almost no PASS was ever recorded);
 * `fast_impact_p0` = a bounded FAST_IMPACT_P0 closure (post-merge-full-sweep.mts): the gate did not run, never cached.
 */
export type GatePassKind = 'full' | 'attested_residual' | 'fast_impact_p0'

/** Whether a PASS of `kind` is the gate's verdict on the tree (see GatePassKind). */
function cachesGatePass(kind: GatePassKind): boolean {
  switch (kind) {
    case 'full':
    case 'attested_residual':
      return true
    case 'fast_impact_p0':
      return false
    default: {
      const never: never = kind
      throw new Error(`gate-cache: unknown pass kind ${JSON.stringify(never)}`)
    }
  }
}

/**
 * Record a gate PASS of `kind` for `key` (replaces an older entry with the same digest). Returns false when `kind` is
 * never cached (a `GATE_CACHE_SKIP` line) or (with a warning) when the note write fails.
 */
export function recordGatePass(
  git: GitRunner,
  repo: string,
  key: GateCacheKey,
  { host = '', env, kind }: { host?: string; env?: NodeJS.ProcessEnv; kind: GatePassKind },
): boolean {
  if (!cachesGatePass(kind)) {
    process.stderr.write(`merge-batch: GATE_CACHE_SKIP tree=${key.tree.slice(0, 8)} kind=${kind}\n`)
    return false
  }
  const keep = readEntries(git, repo, key.tree)
    .filter(l => ENTRY_RE.exec(l)?.[1] !== key.digest)
    .slice(-(MAX_ENTRIES_PER_TREE - 1))
  const where = String(host || 'local')
    .replace(/[^A-Za-z0-9._-]/g, '_')
    .slice(0, 64)
  const stamp = `host=${where} at=${new Date().toISOString()}`
  const toolchain = `ts=${key.ts} node=${key.node} day=${key.day} deps=${key.deps}`
  const fields = `tree=${key.tree} base-tree=${key.baseTree} gate=${key.gate} ${toolchain}`
  const entry = `gate-cache: PASS ${key.digest} ${fields} ${stamp}`
  const r = git(
    repo,
    ['notes', `--ref=${GATE_CACHE_REF}`, 'add', '-f', '-m', [...keep, entry].join('\n'), key.tree],
    { env, allowFail: true },
  )
  if (!r.ok)
    process.stderr.write(
      `merge-batch: warning: gate-cache note for tree ${key.tree.slice(0, 8)} not recorded: ${(r.err || '').split('\n').pop()}\n`,
    )
  return r.ok
}
