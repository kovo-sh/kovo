/**
 * git-bundle-cache: single-flight, per-commit git bundle cache for pool shipping (OFFLOAD-DEVBOX-CPU a).
 *
 * A 10-job `kovo-dispatch` wave ships the same HEAD sha to 10 headless workers; without a cache every process runs
 * its own `git bundle create` (10 simultaneous repo compressions on the devbox). `ensureCachedGitBundle` compresses
 * once per immutable key and every concurrent / later caller reuses `<cacheDir>/<key>.bundle`:
 *
 * - Key = the commit sha (full bundle) or `<sha>.<prereq>` (incremental bundle excluding `prereq`): both are
 *   immutable commit-set identities, so a cached file can never go stale. Mutable refs, extra refs and uncommitted
 *   state are never cached — callers needing them bundle per run.
 * - The bundle carries the single ref its creator bundled (returned as `ref`; a cache hit reads it back from the
 *   bundle header): the remote fetch maps it onto its own per-run transfer ref (`+<ref>:refs/kovo-transfer/<runId>`).
 * - Per-creator temp ref: `refs/kovo-bundle/<sha>.<prereq|full>.<pid>-<nonce>` is created, bundled, and deleted (with
 *   an old-value check) by exactly one creator, so concurrent creators of the same sha (different prereqs, or a
 *   different cacheDir/lock) never delete each other's ref mid-bundle.
 * - Single flight across processes: `<key>.lock` through the repo's one lock-file primitive (`file-lock.mts`
 *   create-only publish of `{ pid, owner, nonce }`, boot-safe dead-holder reclaim (`ownerAlive`) under the reclaim
 *   guard) with a short exponential poll backoff.
 * - Atomic publish: `<key>.bundle.tmp.<ownerTag>` + `renameSync`, so a reader never sees a half-written bundle.
 * - Disk bound: after a create, only the newest `keep` bundles by mtime are retained (a cache hit refreshes mtime);
 *   pruned names are returned for caller telemetry. Orphan temp files of dead creators are removed too.
 */
import { randomBytes } from 'node:crypto'
import {
  closeSync,
  mkdirSync,
  openSync,
  readSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  utimesSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

import {
  currentOwner,
  ownerAlive,
  ownerTag,
  ownerTagAlive,
  parseOwnerRecord,
} from './boot-safe-lock.mts'
import { createLockFile, removeLockIf } from './file-lock.mts'
import { execFilePromise } from './pool-remote-run.mts'

export interface BundleExecResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
  readonly error?: string
}

export type BundleExec = (
  cmd: string,
  args: readonly string[],
  opts: { readonly env?: NodeJS.ProcessEnv },
) => Promise<BundleExecResult>

export interface GitBundleCacheOptions {
  /** Cache directory; default `defaultBundleCacheDir(env)`. */
  readonly cacheDir?: string
  /** Commit the remote already has: the bundle excludes its history (part of the cache key). */
  readonly prereq?: string | null
  /** Bundles retained after a create (disk bound, newest by mtime). */
  readonly keep?: number
  readonly exec?: BundleExec
  readonly env?: NodeJS.ProcessEnv
}

export type GitBundleCacheResult =
  | {
      readonly kind: 'ok'
      readonly path: string
      readonly ref: string
      readonly created: boolean
      readonly pruned: readonly string[]
    }
  | { readonly kind: 'failed'; readonly detail: string }

/** Retained bundle files: bounds the cache's disk footprint to a few wave-sized bundles. */
const BUNDLE_CACHE_RETAINED = 8
const LOCK_POLL_START_MS = 20
const LOCK_POLL_CEILING_MS = 500
const HEADER_READ_CHUNK_BYTES = 4096
const REF_PREFIX = 'refs/kovo-bundle/'

const SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/

/** `${KOVO_CACHE_DIR:-~/.cache/kovo}/bundles` (hermetic test runs sandbox KOVO_CACHE_DIR). */
function defaultBundleCacheDir(env: NodeJS.ProcessEnv = process.env): string {
  return join(env.KOVO_CACHE_DIR?.trim() || join(homedir(), '.cache', 'kovo'), 'bundles')
}

const sleep = (ms: number): Promise<void> => new Promise(r => setTimeout(r, ms))

function mtimeOrNull(path: string): number | null {
  try {
    return statSync(path).mtimeMs
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/** The pre-owner lock text `<pid>:<nonce>` an older checkout sharing this cache dir still writes. */
const LEGACY_LOCK_RE = /^(\d+):[0-9a-f]+$/

function deadHolder(text: string): boolean {
  const legacy = LEGACY_LOCK_RE.exec(text)
  if (legacy) return !ownerAlive(Number(legacy[1]), null) // no identity recorded: PID probe alone, as before
  const rec = parseOwnerRecord(text)
  return rec === null || !ownerAlive(rec.pid, rec.owner)
}

/** Wait for and take `<lock>` (`{ pid, owner, nonce }`); a lock whose owner is proven dead is reclaimed. */
async function acquire(lock: string): Promise<() => void> {
  const nonce = randomBytes(6).toString('hex')
  const token = JSON.stringify({ pid: process.pid, owner: currentOwner(), nonce })
  let pollMs = LOCK_POLL_START_MS
  while (!createLockFile(lock, token)) {
    if (removeLockIf(lock, cur => deadHolder(cur.text)) !== null) continue
    await sleep(pollMs)
    pollMs = Math.min(pollMs * 2, LOCK_POLL_CEILING_MS)
  }
  return () => void removeLockIf(lock, cur => cur.text === token)
}

/** Keep the newest `keep` bundles (never `keepPath`); drop temp files left by dead creators. */
function prune(cacheDir: string, keep: number, keepPath: string): string[] {
  const bundles: { path: string; mtimeMs: number }[] = []
  for (const name of readdirSync(cacheDir)) {
    const path = join(cacheDir, name)
    const tmp = /\.bundle\.tmp\.([^.]+)$/.exec(name)
    if (tmp) {
      if (!ownerTagAlive(tmp[1]!)) rmSync(path, { force: true })
    } else if (name.endsWith('.bundle') && path !== keepPath) {
      const mtimeMs = mtimeOrNull(path) // a concurrent prune (another key's lock) may have removed it
      if (mtimeMs !== null) bundles.push({ path, mtimeMs })
    }
  }
  bundles.sort((a, b) => b.mtimeMs - a.mtimeMs)
  const drop = bundles.slice(Math.max(0, keep - 1)).map(b => b.path)
  for (const path of drop) rmSync(path, { force: true })
  return drop
}

/** Unique per creator call: the prereq (or `full`) plus pid and a random nonce. */
function creatorRef(sha: string, prereq: string | null): string {
  return `${REF_PREFIX}${sha}.${prereq ?? 'full'}.${process.pid}-${randomBytes(6).toString('hex')}`
}

/**
 * The `refs/kovo-bundle/` ref pointing at `sha` in the bundle header (text lines up to the first blank line), or a
 * failure detail (null when the file vanished). Reads the header in chunks until the terminating blank line; no size ceiling (headers are tiny).
 */
function bundleRef(path: string, sha: string): { ref: string } | { detail: string } | null {
  let fd: number
  try {
    fd = openSync(path, 'r')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null // pruned by a concurrent create
    throw err
  }
  let header = ''
  try {
    const buf = Buffer.alloc(HEADER_READ_CHUNK_BYTES)
    let pos = 0
    while (!header.includes('\n\n')) {
      const n = readSync(fd, buf, 0, buf.length, pos)
      if (n === 0) return { detail: `bundle cache: unterminated bundle header in ${path}` }
      header += buf.toString('latin1', 0, n)
      pos += n
    }
  } finally {
    closeSync(fd)
  }
  const lines = header.slice(0, header.indexOf('\n\n')).split('\n')
  for (const line of lines.slice(1)) {
    const [obj, name] = line.split(' ')
    if (obj === sha && name?.startsWith(REF_PREFIX)) return { ref: name }
  }
  return { detail: `bundle cache: no ${REF_PREFIX} ref for ${sha} in ${path}` }
}

async function createBundle(
  repoDir: string,
  sha: string,
  prereq: string | null,
  ref: string,
  tmp: string,
  exec: BundleExec,
  env: NodeJS.ProcessEnv | undefined,
): Promise<string | null> {
  const fail = (r: BundleExecResult) => r.stderr || r.error || `exit ${r.code}`
  const upd = await exec('git', ['-C', repoDir, 'update-ref', ref, sha], { env })
  if (upd.code !== 0) return fail(upd)
  try {
    const args = [
      '-C',
      repoDir,
      'bundle',
      'create',
      '-q',
      tmp,
      ...(prereq ? [`^${prereq}`] : []),
      ref,
    ]
    const res = await exec('git', args, { env })
    return res.code === 0 ? null : fail(res)
  } finally {
    // Only this creator's own ref, and only while it still points at `sha`.
    await exec('git', ['-C', repoDir, 'update-ref', '-d', ref, sha], { env })
  }
}

/** The cached bundle of commit `sha` (optionally excluding `prereq`), creating it once across concurrent callers. */
export async function ensureCachedGitBundle(
  repoDir: string,
  sha: string,
  opts: GitBundleCacheOptions = {},
): Promise<GitBundleCacheResult> {
  const prereq = opts.prereq ?? null
  if (!SHA_RE.test(sha))
    return { kind: 'failed', detail: `bundle cache: not a commit sha: ${JSON.stringify(sha)}` }
  if (prereq !== null && !SHA_RE.test(prereq)) {
    return { kind: 'failed', detail: `bundle cache: not a commit sha: ${JSON.stringify(prereq)}` }
  }
  const cacheDir = opts.cacheDir ?? defaultBundleCacheDir(opts.env)
  const keep = Math.max(1, opts.keep ?? BUNDLE_CACHE_RETAINED)
  const key = prereq ? `${sha}.${prereq}` : sha
  const path = join(cacheDir, `${key}.bundle`)
  /** A hit refreshes mtime (the prune order); null when absent (or pruned by a concurrent create meanwhile). */
  const hit = (): GitBundleCacheResult | null => {
    const now = new Date()
    try {
      utimesSync(path, now, now)
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
      throw err
    }
    const read = bundleRef(path, sha)
    if (read === null) return null
    if ('detail' in read) return { kind: 'failed', detail: read.detail }
    return { kind: 'ok', path, ref: read.ref, created: false, pruned: [] }
  }
  const early = hit()
  if (early) return early
  mkdirSync(cacheDir, { recursive: true, mode: 0o700 })
  const release = await acquire(join(cacheDir, `${key}.lock`))
  try {
    const cached = hit()
    if (cached) return cached
    const tmp = `${path}.tmp.${ownerTag()}`
    const ref = creatorRef(sha, prereq)
    const err = await createBundle(
      repoDir,
      sha,
      prereq,
      ref,
      tmp,
      opts.exec ?? execFilePromise,
      opts.env,
    )
    if (err !== null) {
      rmSync(tmp, { force: true })
      return { kind: 'failed', detail: err }
    }
    renameSync(tmp, path)
    return { kind: 'ok', path, ref, created: true, pruned: prune(cacheDir, keep, path) }
  } finally {
    release()
  }
}
