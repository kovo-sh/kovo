/**
 * The repo-guard derivation cache's on-disk layout (split out of `test-impact-repo-guards.mts`): ONE file per guard
 * analyser identity, `${KOVO_CACHE_DIR:-~/.cache/kovo}/test-impact-repo-guards/<analyzer>.json`, so a branch that edits
 * guard-logic modules writes its own file beside main's instead of evicting it (the next main gate stays warm). A read
 * refreshes the file's mtime and every write prunes the directory to the {@link KEPT_ANALYZERS} most recently used
 * analyser files (disk retention: a pruned analyser only re-derives on its next scan).
 *
 * `KOVO_TEST_IMPACT_READ_CACHE_DIR` names a second cache directory that lookups fall back to and never write: a test with
 * a private, empty `KOVO_CACHE_DIR` sets it to read what the host's gates already derived (`readOnlyCacheDir`).
 */
import { mkdirSync, readFileSync, readdirSync, rmSync, statSync, utimesSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve as resolvePath } from 'node:path'
import { atomicWriteJsonSync } from './atomic-json.mts'
import type { CacheEntry } from './test-impact-repo-guards-scan.mts'

const CACHE_DIR = 'test-impact-repo-guards'
/** Analyser versions kept per host: main plus the branches currently fanned out over it. */
const KEPT_ANALYZERS = 3
const ANALYZER_FILE_RE = /^[0-9a-f]{64}\.json$/

type ProcEnv = Readonly<Record<string, string | undefined>>
type Entries = Readonly<Record<string, CacheEntry>>

interface CacheFile {
  readonly analyzer: string
  readonly tests: Entries
}

const isMissing = (err: unknown): boolean =>
  err instanceof Error && (err as NodeJS.ErrnoException).code === 'ENOENT'

/** The per-host, per-analyser cache file: `${KOVO_CACHE_DIR:-$HOME/.cache/kovo}/test-impact-repo-guards/<id>.json`. */
export function repoGuardCachePath(analyzer: string, env: ProcEnv = process.env): string {
  if (!/^[0-9a-f]{64}$/.test(analyzer))
    throw new Error(
      `test-impact-repo-guards: analyser id ${JSON.stringify(analyzer)} is not a sha256`,
    )
  const dir = env.KOVO_CACHE_DIR?.trim() || join(env.HOME?.trim() || homedir(), '.cache', 'kovo')
  return resolvePath(dir, CACHE_DIR, `${analyzer}.json`)
}

/** `<read-only cache dir>/<name>`, or null when none is set or it is the lookup's own directory `own`. */
export function readOnlyCacheDir(name: string, own: string, env: ProcEnv): string | null {
  const base = env.KOVO_TEST_IMPACT_READ_CACHE_DIR?.trim()
  if (!base) return null
  const dir = resolvePath(base, name)
  return dir === own ? null : dir
}

/** The entries stored at `path` (none when absent, e.g. pruned by a concurrent writer). */
function readEntries(path: string, analyzer: string): Entries {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    if (isMissing(err)) return {}
    throw err
  }
  const file = JSON.parse(text) as CacheFile
  if (file.analyzer !== analyzer)
    throw new Error(
      `test-impact-repo-guards: ${path} holds analyser ${file.analyzer}, not ${analyzer}`,
    )
  return file.tests
}

/** The cached entries of `analyzer` at `path`, over those of the read-only cache directory (if one is set). */
export function readRepoGuardCache(
  path: string,
  analyzer: string,
  env: ProcEnv = process.env,
): Entries {
  const own = readEntries(path, analyzer)
  try {
    const now = new Date()
    utimesSync(path, now, now)
  } catch (err) {
    if (!isMissing(err)) throw err
  }
  const shared = readOnlyCacheDir(CACHE_DIR, resolvePath(path, '..'), env)
  return shared ? { ...readEntries(join(shared, `${analyzer}.json`), analyzer), ...own } : own
}

/**
 * Merges `derived` into the LATEST file of `analyzer` (another gate may have published since the caller read it) and
 * publishes it by same-directory rename, then prunes the least recently used other analysers' files.
 */
export function writeRepoGuardCache(path: string, analyzer: string, derived: Entries): void {
  const dir = resolvePath(path, '..')
  mkdirSync(dir, { recursive: true })
  atomicWriteJsonSync(path, {
    analyzer,
    tests: { ...readEntries(path, analyzer), ...derived },
  } satisfies CacheFile)
  const files: { readonly name: string; readonly mtimeMs: number }[] = []
  for (const name of readdirSync(dir)) {
    if (!ANALYZER_FILE_RE.test(name)) continue
    try {
      files.push({ name, mtimeMs: statSync(join(dir, name)).mtimeMs })
    } catch (err) {
      if (!isMissing(err)) throw err
    }
  }
  files.sort((a, b) => b.mtimeMs - a.mtimeMs || a.name.localeCompare(b.name))
  const own = `${analyzer}.json`
  const kept = new Set(
    [own, ...files.filter(f => f.name !== own).map(f => f.name)].slice(0, KEPT_ANALYZERS),
  )
  for (const { name } of files) if (!kept.has(name)) rmSync(join(dir, name), { force: true })
}
