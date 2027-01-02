/**
 * The per-`HEAD`-SHA import graph of every tracked source file, as cached on disk: one map per SHA under
 * `~/.cache/kovo/symbol-maps/<sha>.json` (never `/tmp`), an LRU over the last `SYMBOL_MAP_RETAINED_SHAS` SHAs (a hit
 * refreshes mtime; writes prune the oldest and report what they pruned). A map is a pure function of its SHA, so a
 * cached one answers on a host that cannot build it (symbol-map-op.mts builds; symbol-facts.mts asks for a build).
 */
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

export const SYMBOL_MAP_SCHEMA = 'kovo-symbol-map-v1'
/** LRU depth of the on-disk cache: one map per recent HEAD SHA (a few MB of disk each, not a work budget). */
// kovo-cap: physical:SYMBOL_MAP_CACHE_RETAINED_SHAS
export const SYMBOL_MAP_RETAINED_SHAS = 5
// kovo-cap: physical: `git ls-tree` / `git cat-file --batch` stdout buffer for the whole repo at one SHA.
const GIT_OBJECT_BUFFER_BYTES = 512 << 20
export const SOURCE_FILE_RE = /\.(?:[cm]?[jt]s|[jt]sx)$/
const SHA_FILE_RE = /^[0-9a-f]{40,64}\.json$/

/** Per-SHA static import graph: `imports[i]` lists indices into `files` that `files[i]` imports directly. */
export type RepoSymbolMap = {
  readonly schema: typeof SYMBOL_MAP_SCHEMA
  readonly headSha: string
  readonly files: readonly string[]
  readonly imports: readonly (readonly number[])[]
}

export type SymbolMapLoad = {
  readonly map: RepoSymbolMap
  readonly cachePath: string
  /** `hit` = loaded from cache; otherwise why it was (re)built. */
  readonly cache: 'hit' | 'absent' | 'corrupt' | 'stale_schema'
  readonly elapsedMs: number
  /** Cache files removed by the LRU prune after a build (oldest first). */
  readonly pruned: readonly string[]
}

export function defaultSymbolMapCacheDir(): string {
  return join(homedir(), '.cache', 'kovo', 'symbol-maps')
}

export function gitObjects(repoDir: string, args: readonly string[], input?: string): Buffer {
  const r = spawnSync('git', ['-C', repoDir, ...args], {
    input,
    maxBuffer: GIT_OBJECT_BUFFER_BYTES,
  })
  if (r.status !== 0) {
    const detail = r.error?.message ?? r.stderr.toString('utf8').trim()
    throw new Error(`git ${args[0]} failed in ${repoDir}: ${detail}`)
  }
  return r.stdout
}

export function resolveHeadSha(repoDir: string): string {
  return gitObjects(repoDir, ['rev-parse', '--verify', 'HEAD^{commit}']).toString('utf8').trim()
}

function parseCachedMap(text: string, headSha: string): RepoSymbolMap | 'corrupt' | 'stale_schema' {
  try {
    return parseSymbolMap(JSON.parse(text), headSha)
  } catch {
    return 'corrupt' // a torn/foreign cache file is rebuilt; the outcome is reported as `cache: 'corrupt'`
  }
}

/** `parsed` as the map of `headSha`, or why it is none. */
export function parseSymbolMap(
  parsed: unknown,
  headSha: string,
): RepoSymbolMap | 'corrupt' | 'stale_schema' {
  const map = parsed as Partial<RepoSymbolMap> | null
  if (!map || typeof map !== 'object') return 'corrupt'
  if (map.schema !== SYMBOL_MAP_SCHEMA) return 'stale_schema'
  const files = map.files
  const imports = map.imports
  if (map.headSha !== headSha || !Array.isArray(files) || !Array.isArray(imports)) return 'corrupt'
  if (imports.length !== files.length) return 'corrupt'
  return map as RepoSymbolMap
}

/** Keep the `keep` most recently used `<sha>.json` maps; returns the removed file names, oldest first. */
function pruneCache(cacheDir: string, keep: number): string[] {
  const entries = readdirSync(cacheDir)
    .filter(name => SHA_FILE_RE.test(name))
    .map(name => ({ name, mtimeMs: statSync(join(cacheDir, name)).mtimeMs }))
    .sort((a, b) => b.mtimeMs - a.mtimeMs || (a.name < b.name ? -1 : 1))
  const stale = entries.slice(keep).reverse()
  for (const { name } of stale) rmSync(join(cacheDir, name), { force: true })
  return stale.map(entry => entry.name)
}

/** Load the map for `headSha` (default: the repo's HEAD) from `cacheDir`; on a miss `build` it and cache it. */
export function loadSymbolMap(
  {
    repoDir,
    cacheDir,
    headSha = resolveHeadSha(repoDir),
  }: { repoDir: string; cacheDir: string; headSha?: string },
  build: (headSha: string) => RepoSymbolMap,
): SymbolMapLoad {
  const started = performance.now()
  const cachePath = join(cacheDir, `${headSha}.json`)
  let cache: SymbolMapLoad['cache'] = 'absent'
  if (existsSync(cachePath)) {
    const cached = parseCachedMap(readFileSync(cachePath, 'utf8'), headSha)
    if (typeof cached === 'object') {
      const now = new Date()
      utimesSync(cachePath, now, now)
      const elapsedMs = Math.round(performance.now() - started)
      return { map: cached, cachePath, cache: 'hit', elapsedMs, pruned: [] }
    }
    cache = cached
  }
  const map = build(headSha)
  mkdirSync(cacheDir, { recursive: true })
  const tmp = `${cachePath}.tmp-${process.pid}`
  writeFileSync(tmp, JSON.stringify(map))
  renameSync(tmp, cachePath)
  const pruned = pruneCache(cacheDir, SYMBOL_MAP_RETAINED_SHAS)
  return { map, cachePath, cache, elapsedMs: Math.round(performance.now() - started), pruned }
}
