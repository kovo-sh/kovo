/**
 * The parser half of the dispatcher's repo views: the per-SHA import graph (symbol-map.mts) and the outlines of leased
 * files (turn0-symbol-outline.mts). Run through pool-op.mts by symbol-facts.mts.
 *
 * File contents of the graph come from the git object store at its SHA (`git ls-tree` + one `git cat-file --batch`), never
 * from a dirty worktree. Edges come from TypeScript's scanner-only pre-processor (`ts.preProcessFile`: static/dynamic
 * `import`, `export … from`, `require`) and resolve through the shared `resolutionCandidates` of `ts-imports.ts` against
 * the in-memory HEAD file set (no per-edge stat).
 */
import { readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import ts from 'typescript-v6'
import { poolOpMain } from './pool-op-main.mts'
import {
  gitObjects,
  loadSymbolMap,
  type RepoSymbolMap,
  SOURCE_FILE_RE,
  SYMBOL_MAP_SCHEMA,
  type SymbolMapLoad,
} from './symbol-map.mts'
import {
  isNodeBuiltinSpecifier,
  loadResolverConfig,
  resolutionCandidates,
  type ResolverConfig,
} from './ts-imports.ts'
import type { OutlineEntry } from './turn0-outline-text.mts'
import { outlineTopLevelSymbols } from './turn0-symbol-outline.mts'

/** Every tracked source blob at `sha`, as `[path, objectId]` pairs sorted by path. */
function listSourceBlobs(repoDir: string, sha: string): [string, string][] {
  const out: [string, string][] = []
  for (const record of gitObjects(repoDir, ['ls-tree', '-r', '-z', '--full-tree', sha])
    .toString('utf8')
    .split('\0')) {
    const tab = record.indexOf('\t')
    if (tab < 0) continue
    const [, type, oid] = record.slice(0, tab).split(' ')
    const path = record.slice(tab + 1)
    if (type === 'blob' && SOURCE_FILE_RE.test(path)) out.push([path, oid!])
  }
  return out.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
}

/** Read blob texts in one `git cat-file --batch` round trip, in `oids` order. */
function readBlobs(repoDir: string, oids: readonly string[]): string[] {
  if (oids.length === 0) return []
  const buf = gitObjects(repoDir, ['cat-file', '--batch'], `${oids.join('\n')}\n`)
  const texts: string[] = []
  let at = 0
  for (const oid of oids) {
    const eol = buf.indexOf(0x0a, at)
    const header = buf.toString('utf8', at, eol).split(' ')
    if (header[0] !== oid || header[1] !== 'blob')
      throw new Error(`git cat-file --batch: unexpected header "${header.join(' ')}" for ${oid}`)
    const size = Number(header[2])
    texts.push(buf.toString('utf8', eol + 1, eol + 1 + size))
    at = eol + 1 + size + 1
  }
  return texts
}

/** Resolve one specifier from `fromRel` against the in-memory file set (relative paths and tsconfig aliases). */
function resolveInSet(
  specifier: string,
  fromRel: string,
  known: ReadonlyMap<string, number>,
  config: ResolverConfig,
): number | null {
  const clean = specifier.replace(/[?#].*$/, '')
  const bases: string[] = []
  if (clean === '.' || clean === '..' || clean.startsWith('./') || clean.startsWith('../')) {
    bases.push(posix.join(posix.dirname(fromRel), clean))
  } else {
    for (const alias of config.aliases) {
      const matches = alias.wildcard
        ? clean.startsWith(alias.prefix) &&
          clean.endsWith(alias.suffix) &&
          clean.length >= alias.prefix.length + alias.suffix.length
        : clean === alias.prefix
      if (!matches) continue
      const captured = alias.wildcard
        ? clean.slice(alias.prefix.length, clean.length - alias.suffix.length)
        : ''
      bases.push(...alias.targets.map(target => posix.normalize(target.replace('*', captured))))
      break
    }
  }
  for (const base of bases) {
    for (const candidate of resolutionCandidates(base)) {
      const hit = known.get(posix.normalize(candidate))
      if (hit !== undefined) return hit
    }
  }
  return null
}

/** Direct in-repo import targets of one file's text (scanner-only pre-processor; no AST, no typechecker). */
function scanImports(
  text: string,
  fileRel: string,
  known: ReadonlyMap<string, number>,
  config: ResolverConfig,
): number[] {
  const targets = new Set<number>()
  for (const ref of ts.preProcessFile(text, true, true).importedFiles) {
    if (isNodeBuiltinSpecifier(ref.fileName)) continue
    const hit = resolveInSet(ref.fileName, fileRel, known, config)
    if (hit !== null && hit !== known.get(fileRel)) targets.add(hit)
  }
  return [...targets].sort((a, b) => a - b)
}

/** Build the static import graph of every tracked source file at `headSha`. */
export function buildRepoSymbolMap(repoDir: string, headSha: string): RepoSymbolMap {
  const blobs = listSourceBlobs(repoDir, headSha)
  const files = blobs.map(([path]) => path)
  const known = new Map(files.map((file, index) => [file, index] as const))
  const config = loadResolverConfig(repoDir)
  const texts = readBlobs(
    repoDir,
    blobs.map(([, oid]) => oid),
  )
  const imports = texts.map((text, index) => scanImports(text, files[index]!, known, config))
  return { schema: SYMBOL_MAP_SCHEMA, headSha, files, imports }
}

/** The map of `repoDir`'s HEAD, built in this process on a cache miss. */
export const symbolMapHere = (at: { repoDir: string; cacheDir: string }): SymbolMapLoad =>
  loadSymbolMap(at, headSha => buildRepoSymbolMap(at.repoDir, headSha))

export interface SymbolQuestion {
  /** Build the map of this commit; null: the asker has it cached. */
  readonly mapOf: string | null
  /** Files to outline, as they are in the working tree. */
  readonly outline: readonly string[]
}
export interface SymbolAnswer {
  readonly map: RepoSymbolMap | null
  /** One entry per asked file; null = the working tree has no such file. */
  readonly outlines: Readonly<Record<string, readonly OutlineEntry[] | null>>
}

function outlineOf(root: string, file: string): OutlineEntry[] | null {
  try {
    return outlineTopLevelSymbols(readFileSync(join(root, file), 'utf8'), file)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
    return null
  }
}

export const symbolAnswer = (root: string, q: SymbolQuestion): SymbolAnswer => ({
  map: q.mapOf === null ? null : buildRepoSymbolMap(root, q.mapOf),
  outlines: Object.fromEntries(q.outline.map(f => [f, outlineOf(root, f)])),
})

poolOpMain(import.meta.url, symbolAnswer)
