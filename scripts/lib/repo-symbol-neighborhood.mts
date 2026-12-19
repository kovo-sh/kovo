/**
 * Turn-0 1-hop repo symbol / caller / test neighborhood for worker briefs (THROUGHPUT-LAYER3-END2END: c).
 *
 * Workers burn their first turns on `rg`/`find` sweeps to learn who imports a leased file and which tests pin it.
 * This module answers that statically, at `$0`, before Turn 0:
 *
 *   1. `loadOrBuildSymbolMap` builds (or loads) a per-`HEAD`-SHA import graph of every tracked source file. File
 *      contents come from the git object store at that SHA (`git ls-tree` + one `git cat-file --batch`), so a cached
 *      map is a pure function of its SHA, never of a dirty worktree. Edges come from TypeScript's scanner-only
 *      pre-processor (`ts.preProcessFile`: static/dynamic `import`, `export … from`, `require`) and resolve through
 *      the shared `resolutionCandidates` of `ts-imports.ts` against the in-memory HEAD file set (no per-edge stat).
 *      Maps live under `~/.cache/kovo/symbol-maps/<sha>.json` (never `/tmp`); the directory is an LRU over the last
 *      `SYMBOL_MAP_RETAINED_SHAS` SHAs (a hit refreshes mtime; writes prune the oldest and report what they pruned).
 *   2. `formatTurn0SymbolNeighborhood` renders `## Turn-0 Symbol & Caller Neighborhood` for the concrete leased
 *      source files: exported symbols (parser-only AST of the leased file), direct in-repo imports, direct reverse
 *      importers (callers) and direct importers under `tests/`. Lists are sorted and bounded per file; every
 *      truncation is rendered as an explicit `+N more` tail, never silently dropped.
 *
 * Errors (git failure, unreadable cache directory) throw: the dispatch-side wrapper in
 * `dispatch-lease-prompt-inject.mts` turns them into a structured `unavailable` outcome so dispatch never blocks.
 *
 * CLI (prints the section, or a note when no leased source file qualifies):
 *   node scripts/lib/repo-symbol-neighborhood.mts [--repo <dir>] [--cache-dir <dir>] [--json] <leased path>...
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
import { join, posix, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'
import {
  isNodeBuiltinSpecifier,
  loadResolverConfig,
  resolutionCandidates,
  type ResolverConfig,
} from './ts-imports.ts'

export const TURN0_NEIGHBORHOOD_HEADING = '## Turn-0 Symbol & Caller Neighborhood'
const SYMBOL_MAP_SCHEMA = 'kovo-symbol-map-v1'
/** LRU depth of the on-disk cache: one map per recent HEAD SHA (a few MB of disk each, not a work budget). */
// kovo-cap: physical:SYMBOL_MAP_CACHE_RETAINED_SHAS
export const SYMBOL_MAP_RETAINED_SHAS = 5
/** Per-list render bound so the prompt section stays compact; the overflow is rendered as `+N more`. */
// kovo-cap: render:lane=turn0-symbol-neighborhood
const RENDER_ITEMS_PER_LIST = 12
/** Exported-symbol render bound per leased file; the overflow is rendered as `+N more`. */
// kovo-cap: render:lane=turn0-symbol-neighborhood
const RENDER_EXPORTS_PER_FILE = 24
// kovo-cap: physical: `git ls-tree` / `git cat-file --batch` stdout buffer for the whole repo at one SHA.
const GIT_OBJECT_BUFFER_BYTES = 512 << 20
const SOURCE_FILE_RE = /\.(?:[cm]?[jt]s|[jt]sx)$/
const GLOB_CHARS_RE = /[*?[\]{}]/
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

export type Turn0Neighborhood =
  | { readonly kind: 'empty'; readonly reason: 'no_source_files' }
  | {
      readonly kind: 'rendered'
      readonly markdown: string
      readonly files: readonly string[]
      readonly load: SymbolMapLoad
    }

export function defaultSymbolMapCacheDir(): string {
  return join(homedir(), '.cache', 'kovo', 'symbol-maps')
}

function git(repoDir: string, args: readonly string[], input?: string): Buffer {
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
  return git(repoDir, ['rev-parse', '--verify', 'HEAD^{commit}']).toString('utf8').trim()
}

/** Every tracked source blob at `sha`, as `[path, objectId]` pairs sorted by path. */
function listSourceBlobs(repoDir: string, sha: string): [string, string][] {
  const out: [string, string][] = []
  for (const record of git(repoDir, ['ls-tree', '-r', '-z', '--full-tree', sha])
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
  const buf = git(repoDir, ['cat-file', '--batch'], `${oids.join('\n')}\n`)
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

function parseCachedMap(text: string, headSha: string): RepoSymbolMap | 'corrupt' | 'stale_schema' {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return 'corrupt' // a torn/foreign cache file is rebuilt; the outcome is reported as `cache: 'corrupt'`
  }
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

/** Load the map for `headSha` (default: the repo's HEAD) from `cacheDir`, building and caching it on a miss. */
export function loadOrBuildSymbolMap({
  repoDir,
  cacheDir,
  headSha = resolveHeadSha(repoDir),
}: {
  repoDir: string
  cacheDir: string
  headSha?: string
}): SymbolMapLoad {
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
  const map = buildRepoSymbolMap(repoDir, headSha)
  mkdirSync(cacheDir, { recursive: true })
  const tmp = `${cachePath}.tmp-${process.pid}`
  writeFileSync(tmp, JSON.stringify(map))
  renameSync(tmp, cachePath)
  const pruned = pruneCache(cacheDir, SYMBOL_MAP_RETAINED_SHAS)
  return { map, cachePath, cache, elapsedMs: Math.round(performance.now() - started), pruned }
}

type ExportGroups = Record<
  'fn' | 'class' | 'type' | 'const' | 'enum' | 'namespace' | 'reexport',
  string[]
>

function bindingNames(name: ts.BindingName): string[] {
  if (ts.isIdentifier(name)) return [name.text]
  return name.elements.flatMap(el => (ts.isOmittedExpression(el) ? [] : bindingNames(el.name)))
}

function hasModifier(node: ts.Node, kind: ts.SyntaxKind): boolean {
  return (
    (ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined)?.some(m => m.kind === kind) ??
    false
  )
}

/** Top-level exported symbol names of one source text, grouped by declaration kind (parser-only AST). */
function exportedSymbols(text: string, fileRel: string): ExportGroups {
  const groups: ExportGroups = {
    fn: [],
    class: [],
    type: [],
    const: [],
    enum: [],
    namespace: [],
    reexport: [],
  }
  const sf = ts.createSourceFile(fileRel, text, ts.ScriptTarget.Latest, false)
  for (const stmt of sf.statements) {
    if (ts.isExportDeclaration(stmt)) {
      const from =
        stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)
          ? stmt.moduleSpecifier.text
          : null
      const clause = stmt.exportClause
      if (!clause) groups.reexport.push(`* from '${from}'`)
      else if (ts.isNamespaceExport(clause)) groups.reexport.push(`* as ${clause.name.text}`)
      else
        for (const el of clause.elements)
          (from === null
            ? stmt.isTypeOnly || el.isTypeOnly
              ? groups.type
              : groups.const
            : groups.reexport
          ).push(el.name.text)
      continue
    }
    if (ts.isExportAssignment(stmt)) {
      groups.const.push('default')
      continue
    }
    if (!hasModifier(stmt, ts.SyntaxKind.ExportKeyword)) continue
    const isDefault = hasModifier(stmt, ts.SyntaxKind.DefaultKeyword)
    const named = (node: { name?: ts.Identifier | ts.ModuleName }) =>
      isDefault ? 'default' : node.name ? node.name.text : 'default'
    if (ts.isFunctionDeclaration(stmt)) groups.fn.push(named(stmt))
    else if (ts.isClassDeclaration(stmt)) groups.class.push(named(stmt))
    else if (ts.isInterfaceDeclaration(stmt) || ts.isTypeAliasDeclaration(stmt))
      groups.type.push(stmt.name.text)
    else if (ts.isEnumDeclaration(stmt)) groups.enum.push(stmt.name.text)
    else if (ts.isModuleDeclaration(stmt)) groups.namespace.push(stmt.name.text)
    else if (ts.isVariableStatement(stmt))
      groups.const.push(...stmt.declarationList.declarations.flatMap(d => bindingNames(d.name)))
  }
  for (const list of Object.values(groups)) list.sort()
  return groups
}

function bounded(items: readonly string[], limit: number, code: boolean): string {
  const shown = items.slice(0, limit).map(item => (code ? `\`${item}\`` : item))
  const more = items.length - shown.length
  return more > 0 ? `${shown.join(', ')}, … +${more} more` : shown.join(', ')
}

const isTestPath = (file: string): boolean =>
  file.startsWith('tests/') || /\.(?:test|spec)\.[cm]?[jt]sx?$/.test(file)

/** Concrete leased source files: no globs, no directories, sorted and de-duplicated. */
function concreteSourceFiles(lease: readonly string[]): string[] {
  const files = lease
    .map(entry => entry.trim().replace(/^\.\//, ''))
    .filter(
      entry =>
        entry && !GLOB_CHARS_RE.test(entry) && !entry.endsWith('/') && SOURCE_FILE_RE.test(entry),
    )
  return [...new Set(files)].sort()
}

function renderFile(
  file: string,
  repoDir: string,
  map: RepoSymbolMap,
  reverse: readonly number[][],
): string[] {
  const lines = [`### \`${file}\``]
  const index = map.files.indexOf(file)
  let text: string | null = null
  try {
    text = readFileSync(join(repoDir, file), 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
  }
  if (text === null && index < 0) {
    lines.push(
      '- not present at this HEAD or in the worktree (new file): no static neighborhood yet',
    )
    return lines
  }
  if (text !== null) {
    const groups = exportedSymbols(text, file)
    const exported = Object.entries(groups)
      .filter(([, names]) => names.length > 0)
      .flatMap(([kind, names]) => names.map(name => `${kind} ${name}`))
    lines.push(
      exported.length
        ? `- exports (${exported.length}): ${bounded(exported, RENDER_EXPORTS_PER_FILE, true)}`
        : '- exports: none',
    )
  } else {
    lines.push('- exports: deleted in the worktree (graph below is from HEAD)')
  }
  if (index < 0) {
    lines.push('- not tracked at this HEAD (untracked new file): no reverse importers yet')
    return lines
  }
  const imports = map.imports[index]!.map(i => map.files[i]!)
  const importers = reverse[index]!.map(i => map.files[i]!)
  const callers = importers.filter(f => !isTestPath(f))
  const tests = importers.filter(f => f.startsWith('tests/'))
  const list = (label: string, items: readonly string[]) =>
    `- ${label} (${items.length})${items.length ? `: ${bounded(items, RENDER_ITEMS_PER_LIST, true)}` : ''}`
  lines.push(list('imports', imports), list('callers', callers), list('tests', tests))
  return lines
}

/** Render the Turn-0 neighborhood section for the concrete leased source files (empty when none qualify). */
export function formatTurn0SymbolNeighborhood({
  repoDir,
  lease,
  cacheDir,
}: {
  repoDir: string
  lease: readonly string[]
  cacheDir: string
}): Turn0Neighborhood {
  const files = concreteSourceFiles(lease)
  if (files.length === 0) return { kind: 'empty', reason: 'no_source_files' }
  const load = loadOrBuildSymbolMap({ repoDir, cacheDir })
  const { map } = load
  const reverse: number[][] = map.files.map(() => [])
  map.imports.forEach((targets, from) => {
    for (const target of targets) reverse[target]!.push(from)
  })
  const markdown = [
    TURN0_NEIGHBORHOOD_HEADING,
    '',
    `Static 1-hop map at HEAD \`${map.headSha.slice(0, 12)}\`: direct edges only (static/dynamic import, ` +
      'export-from, require). Use it instead of a repo-wide `rg` sweep; widen only for transitive impact.',
    '',
    ...files.flatMap((file, i) => [...(i ? [''] : []), ...renderFile(file, repoDir, map, reverse)]),
  ].join('\n')
  return { kind: 'rendered', markdown, files, load }
}

function main(argv: readonly string[]): number {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    options: {
      repo: { type: 'string' },
      'cache-dir': { type: 'string' },
      json: { type: 'boolean' },
    },
  })
  const repoDir = resolve(values.repo ?? process.cwd())
  const cacheDir = resolve(values['cache-dir'] ?? defaultSymbolMapCacheDir())
  const result = formatTurn0SymbolNeighborhood({ repoDir, lease: positionals, cacheDir })
  if (values.json) {
    const load =
      result.kind === 'rendered'
        ? {
            cache: result.load.cache,
            cachePath: result.load.cachePath,
            elapsedMs: result.load.elapsedMs,
            pruned: result.load.pruned,
          }
        : null
    const summary =
      result.kind === 'rendered' ? { kind: result.kind, files: result.files, load } : result
    process.stdout.write(`${JSON.stringify(summary)}\n`)
  } else if (result.kind === 'rendered') {
    process.stdout.write(`${result.markdown}\n`)
  } else {
    process.stderr.write(`no concrete leased source files (${result.reason})\n`)
  }
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  process.exitCode = main(process.argv.slice(2))
