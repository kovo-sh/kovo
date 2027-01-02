/** Import, source-path, and directory graph used by the fast-test selector. */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import { posix, resolve } from 'node:path'
import { mjsSuitesOfShard } from './mjs-suite-shards.mts'
import type { RepoGuardScan } from './test-impact-repo-guards.mts'
import { PathLiteralSites } from './test-impact-literal-use.mts'
import { addRef, takeRuleDirRefs } from './test-impact-named-edges.mts'
import { filesByName, programsNamed, templateEnds } from './test-impact-named-programs.mts'
import { dynamicImportResolution, registryScripts } from './test-impact-opaque.mts'
import { codeMask, type DepKind, type FileScan, scanSource } from './test-impact-scan.mts'

export { dynamicImportResolution, type DynamicImportResolution } from './test-impact-opaque.mts'

import { isCodeFile } from './test-impact-code-file.mts'

export { isCodeFile } from './test-impact-code-file.mts'
export { codeMask, isTypeOnlyClause, scanSource } from './test-impact-scan.mts'

type UrlBarrelFolder = typeof import('./test-impact-url-barrel.mts').resolveUrlAndBarrelEdges
let urlBarrelFolder: UrlBarrelFolder | undefined
/**
 * The URL/barrel folder, loaded synchronously (`require(esm)`) on the first non-literal site that needs it: it imports
 * this module (its audit compares the unfolded graph), so a static import would be an ESM cycle, and graph callers that
 * never fold never load the parser. A load failure throws GraphError (callers widen to FULL).
 */
function urlBarrelFolderFor(file: string): UrlBarrelFolder {
  if (urlBarrelFolder) return urlBarrelFolder
  try {
    const mod = createRequire(import.meta.url)('./test-impact-url-barrel.mts') as {
      resolveUrlAndBarrelEdges: UrlBarrelFolder
    }
    return (urlBarrelFolder = mod.resolveUrlAndBarrelEdges)
  } catch (err) {
    throw new GraphError(`URL/barrel folder unavailable for ${file}: ${(err as Error).message}`)
  }
}

/** Top-level entries the graph never resolves into (the tree cache also tolerates their git-ignored content). */
export const IGNORED_TOP_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  '.git',
  'build',
  'dist',
  '.kovo',
])
const RESOLVE_SUFFIXES = [
  '',
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.mjs',
  '.cjs',
  '/index.ts',
  '/index.tsx',
  '/index.js',
]

class GraphError extends Error {}

export function toPosixRel(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '')
}

export interface ImportGraph {
  /** file → (target → edge kind); `import` wins when a target is both imported and path-referenced. */
  readonly forward: Map<string, Map<string, DepKind>>
  /**
   * The code files that the roots lead to by imports and paths, themselves included. Any other one in `forward` is there
   * only because a test says the name of a program, maybe of a file of its own, so its folder still counts.
   */
  readonly byPath: ReadonlySet<string>
  readonly preciseDirRefs: ReadonlyMap<string, ReadonlySet<string>>
  readonly dirRefs: Map<string, Set<string>>
  /** Non-test files naming a repo directory (runtime loaders): observers of a changed data file below it. */
  readonly runtimeDirRefs: Map<string, Set<string>>
  readonly opaque: Set<string>
  /** Files with a non-literal dynamic import (resolved via DYNAMIC_IMPORT_RESOLUTIONS, the URL/barrel folder, or opaque). */
  readonly dynamicFiles: Set<string>
  /**
   * file → code targets of its `path` edges whose every literal is name-only (`nameOnlyLiterals`): observers of the
   * target's own change (hop 0), never of what reaches the target (hop > 0).
   */
  readonly nameOnly: ReadonlyMap<string, ReadonlySet<string>>
  /** file → existing code files it names only as lookup-table keys: not in `forward` (`test-impact-named-edges.mts`). */
  readonly named: ReadonlyMap<string, ReadonlySet<string>>
  /** Folder → files naming it only as a table key or a compared bare `'../'`: in no `dirRefs` / `runtimeDirRefs`. */
  readonly namedDirRefs: ReadonlyMap<string, ReadonlySet<string>>
  /** Folder → gate rule modules scoped to it: not in `runtimeDirRefs`, but an observer that every merge check runs. */
  readonly ruleDirRefs: ReadonlyMap<string, ReadonlySet<string>>
}

/**
 * Reverse adjacency of `graph.forward`: `reverse` follows every edge kind, `reverseIndirect` every edge but a
 * name-only one (`graph.nameOnly`), `reverseImport` only `import` edges.
 */
export function buildReverseEdges(graph: ImportGraph): {
  reverse: Map<string, string[]>
  reverseIndirect: Map<string, string[]>
  reverseImport: Map<string, string[]>
} {
  const reverse = new Map<string, string[]>()
  const reverseIndirect = new Map<string, string[]>()
  const reverseImport = new Map<string, string[]>()
  for (const [from, tos] of graph.forward) {
    const named = graph.nameOnly.get(from)
    for (const [to, kind] of tos) {
      const maps = [reverse]
      if (!named?.has(to)) maps.push(reverseIndirect)
      if (kind === 'import') maps.push(reverseImport)
      for (const map of maps) {
        let list = map.get(to)
        if (!list) map.set(to, (list = []))
        list.push(from)
      }
    }
  }
  return { reverse, reverseIndirect, reverseImport }
}

export function listCodeFiles(root: string, dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(resolve(root, dir), { withFileTypes: true })) {
    const rel = `${dir}/${e.name}`
    if (e.isDirectory() && e.name !== 'node_modules') listCodeFiles(root, rel, out)
    else if (e.isFile() && isCodeFile(e.name)) out.push(rel)
  }
  return out
}

/**
 * Lazily scans every file reachable from `roots`. DIR_REF note: a path literal naming a directory
 * (`join(ROOT, 'src', 'server')`) makes the referrer depend on every file below it only when the referrer
 * is test-side (`tests/**`: suites that walk/read a tree). Runtime path helpers (`app-paths.ts`) and
 * `scripts/check-*` ratchets name directories without a content dependency a suite could observe (the
 * ratchets run as gate static checks on every run regardless of scope); they land in `runtimeDirRefs`,
 * consulted for a changed data file, and by the search for the change that broke a test. Template-import heads
 * (`` import(`../src/x/${n}.ts`) ``) are code dependencies and count for every file. `ghosts` (deleted changed files) resolve as files, and their
 * ancestors as directories, so every referrer still naming one gains an edge (never scanned themselves). A program that a
 * test-side file names without its path (`test-impact-named-programs.mts`) is a path dependency like any other.
 */
export function buildImportGraph(
  root: string,
  roots: readonly string[],
  ghosts: ReadonlySet<string> = new Set(),
  /** Fold non-literal dynamic imports via the URL/barrel folder; `false` keeps them opaque (its audit's baseline). */
  foldDynamic = false,
  guardEdges: RepoGuardScan['edges'] = new Map(),
): ImportGraph {
  const forward = new Map<string, Map<string, DepKind>>()
  const dirRefs = new Map<string, Set<string>>()
  const preciseDirRefs = new Map<string, Set<string>>()
  const runtimeDirRefs = new Map<string, Set<string>>()
  const ghostDirs = new Set<string>()
  for (const g of ghosts)
    for (let i = g.lastIndexOf('/'); i > 0; i = g.lastIndexOf('/', i - 1))
      ghostDirs.add(g.slice(0, i))
  const opaque = new Set<string>()
  const dynamicFiles = new Set<string>()
  const nameOnly = new Map<string, Set<string>>()
  const named = new Map<string, Set<string>>()
  const namedDirRefs = new Map<string, Set<string>>()
  const registryChecks = new Set<string>()
  const loadedDirs = new Map<string, string[]>()
  const statCache = new Map<string, 'file' | 'dir' | null>()
  const topEntries = new Set(readdirSync(root).filter(e => !IGNORED_TOP_DIRS.has(e)))
  const escapeRe = (x: string): string => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const pathHint = new RegExp(
    `['"\`](?:\\.\\.?/|(?:${[...topEntries].map(escapeRe).join('|')})['"\`/])`,
  )
  const kindOf = (rel: string): 'file' | 'dir' | null => {
    let k = statCache.get(rel)
    if (k !== undefined) return k
    k = ghosts.has(rel) ? 'file' : null
    try {
      const st = statSync(resolve(root, rel))
      k = st.isFile() ? 'file' : st.isDirectory() ? 'dir' : null
    } catch {}
    if (k === null && ghostDirs.has(rel)) k = 'dir'
    statCache.set(rel, k)
    return k
  }
  const inRepo = (rel: string): boolean =>
    rel !== '' &&
    rel !== '.' &&
    !rel.startsWith('../') &&
    rel !== '..' &&
    !rel.startsWith('/') &&
    !IGNORED_TOP_DIRS.has(rel.split('/')[0]) &&
    !rel.includes('/node_modules/')
  const importCache = new Map<string, string | null | undefined>()
  const resolveImport = (from: string, spec: string): string | null | undefined => {
    const key = `${posix.dirname(from)}\u0000${spec}`
    if (importCache.has(key)) return importCache.get(key)
    const hit = resolveImportUncached(from, spec)
    importCache.set(key, hit)
    return hit
  }
  const resolveImportUncached = (from: string, spec: string): string | null | undefined => {
    const clean = spec.replace(/[?#].*$/, '')
    let base: string
    if (clean.startsWith('./') || clean.startsWith('../') || clean === '.' || clean === '..') {
      base = posix.normalize(posix.join(posix.dirname(from), clean))
    } else if (clean.startsWith('/')) {
      base = posix.normalize(clean.slice(1))
    } else {
      return undefined // bare package / node builtin / virtual module: external
    }
    if (base.startsWith('../')) return undefined
    const stems = [base]
    const jsExt = /\.(m|c)?js$/.exec(base)
    if (jsExt)
      stems.unshift(
        base.slice(0, -jsExt[0].length) + `.${jsExt[1] ?? ''}ts`,
        base.slice(0, -jsExt[0].length) + '.tsx',
      )
    for (const stem of stems) {
      for (const suf of RESOLVE_SUFFIXES) {
        if (kindOf(stem + suf) === 'file') return stem + suf
      }
    }
    // `/x.js` that is not a repo file is a browser URL (served asset) or an absolute host path: external.
    return clean.startsWith('/') ? undefined : null
  }
  // Path literal: root-relative when its first segment is a top-level repo entry; `./`/`../` also file-relative.
  type PathHit = { rel: string; kind: 'file' | 'dir' }
  const NO_HITS: PathHit[] = []
  const rootLiteralCache = new Map<string, PathHit | null>()
  const hitFor = (rel: string): PathHit | null => {
    const kind = inRepo(rel) ? kindOf(rel) : null
    return kind ? { rel, kind } : null
  }
  const resolvePathLiteral = (from: string, raw: string): PathHit[] => {
    const relative = raw.startsWith('./') || raw.startsWith('../')
    const spec = relative
      ? raw.replace(/^\.\//, '').replace(/\/+$/, '')
      : raw.endsWith('/')
        ? raw.replace(/\/+$/, '')
        : raw
    const slash = spec.indexOf('/')
    let rootHit: PathHit | null = null
    if (topEntries.has(slash < 0 ? spec : spec.slice(0, slash))) {
      rootHit = rootLiteralCache.get(spec) ?? null
      if (!rootLiteralCache.has(spec))
        rootLiteralCache.set(spec, (rootHit = hitFor(posix.normalize(spec))))
    }
    // `spec` (trailing slashes stripped), never `raw`: `new URL('../src/x/', import.meta.url)` would key the dir
    // ref as 'src/x/', and the `${dir}/` prefix match against changed files could then never hit.
    const relHit = relative ? hitFor(posix.normalize(posix.join(posix.dirname(from), spec))) : null
    if (!rootHit && !relHit) return NO_HITS
    return [rootHit, relHit].filter((h): h is PathHit => h !== null)
  }
  const addDir = (dir: string, from: string, into = dirRefs): void => addRef(into, dir, from)
  const scopeFiles = new Map<string, string[]>()
  const scopeOf = (dir: string, file: string): string[] => {
    if (kindOf(dir) !== 'dir')
      throw new GraphError(`dynamic-import scope '${dir}' for ${file} is missing`)
    let files = scopeFiles.get(dir)
    if (!files) scopeFiles.set(dir, (files = listCodeFiles(root, dir)))
    return files
  }
  const { byName } = filesByName(root, IGNORED_TOP_DIRS, ghosts)
  const queue = [...roots]
  const seen = new Set<string>(roots)
  const sayNames: (readonly [test: string, programs: readonly string[]])[] = []
  let byPath: ReadonlySet<string> | undefined
  const follow = (targets: Iterable<string>): void => {
    for (const t of targets)
      if (!seen.has(t) && isCodeFile(t) && !ghosts.has(t)) {
        seen.add(t)
        queue.push(t)
      }
  }
  for (;;) {
    const file = queue.pop()
    if (file === undefined) {
      // Names come last: they add links and say nothing about how else a file is found.
      byPath ??= new Set(seen)
      const last = sayNames.pop()
      if (!last) break
      const [test, programs] = last
      const out = forward.get(test)!
      for (const f of programs) if (f !== test && !out.has(f)) out.set(f, 'path')
      follow(programs)
      continue
    }
    let src: string
    try {
      // latin1: no UTF-8 decode/validation; every pattern here is ASCII, so offsets stay self-consistent.
      src = readFileSync(resolve(root, file), 'latin1')
    } catch (err) {
      throw new GraphError(
        `cannot read ${file}: ${err instanceof Error ? err.message : String(err)}`,
      )
    }
    const testSide = file.startsWith('tests/')
    const scan = scanSource(src, testSide, pathHint)
    if (scan.opaque) opaque.add(file)
    const out = new Map<string, DepKind>()
    const sites = new PathLiteralSites()
    const addEdge = (to: string, kind: DepKind): void => {
      if (out.get(to) !== 'import') out.set(to, kind)
    }
    for (const [target, kind] of guardEdges.get(file) ?? []) {
      if (kind === 'directory') addDir(target, file, preciseDirRefs)
      else if (!isCodeFile(target) || kindOf(target) === 'file') {
        addEdge(target, kind)
        sites.add(target, 'file', []) // a repo-guard read / spawn: a real sink
      }
    }
    // A shard runs these files in child processes it names at run time: their dependencies are its own.
    for (const suite of mjsSuitesOfShard(root, file)) addEdge(suite, 'import')
    let mask: Uint8Array | null = null
    let maskUpTo = -1
    const isCode = (index: number): boolean => {
      if (index > maskUpTo) {
        maskUpTo = Math.min(src.length, Math.max(index + 8192, maskUpTo * 2)) // geometric: total lexing <= 2x
        mask = codeMask(src, maskUpTo)
      }
      return (mask as Uint8Array)[index] === 1
    }
    let dynamicOpaque = false
    // A test's literals that name no file by its exact path, and where the others stand.
    const loose: (typeof scan.deps)[number][] = []
    const exact = new Set<number>()
    const programs: string[] = []
    for (const dep of scan.deps) {
      if (dep.kind === 'import') {
        const target = resolveImport(file, dep.spec)
        if (target === undefined) continue
        if (target === null) {
          const asDir = posix.normalize(
            posix.join(posix.dirname(file), dep.spec.replace(/[?#].*$/, '')),
          )
          if (inRepo(asDir) && kindOf(asDir) === 'dir') {
            addDir(asDir, file)
            continue
          }
          // An unresolved static import makes only this file opaque (its reverse reach is always selected); tsc
          // still fails a really broken import.
          if (isCode(dep.index)) opaque.add(file)
          continue
        }
        if (inRepo(target)) addEdge(target, 'import')
        continue
      }
      const hits = resolvePathLiteral(file, dep.spec)
      if (hits.some(p => p.kind === 'file')) for (const at of dep.at) exact.add(at)
      else if (testSide) loose.push(dep)
      for (const p of hits) {
        if (p.kind === 'file') {
          addEdge(p.rel, 'path')
          sites.add(p.rel, 'file', dep.at)
        } else sites.add(p.rel, 'dir', dep.at)
      }
    }
    // Longest first: of `join(dir, 'lib', 'x.mts')` the joined path counts, not every `x.mts`.
    for (const { spec, at } of loose.sort((a, b) => b.at.length - a.at.length)) {
      if (at.some(i => exact.has(i))) continue
      const named = programsNamed(byName, spec)
      programs.push(...named)
      if (named.length > 0) for (const i of at) exact.add(i)
    }
    if (testSide) for (const end of templateEnds(src)) programs.push(...programsNamed(byName, end))
    if (programs.length > 0) sayNames.push([file, programs])
    for (const { prefix, index } of scan.dirPrefixes) {
      const dir = posix.normalize(posix.join(posix.dirname(file), prefix))
      if (inRepo(dir) && kindOf(dir) === 'dir') {
        addDir(dir, file)
        for (const f of scopeOf(dir, file)) addEdge(f, 'import') // any of them, chosen at run time
      } else if (isCode(index)) dynamicOpaque = true // template import rooted at repo root
    }
    for (const call of scan.unknownCalls) {
      if (call.literals.some(l => resolvePathLiteral(file, l).length > 0)) continue
      if (isCode(call.index)) dynamicOpaque = true
    }
    if (dynamicOpaque) {
      dynamicFiles.add(file)
      const resolution = dynamicImportResolution(file)
      if (resolution?.kind === 'scope') {
        for (const dir of resolution.dirs)
          for (const f of scopeOf(dir, file)) if (resolution.files.test(f)) addEdge(f, 'import')
      } else if (resolution?.kind === 'registry') {
        const reg = registryScripts(root, resolution)
        for (const f of reg.scripts) registryChecks.add(f)
        for (const f of reg.sources) addEdge(f, 'path')
        for (const f of reg.scripts) if (isCodeFile(f) && kindOf(f) === 'file') addEdge(f, 'import')
      } else if (resolution?.kind === 'modules') {
        for (const name of resolution.entries) {
          const f = resolveImport(file, `/${resolution.dir}/${name}`)
          if (!f) throw new GraphError(`bundle entry '${name}' for ${file} is missing`)
          addEdge(f, 'import')
        }
      } else if (!resolution && !foldDynamic) opaque.add(file)
      else if (!resolution) {
        // `module` / `scope` add edges, `external` adds nothing. `caller-supplied` is opaque: unlike a reviewed
        // DYNAMIC_IMPORT_RESOLUTIONS `callers` loader, nothing proves every caller (or a test runner's argv) is a literal.
        const folded = urlBarrelFolderFor(file)(root, [file]).get(file)
        const callerSupplied = folded?.dynamicSites.some(site =>
          site.resolutions.some(r => r.kind === 'caller-supplied'),
        )
        if (!folded || folded.opaque || callerSupplied) opaque.add(file)
        else
          for (const site of folded.dynamicSites)
            for (const r of site.resolutions) {
              if (r.kind === 'scope') loadedDirs.set(file, [...(loadedDirs.get(file) ?? []), r.dir])
              const targets =
                r.kind === 'module' ? [r.target] : r.kind === 'scope' ? scopeOf(r.dir, file) : []
              for (const f of targets) addEdge(f, 'import')
            }
      }
    }
    out.delete(file)
    // A test's file literals are spawn / read arguments (kept, unparsed).
    const names = sites.nameOnly(
      file,
      src,
      t => !testSide && out.get(t) === 'path' && isCodeFile(t),
    )
    for (const dir of sites.dirs())
      addDir(dir, file, names.keys.has(dir) ? namedDirRefs : testSide ? dirRefs : runtimeDirRefs) // see DIR_REF note
    for (const t of names.keys) {
      if (out.get(t) !== 'path') continue
      if (ghosts.has(t)) names.compared.add(t) // its table entry went stale
      else {
        out.delete(t)
        addRef(named, file, t)
      }
    }
    if (names.compared.size > 0) nameOnly.set(file, names.compared)
    forward.set(file, out)
    follow([...out.keys(), ...(named.get(file) ?? [])])
  }
  return {
    forward,
    byPath,
    dirRefs,
    preciseDirRefs,
    runtimeDirRefs,
    opaque,
    dynamicFiles,
    nameOnly,
    named,
    namedDirRefs,
    ruleDirRefs: takeRuleDirRefs(runtimeDirRefs, registryChecks, loadedDirs),
  }
}
