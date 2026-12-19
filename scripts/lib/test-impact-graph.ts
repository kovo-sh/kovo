/** Import, source-path, and directory graph used by the fast-test selector. */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import { posix, resolve } from 'node:path'
import type { RepoGuardScan } from './test-impact-repo-guards.mts'
import { PathLiteralSites } from './test-impact-literal-use.mts'
import { dynamicImportResolution, registryScripts } from './test-impact-opaque.mts'

export {
  DYNAMIC_IMPORT_RESOLUTIONS,
  dynamicImportResolution,
  type DynamicImportResolution,
} from './test-impact-opaque.mts'

const CODE_EXT_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/
/** JS/TS module path (graph-scanned); anything else is a data file traced through its referrers. */
export const isCodeFile = (f: string): boolean => CODE_EXT_RE.test(f)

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

/** Generated-bundle reads (UI build) make a test-side file opaque: the bundle depends on all of src/. */
const GENERATED_BUNDLE_RE =
  /build\/(?:server|client)\b|npm run build|['"]run['"]\s*,\s*['"]build['"]/
const IGNORED_TOP_DIRS = new Set(['node_modules', '.git', 'build', 'dist', '.kovo'])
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

/** `import|export <clause> from 'x'` (group 1 = clause) and side-effect `import 'x'` (no clause), one pass. */
const STATIC_RE = /\b(?:import|export)\s*(?:([^;'"`]*?)\bfrom\s*)?(['"])([^'"\n]+)\2/g
const STATEMENT_KEYWORD_RE = /\n\s*(?:import|export)\b/g
const CALL_RE = /(?<![\w$.])(?:import|require|require\.resolve|import\.meta\.resolve)\s*\(\s*/g
const URL_RE = /\bnew\s+URL\(\s*(['"`])([^'"`\n$]+)\1\s*,\s*import\.meta\.url/g
const LITERAL_RE = /(['"`])([\w.@/[\]+-]{1,240})\1/g

type DepKind = 'import' | 'path'

interface FileScan {
  /**
   * `lazy`: a call-site load (`import('x')` / `require('x')`), executed only when its enclosing code runs. `at`: the
   * opening-quote offsets of the string literal(s) a `path` spec was read from (empty: not a plain literal).
   */
  readonly deps: Array<{
    spec: string
    kind: DepKind
    index: number
    lazy: boolean
    at: readonly number[]
  }>
  /** Template-import static heads (`../src/dir`) → directory-prefix dependency. */
  readonly dirPrefixes: Array<{ prefix: string; index: number }>
  /** Non-literal `import(expr)` / `require(expr)`: opaque unless `expr` embeds a resolvable repo path literal. */
  readonly unknownCalls: Array<{ literals: string[]; index: number }>
  /** File-level opacity (generated-bundle reads on the test side). */
  readonly opaque: boolean
}

class GraphError extends Error {}

export function toPosixRel(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '')
}

/**
 * Comment/string/template/regex-aware lexer mask: `mask[i] === 1` iff char `i` is executable code
 * (template `${…}` bodies count as code). Used only to re-check suspicious regex hits, so speed is secondary.
 */
export function codeMask(src: string, upTo = src.length): Uint8Array {
  const mask = new Uint8Array(src.length)
  const KW =
    /(?:^|[^\w$])(?:return|typeof|case|do|else|in|of|new|delete|void|throw|instanceof|yield|await)$/
  const braceStack: number[] = []
  let i = 0
  let lastSig = ''
  let lastSigEnd = 0
  const n = src.length
  const regexAllowed = (): boolean => {
    if (lastSig === '') return true
    if (/[\w$)\]}'"`]/.test(lastSig)) {
      return /[\w$]/.test(lastSig) && KW.test(src.slice(Math.max(0, lastSigEnd - 12), lastSigEnd))
    }
    return true
  }
  const skipString = (q: string): void => {
    i++
    while (i < n && src[i] !== q && src[i] !== '\n') i += src[i] === '\\' ? 2 : 1
    i++
  }
  // Returns true when the template ended, false when it entered a `${` expression.
  const skipTemplate = (): boolean => {
    while (i < n) {
      const c = src[i]
      if (c === '\\') {
        i += 2
        continue
      }
      if (c === '`') {
        i++
        return true
      }
      if (c === '$' && src[i + 1] === '{') {
        i += 2
        braceStack.push(0)
        return false
      }
      i++
    }
    return true
  }
  while (i < n && i <= upTo) {
    const c = src[i]
    if (c === '/' && src[i + 1] === '/') {
      const e = src.indexOf('\n', i)
      i = e < 0 ? n : e
      continue
    }
    if (c === '/' && src[i + 1] === '*') {
      const e = src.indexOf('*/', i + 2)
      i = e < 0 ? n : e + 2
      continue
    }
    if (c === '"' || c === "'") {
      skipString(c)
      lastSig = c
      lastSigEnd = i
      continue
    }
    if (c === '`') {
      i++
      skipTemplate()
      lastSig = '`'
      lastSigEnd = i
      continue
    }
    if (c === '/' && regexAllowed()) {
      i++
      let inClass = false
      while (i < n && src[i] !== '\n') {
        const r = src[i]
        if (r === '\\') {
          i += 2
          continue
        }
        if (r === '[') inClass = true
        else if (r === ']') inClass = false
        else if (r === '/' && !inClass) break
        i++
      }
      i++
      while (i < n && (src.charCodeAt(i) | 32) >= 97 && (src.charCodeAt(i) | 32) <= 122) i++
      lastSig = ')'
      lastSigEnd = i
      continue
    }
    if (braceStack.length > 0) {
      if (c === '{') braceStack[braceStack.length - 1]++
      else if (c === '}') {
        if (braceStack[braceStack.length - 1] === 0) {
          braceStack.pop()
          i++
          if (!skipTemplate()) continue
          lastSig = '`'
          lastSigEnd = i
          continue
        }
        braceStack[braceStack.length - 1]--
      }
    }
    mask[i] = 1
    if (c !== ' ' && c !== '\n' && c !== '\t' && c !== '\r') {
      lastSig = c
      lastSigEnd = i + 1
    }
    i++
  }
  return mask
}

/** End index (exclusive) of the balanced call argument starting at `start` (just after `(`), capped. */
function callArgEnd(src: string, start: number): number {
  let depth = 0
  const cap = Math.min(src.length, start + 400)
  for (let i = start; i < cap; i++) {
    const c = src[i]
    if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') {
      if (depth === 0) return i
      depth--
    }
  }
  return cap
}

/**
 * Cheap comment check (no allocation): the literal's line (looked back <=160 chars) opens with `//`, `/*`,
 * or a JSDoc `*`, or has a `//` after whitespace/punctuation with no quote between it and the literal.
 */
function inCommentLine(src: string, index: number): boolean {
  const floor = Math.max(0, index - 160)
  let start = index
  while (start > floor && src.charCodeAt(start - 1) !== 10) start--
  let i = start
  while (i < index && (src.charCodeAt(i) === 32 || src.charCodeAt(i) === 9)) i++
  const c0 = src.charCodeAt(i)
  const c1 = src.charCodeAt(i + 1)
  if (c0 === 47 && (c1 === 47 || c1 === 42)) return true // `//` or `/*`
  if (c0 === 42 && c1 !== 47) return true // JSDoc ` * …`
  for (let j = index - 1; j > start; j--) {
    const c = src.charCodeAt(j)
    if (c === 39 || c === 34 || c === 96) return false // a quote between: the `//` (if any) is inside a string
    if (c === 47 && src.charCodeAt(j - 1) === 47) {
      const before = j - 2 < start ? 32 : src.charCodeAt(j - 2)
      if (
        before === 32 ||
        before === 9 ||
        before === 59 ||
        before === 44 ||
        before === 40 ||
        before === 41 ||
        before === 123 ||
        before === 125
      )
        return true
    }
  }
  return false
}

/** True when only whitespace and exactly one comma separate `a` and `b` (a literal run continues). */
function commaOnlyBetween(src: string, a: number, b: number): boolean {
  if (b - a > 24) return false
  let commas = 0
  for (let i = a; i < b; i++) {
    const c = src.charCodeAt(i)
    if (c === 44) commas++
    else if (c !== 32 && c !== 10 && c !== 13 && c !== 9) return false
  }
  return commas === 1
}

const hasExtension = (lit: string): boolean => {
  const dot = lit.lastIndexOf('.')
  return dot >= 0 && dot < lit.length - 1
}

/** `join(REPO_ROOT, ` / `resolve(process.cwd(), `: a bare-word literal right after it names a repo top-level entry. */
const REPO_ROOT_JOIN_RE =
  /\b(?:join|resolve)\(\s*(?:REPO_ROOT|ROOT|ROOT_DIR|REPO_DIR|REPO_ROOT_DIR|KOVO_REPO_ROOT|PROJECT_ROOT|repoRoot|process\.cwd\(\))\s*,\s*$/

/**
 * Path-shaped string literals plus comma-joined literal runs (`'src', 'server'` → `src/server`). A lone
 * single-segment word (`'docs'`, `'src'`) is a path only when `bareWords` is set and it is joined onto a
 * repo-root identifier (`join(REPO_ROOT, 'src')`), never a fixture dir (`join(tmp, 'src')`) or a word list.
 */
function literalRuns(
  src: string,
  bareWords = false,
  skip?: ReadonlySet<number>,
): Array<{ spec: string; index: number; at: readonly number[] }> {
  const out: Array<{ spec: string; index: number; at: readonly number[] }> = []
  let run: string[] = []
  let runAt: number[] = []
  let runEnd = -1
  let runIndex = 0
  const flush = (): void => {
    const before = out.length
    for (const [k, lit] of run.entries())
      if (lit.includes('/') || hasExtension(lit))
        out.push({ spec: lit, index: runIndex, at: [runAt[k]!] })
    if (run.length > 1 && run.length <= 12)
      out.push({ spec: run.join('/'), index: runIndex, at: runAt })
    else if (
      run.length === 1 &&
      bareWords &&
      !run[0].includes('/') &&
      REPO_ROOT_JOIN_RE.test(src.slice(Math.max(0, runIndex - 48), runIndex))
    ) {
      out.push({ spec: run[0], index: runIndex, at: runAt })
    }
    if (out.length > before && inCommentLine(src, runIndex)) out.length = before // runs inside comments are not edges
    run = []
    runAt = []
  }
  for (const m of src.matchAll(LITERAL_RE)) {
    if (skip?.has(m.index)) continue
    if (!(runEnd >= 0 && commaOnlyBetween(src, runEnd, m.index))) {
      flush()
      runIndex = m.index
    }
    run.push(m[2])
    runAt.push(m.index)
    runEnd = m.index + m[0].length
  }
  flush()
  return out
}

/**
 * `import type X` / `export type { X }` / `import { type A, type B }` (every binding type-only) are erased
 * at runtime: they cannot change suite behaviour, and `tsc` (always run by graph-scoped gates) covers types.
 */
export function isTypeOnlyClause(clause: string): boolean {
  const c = clause.trim()
  if (/^type\s+(?!from\b)[\w${*]/.test(c)) return true
  const braces = /^\{([^{}]*)\}$/.exec(c)
  if (!braces) return false
  const specs = braces[1]
    .split(',')
    .map(x => x.trim())
    .filter(Boolean)
  return specs.length > 0 && specs.every(x => /^type\s+[\w$]/.test(x))
}

export function scanSource(src: string, isTestSide: boolean, pathHint: RegExp = /['"`]/): FileScan {
  const deps: FileScan['deps'] = []
  const dirPrefixes: FileScan['dirPrefixes'] = []
  const unknownCalls: FileScan['unknownCalls'] = []
  const typeOnlySpecs = new Set<number>() // opening-quote offsets of erased specifiers (not path literals either)
  for (const m of src.matchAll(STATIC_RE)) {
    if (m[1] === undefined && /^export/.test(m[0])) continue
    // No-semicolon style: `export type { A }\nimport { b } from 'x'` matches as ONE clause; the specifier
    // belongs to the LAST statement keyword inside it, so classify only that statement's clause.
    let clause = m[1]
    if (clause !== undefined && clause.includes('\n')) {
      let last = -1
      for (const k of clause.matchAll(STATEMENT_KEYWORD_RE)) last = k.index + k[0].length
      if (last >= 0) clause = clause.slice(last)
    }
    if (clause !== undefined && isTypeOnlyClause(clause)) {
      typeOnlySpecs.add(m.index + m[0].length - m[3].length - 2)
      continue
    }
    deps.push({ spec: m[3], kind: 'import', index: m.index, lazy: false, at: [] })
  }
  if (src.includes('import.meta.url'))
    for (const m of src.matchAll(URL_RE))
      deps.push({ spec: m[2], kind: 'path', index: m.index, lazy: false, at: [] })
  for (const m of src.matchAll(CALL_RE)) {
    const at = m.index + m[0].length
    const q = src[at]
    if (q === ')') continue
    if (q === "'" || q === '"' || q === '`') {
      const close = src.indexOf(q, at + 1)
      const lit = close < 0 ? '' : src.slice(at + 1, close)
      if (close > 0 && !lit.includes('\n') && !(q === '`' && lit.includes('${'))) {
        deps.push({ spec: lit, kind: 'import', index: m.index, lazy: true, at: [] })
        continue
      }
      if (q === '`' && close > 0 && lit.includes('${')) {
        const head = lit.slice(0, lit.indexOf('${'))
        if (/^[a-z]+:/i.test(head)) continue // data:/node: URL templates carry no repo file dependency
        if (/^@[\w-][\w.-]*\/[\w-][\w.-]*\//.test(head)) continue // scoped npm package path: node_modules, never a repo file
        if (head.includes('?')) {
          // cache-busting query
          deps.push({
            spec: head.slice(0, head.indexOf('?')),
            kind: 'import',
            index: m.index,
            lazy: true,
            at: [],
          })
          continue
        }
        const slash = head.lastIndexOf('/')
        if (slash >= 0) {
          dirPrefixes.push({ prefix: head.slice(0, slash) || '.', index: m.index })
          continue
        }
      }
      unknownCalls.push({ literals: [], index: m.index })
      continue
    }
    const arg = src.slice(at, callArgEnd(src, at))
    if (/^\s*\w+\s*\??\s*:/.test(arg)) continue // a method *named* import/require: `require(cond: boolean, …)`
    unknownCalls.push({ literals: literalRuns(arg, true).map(r => r.spec), index: m.index })
  }
  // Repo path literals (subprocess spawns, source-text readers, asset paths), incl. segment runs.
  // Prefilter: skip the literal pass when no literal starts like a repo path (`'./`, `'src/`, `'docs'` …).
  if (pathHint.test(src))
    for (const r of literalRuns(src, isTestSide, typeOnlySpecs))
      deps.push({ spec: r.spec, kind: 'path', index: r.index, lazy: false, at: r.at })
  return {
    deps,
    dirPrefixes,
    unknownCalls,
    opaque: isTestSide && src.includes('build') && GENERATED_BUNDLE_RE.test(src),
  }
}

export interface ImportGraph {
  /** file → (target → edge kind); `import` wins when a target is both imported and path-referenced. */
  readonly forward: Map<string, Map<string, DepKind>>
  readonly preciseDirRefs: ReadonlyMap<string, ReadonlySet<string>>
  readonly dirRefs: Map<string, Set<string>>
  /** Non-test files naming a repo directory (runtime loaders): observers of a changed data file below it. */
  readonly runtimeDirRefs: Map<string, Set<string>>
  readonly opaque: Set<string>
  /** Files with a non-literal dynamic import (resolved via DYNAMIC_IMPORT_RESOLUTIONS, the URL/barrel folder, or opaque). */
  readonly dynamicFiles: Set<string>
  /** file → `import` targets reached only by call-site loads (never a top-level static import/export-from). */
  readonly lazyImports: Map<string, Set<string>>
  /** Edges added from folded URL / `pathToFileURL` / const dynamic-import specifiers (telemetry). */
  readonly urlResolvedEdges: number
  /**
   * file → code targets of its `path` edges whose every literal is name-only (`nameOnlyLiterals`): observers of the
   * target's own change (hop 0), never of what reaches the target (hop > 0).
   */
  readonly nameOnly: ReadonlyMap<string, ReadonlySet<string>>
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
    else if (e.isFile() && CODE_EXT_RE.test(e.name)) out.push(rel)
  }
  return out
}

/**
 * Lazily scans every file reachable from `roots`. DIR_REF note: a path literal naming a directory
 * (`join(ROOT, 'src', 'server')`) makes the referrer depend on every file below it only when the referrer
 * is test-side (`tests/**`: suites that walk/read a tree). Runtime path helpers (`app-paths.ts`) and
 * `scripts/check-*` ratchets name directories without a content dependency a suite could observe (the
 * ratchets run as gate static checks on every run regardless of scope); they land in `runtimeDirRefs`,
 * consulted only for changed data files. Template-import heads (`` import(`../src/x/${n}.ts`) ``) are code
 * dependencies and count for every file. `ghosts` (deleted changed files) resolve as files, and their
 * ancestors as directories, so every referrer still naming one gains an edge (never scanned themselves).
 */
export function buildImportGraph(
  root: string,
  roots: readonly string[],
  concreteOnly = false,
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
  const lazyImports = new Map<string, Set<string>>()
  const nameOnly = new Map<string, Set<string>>()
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
  const addDir = (dir: string, from: string, into = dirRefs): void => {
    let set = into.get(dir)
    if (!set) into.set(dir, (set = new Set()))
    set.add(from)
  }
  const scopeFiles = new Map<string, string[]>()
  const scopeOf = (dir: string, file: string): string[] => {
    if (kindOf(dir) !== 'dir')
      throw new GraphError(`dynamic-import scope '${dir}' for ${file} is missing`)
    let files = scopeFiles.get(dir)
    if (!files) scopeFiles.set(dir, (files = listCodeFiles(root, dir)))
    return files
  }
  let urlResolvedEdges = 0
  const queue = [...roots]
  const seen = new Set<string>(roots)
  while (queue.length > 0) {
    const file = queue.pop() as string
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
    const eager = new Set<string>()
    const sites = new PathLiteralSites()
    const addEdge = (to: string, kind: DepKind, lazy: boolean): void => {
      if (out.get(to) !== 'import') out.set(to, kind)
      if (kind === 'import' && !lazy) eager.add(to)
    }
    for (const [target, kind] of guardEdges.get(file) ?? []) {
      if (kind === 'directory') addDir(target, file, preciseDirRefs)
      else if (!isCodeFile(target) || kindOf(target) === 'file') {
        addEdge(target, kind, false)
        sites.add(target, []) // a repo-guard read / spawn: a real sink
      }
    }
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
        if (inRepo(target)) addEdge(target, 'import', dep.lazy)
        continue
      }
      for (const p of resolvePathLiteral(file, dep.spec)) {
        if (p.kind === 'file') {
          addEdge(p.rel, 'path', false)
          sites.add(p.rel, dep.at)
        } else addDir(p.rel, file, testSide ? dirRefs : runtimeDirRefs) // see DIR_REF note on buildImportGraph
      }
    }
    for (const { prefix, index } of scan.dirPrefixes) {
      const dir = posix.normalize(posix.join(posix.dirname(file), prefix))
      if (inRepo(dir) && kindOf(dir) === 'dir') addDir(dir, file)
      else if (isCode(index)) dynamicOpaque = true // template import rooted at repo root
    }
    for (const call of scan.unknownCalls) {
      if (call.literals.some(l => resolvePathLiteral(file, l).length > 0)) continue
      if (isCode(call.index)) dynamicOpaque = true
    }
    if (dynamicOpaque) {
      dynamicFiles.add(file)
      const resolution = dynamicImportResolution(file)
      if (resolution?.kind === 'scope' && !concreteOnly) {
        for (const dir of resolution.dirs)
          for (const f of scopeOf(dir, file))
            if (resolution.files.test(f)) addEdge(f, 'import', true)
      } else if (resolution?.kind === 'registry') {
        const reg = registryScripts(root, resolution)
        for (const f of reg.sources) addEdge(f, 'path', false)
        for (const f of reg.scripts)
          if (isCodeFile(f) && kindOf(f) === 'file') addEdge(f, 'import', true)
      } else if (resolution?.kind === 'modules') {
        for (const f of resolution.entries) {
          if (kindOf(f) !== 'file')
            throw new GraphError(`bundle entry '${f}' for ${file} is missing`)
          addEdge(f, 'import', true)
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
              const targets =
                r.kind === 'module'
                  ? [r.target]
                  : r.kind === 'scope' && !concreteOnly
                    ? scopeOf(r.dir, file)
                    : []
              for (const f of targets) addEdge(f, 'import', true)
              urlResolvedEdges += targets.length
            }
      }
    }
    out.delete(file)
    // Non-test referrers only: a test's path literals are spawn / read arguments (kept, unparsed).
    const named = testSide
      ? new Set<string>()
      : sites.nameOnly(file, src, t => out.get(t) === 'path' && isCodeFile(t))
    if (named.size > 0) nameOnly.set(file, named)
    forward.set(file, out)
    const lazy = [...out].filter(([t, kind]) => kind === 'import' && !eager.has(t)).map(([t]) => t)
    if (lazy.length > 0) lazyImports.set(file, new Set(lazy))
    for (const t of out.keys()) {
      if (!seen.has(t) && CODE_EXT_RE.test(t) && !ghosts.has(t)) {
        seen.add(t)
        queue.push(t)
      }
    }
  }
  return {
    forward,
    dirRefs,
    preciseDirRefs,
    runtimeDirRefs,
    opaque,
    dynamicFiles,
    lazyImports,
    urlResolvedEdges,
    nameOnly,
  }
}

/** Shell/npm entrypoints: their script invocations are not graph edges, so they seed the suites that run them. */
const SHELL_ENTRY_DIRS = ['scripts', 'tests']

/** Every `.sh` under SHELL_ENTRY_DIRS plus `package.json` (npm scripts), read once per call. */
export type ShellEntry = { readonly file: string; readonly text: string }
export function shellEntries(root: string): ShellEntry[] {
  const out: ShellEntry[] = []
  const walk = (dir: string): void => {
    if (!existsSync(resolve(root, dir))) return
    for (const e of readdirSync(resolve(root, dir), { withFileTypes: true })) {
      const rel = `${dir}/${e.name}`
      if (e.isDirectory() && e.name !== 'node_modules') walk(rel)
      else if (e.isFile() && e.name.endsWith('.sh'))
        out.push({ file: rel, text: readFileSync(resolve(root, rel), 'utf8') })
    }
  }
  for (const dir of SHELL_ENTRY_DIRS) walk(dir)
  const npm = resolve(root, 'package.json')
  if (existsSync(npm)) out.push({ file: 'package.json', text: readFileSync(npm, 'utf8') })
  return out
}

/**
 * Shell/npm entrypoints that run `f`, transitively (an entry named by another entry). Over-approximate: any basename
 * token counts as an invocation. The suites that spawn or path-reference these entries observe `f`.
 */
export function shellEntrySeeds(entries: readonly ShellEntry[], f: string): string[] {
  const names = [posix.basename(f)]
  const hit = new Set<string>()
  for (let i = 0; i < names.length; i++) {
    for (const e of entries) {
      if (hit.has(e.file) || e.file === f || !hasToken(e.text, names[i])) continue
      hit.add(e.file)
      if (e.file !== 'package.json') names.push(posix.basename(e.file))
    }
  }
  return [...hit].sort()
}

/** `token` occurs in `text` not glued to a longer file name (`[\w.-]` before, `[\w-]` after). */
function hasToken(text: string, token: string): boolean {
  for (let i = text.indexOf(token); i >= 0; i = text.indexOf(token, i + 1)) {
    if (!/[\w.-]/.test(text[i - 1] ?? '') && !/[\w-]/.test(text[i + token.length] ?? ''))
      return true
  }
  return false
}
