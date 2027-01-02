/**
 * Content-addressed per-file findings cache for pure per-file static scans (`HIGH-LEVERAGE-REST: e`).
 *
 * A ratchet check splits into (1) a PURE per-file scan, `scan(rel, text) -> findings`, whose output depends only on the
 * file's repo-relative path, its bytes and the rule's own code, and (2) a cross-file aggregation (baseline totals,
 * move-ledger aliases, allowlists, import graphs). Only (1) is ever served from this cache; (2) re-runs fresh over the
 * full file list on every invocation, so a cross-file violation can never hide behind a hit.
 *
 * Key: `sha256(rel \0 text \0 scanId \0 ruleDigest \0 runtime)`, where
 *   - `ruleDigest` hashes the rule module and every local module it transitively loads (static imports, re-exports
 *     and string-literal dynamic imports, resolved on disk; `import type` is erased, so its module runs no code). A non-literal dynamic import or a third-party package
 *     import anywhere in that closure throws: the digest could not see the code it would run (fail closed).
 *   - `runtime` pins the cache schema, the TypeScript version and the Node version.
 * Any edit to the file, to the rule or a helper it imports, or a TypeScript/Node bump is a different key: an entry is
 * never invalidated, it simply stops being addressed. There is no size, entry-count or TTL ceiling (Tenet 6).
 *
 * Store: one JSON entry per key under `$KOVO_STATIC_CHECK_CACHE_DIR` (default `~/.cache/kovo/static-check-cache/`),
 * published with a same-directory rename (`atomicWriteJsonSync`), so concurrent lanes and worktrees share it race-free.
 * An entry whose embedded key differs, or that does not parse, is recomputed and rewritten (counted as `corrupt`).
 * `KOVO_STATIC_CHECK_CACHE=off` (`run-static-checks.ts --no-cache`) skips the store entirely.
 *
 * With the store on, a miss returns the JSON round-trip of the scan's result, i.e. exactly what a later hit returns,
 * so warm and cold runs hand the aggregation byte-identical findings.
 *
 * A scan that reads a cross-file fact (a ratchet's tombstones, exported names of sibling files) encodes exactly the
 * part it reads in `scanId`; {@link referencedNames} narrows a name set to the ones a file's text can mention, so an
 * unrelated sibling edit keeps the file's key. In-process checks get the cache through `StaticCheckContext.findings`.
 */
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import { atomicWriteJsonSync } from './atomic-json.mts'

/** Bumped whenever the entry layout or key derivation changes. */
const CACHE_SCHEMA = 1
export const STATIC_CHECK_CACHE_ENV = 'KOVO_STATIC_CHECK_CACHE'
const STATIC_CHECK_CACHE_DIR_ENV = 'KOVO_STATIC_CHECK_CACHE_DIR'

export type FileCacheMode = { readonly kind: 'on'; readonly dir: string } | { readonly kind: 'off' }

/** The store mode from the environment; an unknown `KOVO_STATIC_CHECK_CACHE` value throws (fail closed). */
export function fileCacheMode(env: NodeJS.ProcessEnv = process.env): FileCacheMode {
  const raw = (env[STATIC_CHECK_CACHE_ENV] ?? '').trim()
  if (raw === 'off') return { kind: 'off' }
  if (raw !== '' && raw !== 'on')
    throw new Error(`${STATIC_CHECK_CACHE_ENV} must be 'on' or 'off' (got '${raw}')`)
  const dir = env[STATIC_CHECK_CACHE_DIR_ENV]?.trim()
  return {
    kind: 'on',
    dir: resolve(dir || join(homedir(), '.cache', 'kovo', 'static-check-cache')),
  }
}

export interface FileCacheStats {
  hits: number
  misses: number
  corrupt: number
  bypassed: number
}

const stats: FileCacheStats = { hits: 0, misses: 0, corrupt: 0, bypassed: 0 }

/** Process-wide counters (one static-check run per process); `run-static-checks.ts` prints them. */
export function fileCacheStats(): Readonly<FileCacheStats> {
  return { ...stats }
}

const RUNTIME = `schema=${CACHE_SCHEMA} ts=${ts.version} node=${process.versions.node}`
const LOCAL_CANDIDATES = ['', '.ts', '.mts', '.js', '.mjs', '/index.ts', '/index.mts']

function resolveLocal(fromAbs: string, spec: string): string {
  const base = resolve(dirname(fromAbs), spec)
  for (const suffix of LOCAL_CANDIDATES)
    if (statSync(base + suffix, { throwIfNoEntry: false })?.isFile()) return base + suffix
  throw new Error(`static-check-file-cache: cannot resolve '${spec}' imported by ${fromAbs}`)
}

/** A runtime (non-type-only) third-party package import met by the closure walk: `(spec, importer)`. */
export type OnPackageImport = (spec: string, importerAbs: string) => void

/** The rule digest's policy: `typescript-v6` is pinned by the runtime key; any other package throws. */
const digestPackagePolicy: OnPackageImport = (spec, abs) => {
  if (spec !== 'typescript-v6')
    throw new Error(
      `static-check-file-cache: ${abs} imports package '${spec}', which the rule digest cannot pin`,
    )
}

/** One import of a module text, in visit order; `opaque` is a non-literal dynamic import. */
type ModuleImport =
  | { readonly kind: 'spec'; readonly spec: string; readonly typeOnly: boolean }
  | { readonly kind: 'opaque' }

function parseModuleImports(text: string): ModuleImport[] {
  const sf = ts.createSourceFile('module.ts', text, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)
  const out: ModuleImport[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      // Erased at runtime: the rule digest skips it, every other closure still follows a local one.
      const typeOnly = ts.isImportDeclaration(node)
        ? node.importClause?.isTypeOnly === true
        : node.isTypeOnly
      if (node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier))
        out.push({ kind: 'spec', spec: node.moduleSpecifier.text, typeOnly })
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const arg = node.arguments[0]
      if (arg && ts.isStringLiteralLike(arg))
        out.push({ kind: 'spec', spec: arg.text, typeOnly: false })
      else out.push({ kind: 'opaque' })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** Module text -> its imports (a pure function of the text): closures sharing helper modules parse each one once. */
const importsByText = new Map<string, readonly ModuleImport[]>()

/** Which local imports a closure follows: all of them, or only the ones that load a module at runtime. */
type ClosureEdges = 'all' | 'runtime'

/** Local specifiers of one module; a non-literal dynamic import throws, a package import goes to `onPackage`. */
function localSpecifiers(
  abs: string,
  text: string,
  onPackage: OnPackageImport,
  edges: ClosureEdges,
): string[] {
  let imports = importsByText.get(text)
  if (imports === undefined) importsByText.set(text, (imports = parseModuleImports(text)))
  const out: string[] = []
  for (const i of imports) {
    if (i.kind === 'opaque')
      throw new Error(
        `static-check-file-cache: ${abs} has a non-literal dynamic import the rule digest cannot follow`,
      )
    if (i.spec.startsWith('.')) {
      if (edges === 'all' || !i.typeOnly) out.push(i.spec)
    } else if (!i.typeOnly && !i.spec.startsWith('node:')) onPackage(i.spec, abs)
  }
  return out
}

/**
 * Absolute path -> text of every module in the transitive local import closure of `entriesAbs` (static imports,
 * re-exports and string-literal dynamic imports). A module in `stopAt` is neither read nor followed. Throws on a
 * non-literal dynamic import or an unresolvable specifier (fail closed); each runtime package import goes to
 * `onPackage` (the digest's policy by default).
 */
export function moduleClosure(
  entriesAbs: readonly string[],
  stopAt: ReadonlySet<string> = new Set(),
  onPackage: OnPackageImport = digestPackagePolicy,
  edges: ClosureEdges = 'all',
): Map<string, string> {
  const texts = new Map<string, string>()
  const stack = entriesAbs.map(e => resolve(e))
  while (stack.length > 0) {
    const abs = stack.pop()!
    if (texts.has(abs) || stopAt.has(abs)) continue
    const text = readFileSync(abs, 'utf8')
    texts.set(abs, text)
    for (const spec of localSpecifiers(abs, text, onPackage, edges))
      stack.push(resolveLocal(abs, spec))
  }
  return texts
}

/** sha256 over the rule module's transitive runtime import closure (paths relative to the entry module). */
export function ruleModuleDigest(entryAbs: string): string {
  const texts = moduleClosure([entryAbs], new Set(), digestPackagePolicy, 'runtime')
  const h = createHash('sha256')
  const root = dirname(resolve(entryAbs))
  for (const abs of [...texts.keys()].sort())
    h.update(`${relative(root, abs)}\0${texts.get(abs)!}\0`)
  return h.digest('hex')
}

/** Identifier-shaped tokens of raw source text (a superset of its AST identifier texts, string contents included). */
const IDENTIFIER_TOKEN_RE = /[\p{ID_Start}$_][\p{ID_Continue}$\u200C\u200D]*/gu
/** A `\\uXXXX` / `\\u{X..}` escape, which can spell part of an identifier. */
const UNICODE_ESCAPE_RE = /\\u(?:\{([0-9A-Fa-f]+)\}|([0-9A-Fa-f]{4}))/g

/**
 * The members of `names` that `text` can mention as an identifier, sorted: a superset of every name a parser-only scan
 * of `text` can look up (escapes are decoded first, so `\\u0061bc` still mentions `abc`).
 */
export function referencedNames(text: string, names: ReadonlySet<string>): string[] {
  const decoded = text.replace(UNICODE_ESCAPE_RE, (raw, braced?: string, four?: string) => {
    const cp = Number.parseInt(braced ?? four ?? '', 16)
    return cp <= 0x10ffff ? String.fromCodePoint(cp) : raw
  })
  const tokens = new Set(decoded.match(IDENTIFIER_TOKEN_RE))
  return [...names].filter(n => tokens.has(n)).sort()
}

interface Entry {
  readonly key: string
  readonly value: unknown
}

export interface PerFileFindingsCache {
  /**
   * `scan(rel, text)` served from the store. `scan` MUST be pure in `(rel, text)` and the rule module's code: no file
   * reads, no ledger/baseline/options captured from the caller (those belong in the fresh aggregation step).
   */
  findings<T>(scanId: string, rel: string, text: string, scan: (rel: string, text: string) => T): T
}

/**
 * The per-file findings cache of the rule module at `ruleModuleUrl` (pass `import.meta.url`). The rule digest is
 * computed lazily on the first lookup, once per instance; `mode` defaults to the environment.
 */
export function perFileFindingsCache(
  ruleModuleUrl: string,
  mode: FileCacheMode = fileCacheMode(),
): PerFileFindingsCache {
  let digest: string | null = null
  return {
    findings<T>(
      scanId: string,
      rel: string,
      text: string,
      scan: (rel: string, text: string) => T,
    ): T {
      if (mode.kind === 'off') {
        stats.bypassed += 1
        return scan(rel, text)
      }
      digest ??= ruleModuleDigest(fileURLToPath(ruleModuleUrl))
      const key = createHash('sha256')
        .update(`${rel}\0${text}\0${scanId}\0${digest}\0${RUNTIME}`)
        .digest('hex')
      const path = join(mode.dir, key.slice(0, 2), `${key}.json`)
      let raw: string | null = null
      try {
        raw = readFileSync(path, 'utf8')
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
      }
      if (raw !== null) {
        let entry: Entry | null = null
        try {
          entry = JSON.parse(raw) as Entry
        } catch {
          entry = null // a torn or foreign file: recompute and overwrite below, counted as corrupt
        }
        if (entry !== null && entry.key === key) {
          stats.hits += 1
          return entry.value as T
        }
        stats.corrupt += 1
      }
      stats.misses += 1
      const json = JSON.stringify({ key, value: scan(rel, text) })
      mkdirSync(dirname(path), { recursive: true })
      const entry = JSON.parse(json) as Entry
      atomicWriteJsonSync(path, entry, 0)
      return entry.value as T
    },
  }
}
