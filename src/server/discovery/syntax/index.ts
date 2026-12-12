/**
 * Run-scoped, content-keyed polyglot syntax index (C61 Wave 1b): one lowering per `(realpath, byteLength, sha256)`
 * per run, shared by every consumer through the `PolicyUnitSyntaxHost.syntaxOf` seam, plus pure IR lookups
 * (`enclosingDecl`, `definitionsOf`, `referencesOf`, `resolveImport`). The parse + lower step is a caller-supplied
 * function, so this module never touches a grammar runtime; it carries no framework or authorization vocabulary.
 *
 * Disposal: entries are keyed by realpath (a changed file supersedes its stale entry, so the map is bounded by the
 * run's distinct source files) and `dispose()` drops them all; any use after disposal throws.
 */
import { createHash } from 'node:crypto'

import { walkDecl, walkStmts } from './flow.ts'
import type {
  Decl,
  Expr,
  ImportFact,
  ImportedName,
  Opaque,
  ParsedSyntaxFile,
  PolicyUnitSyntaxHost,
  Span,
  Stmt,
  SyntaxCacheKey,
  SyntaxFile,
  SyntaxLang,
  SyntaxSourceRef,
} from './polyglot-ir.ts'

/** Parses and lowers one source under its content key (the Wave 2 grammar host implements this). */
export type SyntaxLowerFn = (source: SyntaxSourceRef, key: SyntaxCacheKey) => SyntaxFile

export interface SyntaxIndexStats {
  readonly entries: number
  readonly hits: number
  readonly misses: number
  /** Misses that replaced an entry whose content key no longer matched the file (edited during the run). */
  readonly superseded: number
}

export interface PolyglotSyntaxIndex extends PolicyUnitSyntaxHost {
  /** Every cached file that lowered to syntax IR (insertion order; a superseded file moves last). */
  readonly parsedFiles: () => readonly ParsedSyntaxFile[]
  readonly stats: () => SyntaxIndexStats
  readonly dispose: () => void
}

/** Content key of decoded source text: UTF-8 byte length and lowercase-hex SHA-256 of those bytes. */
export function syntaxCacheKey(realpath: string, text: string): SyntaxCacheKey {
  const bytes = Buffer.from(text, 'utf8')
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  return { realpath, byteLength: bytes.byteLength, sha256 }
}

const sameKey = (a: SyntaxCacheKey, b: SyntaxCacheKey): boolean =>
  a.realpath === b.realpath && a.byteLength === b.byteLength && a.sha256 === b.sha256

export function createPolyglotSyntaxIndex(lower: SyntaxLowerFn): PolyglotSyntaxIndex {
  let entries: Map<string, { readonly key: SyntaxCacheKey; readonly file: SyntaxFile }> | null =
    new Map()
  let hits = 0
  let misses = 0
  let superseded = 0
  const live = (): Map<string, { readonly key: SyntaxCacheKey; readonly file: SyntaxFile }> => {
    if (entries === null) throw new Error('polyglot syntax index used after dispose()')
    return entries
  }
  return {
    syntaxOf: source => {
      const cache = live()
      const key = syntaxCacheKey(source.realpath, source.text)
      const cached = cache.get(key.realpath)
      if (cached !== undefined && sameKey(cached.key, key)) {
        hits++
        return cached.file
      }
      misses++
      if (cached !== undefined) superseded++
      const file = lower(source, key)
      const echoed = file.kind === 'parsed' || file.reason === 'parse_fault' ? file.key : key
      if (!sameKey(echoed, key)) {
        throw new Error(
          `syntax lowering for ${source.rel} returned a different content key than requested`,
        )
      }
      cache.delete(key.realpath)
      cache.set(key.realpath, { key, file })
      return file
    },
    parsedFiles: () =>
      [...live().values()].flatMap(e => (e.file.kind === 'parsed' ? [e.file] : [])),
    stats: () => ({ entries: live().size, hits, misses, superseded }),
    dispose: () => {
      entries?.clear()
      entries = null
    },
  }
}

// ---- declarations -------------------------------------------------------------------------------------------------

export type NamedDecl = Exclude<Decl, Opaque>

export interface DeclSite {
  readonly decl: NamedDecl
  /** Enclosing declaration names, outermost first, ending with `decl.name` (e.g. `Type.method`). */
  readonly qualifiedName: string
}

/** Declarations directly in a statement list, looking through compound statements but not into other decls. */
function localDecls(stmts: readonly Stmt[]): Decl[] {
  return stmts.flatMap((s): Decl[] => {
    switch (s.kind) {
      case 'decl':
        return [s.decl]
      case 'if':
        return [...localDecls(s.then), ...localDecls(s.otherwise)]
      case 'loop':
        return localDecls(s.body)
      case 'try':
        return [
          ...localDecls(s.body),
          ...s.handlers.flatMap(localDecls),
          ...localDecls(s.finalizer),
        ]
      default:
        return []
    }
  })
}

/** Pre-order walk of every named declaration (type members and function-local declarations included). */
function forEachDecl(sf: ParsedSyntaxFile, visit: (site: DeclSite) => void): void {
  const walk = (decls: readonly Decl[], path: readonly string[]): void => {
    for (const d of decls) {
      if (d.kind === 'opaque') continue
      const here = [...path, d.name]
      visit({ decl: d, qualifiedName: here.join('.') })
      if (d.kind === 'type') walk(d.members, here)
      if (d.kind === 'function' && d.body !== null) walk(localDecls(d.body), here)
    }
  }
  walk([...sf.decls, ...localDecls(sf.topLevel)], [])
}

const holdsLine = (span: Span, line: number): boolean =>
  span.startLine <= line && line <= span.endLine

/** Innermost named declaration whose span holds the 1-based `line`, else `null`. */
export function enclosingDecl(sf: ParsedSyntaxFile, line: number): DeclSite | null {
  let innermost: DeclSite | null = null
  forEachDecl(sf, site => {
    if (holdsLine(site.decl.span, line)) innermost = site
  })
  return innermost
}

export interface SyntaxDefinition extends DeclSite {
  readonly rel: string
}

/** Every named declaration called `name` across the index's parsed files. */
export function definitionsOf(index: PolyglotSyntaxIndex, name: string): SyntaxDefinition[] {
  const out: SyntaxDefinition[] = []
  for (const sf of index.parsedFiles()) {
    forEachDecl(sf, site => {
      if (site.decl.name === name) out.push({ ...site, rel: sf.rel })
    })
  }
  return out
}

export interface SyntaxReference {
  readonly rel: string
  /** `ident`: a bare name use; `member`: a property access (`x.name`, `X::name`). */
  readonly form: 'ident' | 'member'
  readonly span: Span
}

/** Every expression naming `name` (bare identifier or accessed property) across the index's parsed files. */
export function referencesOf(index: PolyglotSyntaxIndex, name: string): SyntaxReference[] {
  const out: SyntaxReference[] = []
  for (const sf of index.parsedFiles()) {
    const visitor = {
      expr: (e: Expr): void => {
        if (e.kind === 'ident' && e.name === name)
          out.push({ rel: sf.rel, form: 'ident', span: e.span })
        if (e.kind === 'member' && e.property === name) {
          out.push({ rel: sf.rel, form: 'member', span: e.span })
        }
      },
      decl: (): void => undefined,
    }
    for (const d of sf.decls) walkDecl(d, visitor)
    walkStmts(sf.topLevel, visitor)
  }
  return out
}

// ---- imports ------------------------------------------------------------------------------------------------------

export type ImportResolution =
  /** `imported` is the matched entry of `fact.names`, or `null` when the whole module / alias binds the name. */
  | { readonly kind: 'explicit'; readonly fact: ImportFact; readonly imported: ImportedName | null }
  /** No explicit binding; these wildcard / namespace-opening imports may supply the name. */
  | { readonly kind: 'wildcard'; readonly facts: readonly ImportFact[] }
  | { readonly kind: 'unresolved' }

/** What an import without names or alias binds under the language's own rules. */
type DefaultBinding =
  | { readonly kind: 'name'; readonly name: string }
  | { readonly kind: 'scope' }
  | null

function defaultBinding(lang: SyntaxLang, source: string): DefaultBinding {
  const segment = (sep: string, last: boolean): DefaultBinding => {
    const parts = source.split(sep).filter(p => p.length > 0)
    const name = last ? parts.at(-1) : parts[0]
    return name === undefined ? null : { kind: 'name', name }
  }
  switch (lang) {
    case 'go':
      return segment('/', true)
    case 'python':
      return segment('.', false)
    case 'java':
      return segment('.', true)
    case 'php':
      return segment('\\', true)
    case 'csharp':
      return { kind: 'scope' }
    case 'ruby':
      return null
    default:
      return assertNeverLang(lang)
  }
}

/** The import binding the file-local `local` name: explicit names and aliases first, then language defaults. */
export function resolveImport(sf: ParsedSyntaxFile, local: string): ImportResolution {
  const lastOf = (name: string): string => name.split(/[./\\]/).at(-1) ?? name
  const wildcards: ImportFact[] = []
  for (const fact of sf.imports) {
    const imported = fact.names.find(nm => (nm.alias ?? lastOf(nm.name)) === local)
    if (imported !== undefined) return { kind: 'explicit', fact, imported }
    if (fact.alias === local) return { kind: 'explicit', fact, imported: null }
    if (fact.wildcard) wildcards.push(fact)
    if (fact.wildcard || fact.alias !== null || fact.names.length > 0) continue
    const binding = defaultBinding(sf.lang, fact.source)
    if (binding?.kind === 'name' && binding.name === local)
      return { kind: 'explicit', fact, imported: null }
    if (binding?.kind === 'scope') wildcards.push(fact)
  }
  return wildcards.length > 0 ? { kind: 'wildcard', facts: wildcards } : { kind: 'unresolved' }
}

function assertNeverLang(value: never): never {
  throw new Error(`unhandled syntax language: ${JSON.stringify(value)}`)
}
