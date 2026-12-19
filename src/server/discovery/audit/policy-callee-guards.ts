/**
 * Bounded multi-hop callee guard resolution for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 * A handler that calls a helper / service function inherits that helper's OWN role guard (e.g. `loadManageableTeam()`
 * checking `role !== ADMIN` in `lib/team-access.ts`) when the call binds structurally to exactly one definition file:
 *   - same file, or the same Go package (dir) / an imported Go package path;
 *   - TS / JS: the RouteIR `ImportGraph` binding (`tsconfig` / `jsconfig` `paths` aliases such as `@/` / `~/`, `index.ts`
 *     barrel re-exports, `export *`, monorepo workspace packages `@scope/pkg` via their in-repo `package.json`), searched
 *     over the caller's import closure up to {@link MAX_CALLEE_HOPS} levels;
 *   - Python / Ruby / PHP / Java: the module path an import line names (`from app.authz import x`, `require_relative`,
 *     `use App\Authz`), matched on whole path segments;
 *   - NestJS constructor injection: `this.<field>.<method>(..)` with `private readonly <field>: <Class>` binds
 *     `<Class>.<method>` through the import graph.
 * A helper that calls another guarded helper as an unconditional top-level statement inherits it (helper -> helper), up to
 * {@link MAX_CALLEE_HOPS} call edges from the handler. Only distinctive compound helper names resolve by bare name;
 * ambiguous names (several reachable definition files), unresolvable imports, and conditional calls never resolve
 * (0-FP direction). Language grammar only, no target-app identifiers. Hitting the per-handler ceiling is reported
 * (`capped`), never silent. Handlers that unconditionally call a helper imported from a module the graph cannot resolve
 * are reported as `unresolvedCallers` (`policy-unresolved-callers.ts`): never cleanly unguarded.
 *
 * Source grammar is read structurally, never by regex: injected fields / `this.<field>.<method>(..)` calls from the TypeScript
 * compiler AST, and every polyglot fragment (import lines, statement calls, guard / deny / grant statements, decorators)
 * from the TypeScript scanner run as a C-family lexer ({@link lex}: comments skipped, string / template / regex literals
 * atomic), so a call, keyword or brace spelled inside a string or comment never binds.
 */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { join, posix } from 'node:path'
import ts from 'typescript-v6'
import { buildImportGraph, type ImportGraph } from '../route-ir/import-graph.ts'
import type { RouteIRSourceFile } from '../route-ir/types.ts'
import { ancestorDirs, readWorkspaceManifests } from '../route-ir/workspace-package-resolver.ts'
import { staticFlagOf, topLevelItems, type FlagGrantIndex } from './policy-nest-permission-flags.ts'
import { unresolvedCallCandidates, unresolvedCallersOf } from './policy-unresolved-callers.ts'
import { isVacuousGuardLabel, type GuardVerdictIndex } from './guard-body-liveness.ts'
import { replaceQuotedLiterals } from './source-string-mask.ts'


/** Per-handler ceiling on resolved callee guards (scan stays linear; hitting it marks the policy model `truncated`). */
export const MAX_CALLEE_GUARDS_PER_UNIT = 8
/** Call edges followed from a handler (handler -> A -> B -> guarded C = 3) and import-closure levels searched per edge. */
export const MAX_CALLEE_HOPS = 3 // kovo-cap: physical:callee-hop-depth (call edges + import-closure levels per edge)
/** `tsconfig.json` / `jsconfig.json` bytes read for alias resolution (larger configs are skipped: no alias, fail closed). */
const MAX_ALIAS_CONFIG_BYTES = 1024 * 1024 // kovo-cap: physical:alias-config-read-bytes
const INDEX_STEMS: ReadonlySet<string> = new Set(['index', '__init__', 'mod', 'main', 'init'])

// ---- lexical primitives: the TypeScript scanner as a polyglot C-family lexer ---------------------------------------

const K = ts.SyntaxKind
/** One token of a source fragment (`start` / `end` offsets; `open`: an unterminated string / template literal). */
interface Tok { readonly k: ts.SyntaxKind; readonly text: string; readonly start: number; readonly end: number; readonly open: boolean }
const lexer = ts.createScanner(ts.ScriptTarget.Latest, true)
/** Token kinds that end an operand: a `/` after one divides, anywhere else it opens a regex literal. */
const OPERAND_END: ReadonlySet<ts.SyntaxKind> = new Set([K.Identifier, K.ThisKeyword, K.SuperKeyword, K.TrueKeyword,
  K.FalseKeyword, K.NullKeyword, K.NumericLiteral, K.BigIntLiteral, K.StringLiteral, K.NoSubstitutionTemplateLiteral,
  K.TemplateTail, K.CloseParenToken, K.CloseBracketToken, K.CloseBraceToken, K.PlusPlusToken, K.MinusMinusToken])
/**
 * Lex `text` from offset `from`, feeding tokens to `visit` until it returns false. Comments are skipped; string, template
 * (substitutions re-entered) and regex literals are single tokens; `#`, `@` and `$` sigils stay visible as tokens.
 */
function lex(text: string, from: number, visit: (t: Tok) => boolean): void {
  const braces: boolean[] = [] // open `{` stack: true = a template substitution
  let prev: ts.SyntaxKind | undefined
  lexer.setText(text, from)
  try {
    for (let k = lexer.scan(); k !== K.EndOfFileToken; k = lexer.scan()) {
      if (k === K.CloseBraceToken && braces.pop()) k = lexer.reScanTemplateToken(false)
      else if ((k === K.SlashToken || k === K.SlashEqualsToken) && !(prev !== undefined && OPERAND_END.has(prev)))
        k = lexer.reScanSlashToken()
      if (k === K.TemplateHead || k === K.TemplateMiddle) braces.push(true)
      else if (k === K.OpenBraceToken) braces.push(false)
      prev = k
      const t = { k, text: lexer.getTokenText(), start: lexer.getTokenStart(), end: lexer.getTokenEnd(), open: lexer.isUnterminated() }
      if (!visit(t)) return
    }
  } finally {
    lexer.setText(undefined)
  }
}
const tokensOf = (text: string): Tok[] => {
  const out: Tok[] = []
  lex(text, 0, t => out.push(t) > 0)
  return out
}
const isWord = (t: Tok | undefined): t is Tok => !!t && (t.k === K.Identifier || (t.k >= K.FirstKeyword && t.k <= K.LastKeyword))
const wordOf = (t: Tok | undefined): string => (isWord(t) ? t.text : '')
const lowWord = (t: Tok | undefined): string => wordOf(t).toLowerCase()
/** Whitespace (or a comment) separates token `i` from the next one, which exists. */
const gapAfter = (t: readonly Tok[], i: number): boolean => !!t[i] && !!t[i + 1] && t[i + 1]!.start > t[i]!.end
const abuts = (a: Tok | undefined, b: Tok | undefined): boolean => !!a && !!b && b.start === a.end
const isWordCh = (c: string | undefined): boolean =>
  !!c && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '_')
const isUpperCh = (c: string | undefined): boolean => !!c && c >= 'A' && c <= 'Z'
const isWs = (c: string | undefined): boolean => !!c && c.trim() === ''
const allChars = (s: string, ok: (c: string) => boolean): boolean => s.length > 0 && [...s].every(ok)
/** A word of `\w` characters only (no `$` / non-ASCII). */
const isPlainWord = (t: Tok | undefined): t is Tok => isWord(t) && allChars(t.text, isWordCh)
/** End (exclusive) of the run of tokens from `i` accepted by `ok`, each touching the previous one. */
function runEnd(t: readonly Tok[], i: number, ok: (x: Tok) => boolean): number {
  let j = i
  while (j < t.length && ok(t[j]!) && (j === i || abuts(t[j - 1], t[j]))) j += 1
  return j
}
const spanOf = (s: string, t: readonly Tok[], i: number, j: number): string => (j > i ? s.slice(t[i]!.start, t[j - 1]!.end) : '')
/** Raw body of a terminated `'..'` / `".."` literal token, else undefined. */
const quotedBody = (t: Tok | undefined): string | undefined =>
  t && t.k === K.StringLiteral && !t.open && t.text.length >= 2 ? t.text.slice(1, -1) : undefined
/** Raw body of a quoted literal holding no quote, backtick or `$` (a static path), else undefined. */
const staticQuoted = (t: Tok | undefined): string | undefined => {
  const body = quotedBody(t)
  return body !== undefined && ![...body].some(c => `'"\`$`.includes(c)) ? body : undefined
}
/** Offset of the first non-whitespace character of `s`. */
const leadOf = (s: string): number => s.length - s.trimStart().length

/** Distinctive helper names only (`assertAdminPermission`, `require_team_role`): bare verbs (`delete`, `update`) never resolve. */
function isCompoundName(n: string): boolean {
  const lowerOrDigit = (c: string | undefined): boolean => !!c && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
  const letter = (c: string | undefined): boolean => isUpperCh(c) || (!!c && c >= 'a' && c <= 'z')
  for (let i = 0; i + 1 < n.length; i += 1) {
    if (lowerOrDigit(n[i]) && isUpperCh(n[i + 1])) return true // camelCase hump
    if ((letter(n[i]) || lowerOrDigit(n[i])) && n[i + 1] === '_' && letter(n[i + 2])) return true // snake_case join
  }
  return false
}
const distinctiveName = (n: string): boolean => n.length >= 6 && isCompoundName(n)
const TS_LIKE_EXTS: ReadonlySet<string> = new Set(['', 'c', 'm'].flatMap(p => ['j', 't'].flatMap(b => [`.${p}${b}s`, `.${p}${b}sx`])))
const isTsLike = (rel: string): boolean => TS_LIKE_EXTS.has(rel.slice(Math.max(0, rel.lastIndexOf('.'))))

/** Minimal handler-unit shape (structurally satisfied by the extractor's `Unit`; `start` / `end` are 1-based lines). */
export interface CalleeUnitLike {
  readonly name: string; readonly file: string; readonly lang: string; readonly routeHint?: string | undefined; readonly handlerLike: boolean
  readonly tokens: ReadonlySet<string>; readonly guards: readonly { readonly roles: readonly string[]; readonly text: string }[]
  readonly cls?: string | undefined; readonly start?: number; readonly end?: number
}
/** One inherited guard: the referenced helper name, its privileged roles, and the helper's guard text. */
export interface CalleeGuardHit { readonly ref: string; readonly roles: readonly string[]; readonly text: string }
interface CalleeDef<U> { readonly unit: U; readonly roles: readonly string[]; readonly text: string; readonly hops: number }
export interface CalleeGuardOptions {
  /** Repo root: `tsconfig.json` / `jsconfig.json` alias configs are read from the walked files' ancestor dirs. */
  readonly repoRoot?: string | undefined
}
export interface CalleeGuardResult<U> {
  readonly byUnit: Map<U, CalleeGuardHit[]>
  /**
   * A per-handler ceiling or a workspace-manifest byte budget was hit: the single truncation signal, surfaced as the
   * policy model's `truncated` flag.
   */
  readonly capped: boolean
  /** Handler-like units with an unconditional call imported from an unresolvable module: never cleanly unguarded. */
  readonly unresolvedCallers: ReadonlySet<U>
  /** Privileged roles a bare call `ref(..)` from `file` (TS / JS) inherits through the same resolution (`[]` if unbound). */
  readonly rolesOfCall: (file: string, ref: string) => readonly string[]
}

const dirOf = (rel: string): string => rel.slice(0, Math.max(0, rel.lastIndexOf('/')))
/** Module path a non-TS file is imported by (`app/services/authz`; `__init__` / `index` / `mod` -> its dir), lowercased. */
function modulePathOf(rel: string, lang: string): string {
  const low = rel.toLowerCase(), dot = low.lastIndexOf('.')
  const p = dot >= 0 && allChars(low.slice(dot + 1), isWordCh) ? low.slice(0, dot) : low, base = p.slice(p.lastIndexOf('/') + 1)
  return lang === 'go' || INDEX_STEMS.has(base) ? dirOf(p) : p
}
function normRel(p: string): string {
  let n = posix.normalize(p)
  while (n.startsWith('./')) n = n.slice(2)
  while (n.startsWith('/')) n = n.slice(1)
  return n
}
const PATH_IMPORT_WORDS: ReadonlySet<string> = new Set(['require', 'require_relative', 'require_once', 'include', 'include_once'])
const dotted = (x: Tok): boolean => x.k === K.DotToken || isPlainWord(x)
/** Python `from ..pkg.mod import a, b as c` -> the module and each `module/name`. */
function pyFromImport(l: string, t: readonly Tok[], here: string): string[] | undefined {
  if (wordOf(t[0]) !== 'from' || !gapAfter(t, 0)) return undefined
  const e = runEnd(t, 1, x => x.k === K.DotDotDotToken || dotted(x)), spec = spanOf(l, t, 1, e)
  if (e === 1 || wordOf(t[e]) !== 'import' || !gapAfter(t, e - 1) || !gapAfter(t, e)) return undefined
  let up = 0
  while (spec[up] === '.') up += 1
  const mod = spec.slice(up).split('.').join('/')
  const base = up ? posix.join(here, ...Array<string>(up - 1).fill('..'), mod) : mod
  const names: string[] = []
  let k = t[e + 1]?.k === K.OpenParenToken ? e + 2 : e + 1, first = true
  const from = k
  for (; isPlainWord(t[k]) || t[k]?.k === K.CommaToken; k += 1) {
    if (t[k]!.k === K.CommaToken) first = true
    else if (first) {
      names.push(t[k]!.text)
      first = false
    }
  }
  return k === from ? undefined : [base, ...names.map(n => `${base}/${n}`)]
}
/** Python `import a.b, c` (the whole line). */
function pyImport(l: string, t: readonly Tok[]): string[] | undefined {
  if (wordOf(t[0]) !== 'import' || !gapAfter(t, 0)) return undefined
  const out: string[] = []
  for (let i = 1; ; ) {
    const e = runEnd(t, i, dotted)
    if (e === i) return undefined
    out.push(spanOf(l, t, i, e).split('.').join('/'))
    if (e === t.length) return out
    if (t[e]!.k !== K.CommaToken) return undefined
    i = e + 1
  }
}
/** Ruby / PHP `require 'x'`, `require_relative '../x'`, `include_once('x.php')`. */
function pathImport(t: readonly Tok[], here: string): string[] | undefined {
  if (!PATH_IMPORT_WORDS.has(wordOf(t[0]))) return undefined
  const body = quotedBody(t[t[1]?.k === K.OpenParenToken ? 2 : 1])
  if (!body || body.includes("'") || body.includes('"')) return undefined
  return [body.startsWith('.') ? posix.join(here, body) : body]
}
/** Java `import [static] a.b.C;` / `import a.b.*;`, PHP `use App\Authz [as Z];` -> the path and its parent. */
function qualifiedImport(l: string, t: readonly Tok[]): string[] | undefined {
  const w = wordOf(t[0])
  if ((w !== 'import' && w !== 'use') || !gapAfter(t, 0)) return undefined
  const i = w === 'import' && wordOf(t[1]) === 'static' && gapAfter(t, 1) ? 2 : 1
  if (!isPlainWord(t[i])) return undefined
  const e = runEnd(t, i, x => dotted(x) || x.text === '\\')
  let name = spanOf(l, t, i, e), j = e
  if (name.endsWith('.') && t[e]?.k === K.AsteriskToken && abuts(t[e - 1], t[e])) {
    name = name.slice(0, -1)
    j = e + 1
  }
  if (wordOf(t[j]) === 'as' && isPlainWord(t[j + 1])) j += 2
  if (t[j]?.k !== K.SemicolonToken) return undefined
  const p = name.split('.').join('/').split('\\').join('/')
  return [p, dirOf(p)]
}
/** A (future) reserved word of the scanner's C-family grammar (`return`, `case`, `default`, `package`): never a declared name. */
const isReservedWord = (x: Tok): boolean => x.k >= K.FirstReservedWord && x.k <= K.LastFutureReservedWord
/** Go `import "x"`, `import alias "x"`, and the `alias "x"` / `"x"` lines of an `import (..)` block. */
function goImport(t: readonly Tok[]): string[] | undefined {
  // The alias is a name, `_` or `.`, never a reserved word (`return "x"` is a statement, not an import line).
  const alias = (x: Tok): boolean => x.k === K.DotToken || (isWord(x) && !isReservedWord(x))
  const i = wordOf(t[0]) === 'import' && gapAfter(t, 0) ? 1 : 0, e = runEnd(t, i, alias)
  if (e > i && !gapAfter(t, e - 1)) return undefined
  const body = quotedBody(t[e])
  if (!body || t[e]!.text[0] !== '"' || !allChars(body, c => isWordCh(c) || c === '.' || c === '/' || c === '-')) return undefined
  return (t[e + 1]?.k === K.CloseParenToken ? e + 2 : e + 1) === t.length ? [body] : undefined
}
/** Module paths (lowercased, `/`-separated) the import lines of a non-TS caller name; relative paths resolved from `rel`. */
function importedModulePaths(text: string, rel: string): ReadonlySet<string> {
  const out = new Set<string>(), here = dirOf(rel)
  const add = (p: string): void => { const n = normRel(p).toLowerCase(); if (n && !n.startsWith('..')) out.add(n) }
  for (const l of text.split('\n')) {
    const s = l.trimStart()
    if (!['from', 'import', 'require', 'include', 'use'].some(w => s.startsWith(w)) && !s.includes('"')) continue
    const t = tokensOf(l)
    if (!t[0] || t[0].start !== leadOf(l)) continue
    const paths = pyFromImport(l, t, here) ?? pyImport(l, t) ?? pathImport(t, here) ?? qualifiedImport(l, t) ?? goImport(t) ?? []
    for (const p of paths) add(p)
  }
  return out
}
/** Whole-segment suffix match of a definition module path against an imported module path. */
const sameModulePath = (mod: string, imp: string): boolean =>
  mod.length > 0 && (mod === imp || imp.endsWith(`/${mod}`) || mod.endsWith(`/${imp}`))

/**
 * THE repo TS / JS import graph builder (policy callee guards + guard-anchor cross-file guards): the shared RouteIR
 * `ImportGraph` over the walked files, with alias configs (`tsconfig.json` / `jsconfig.json` of `configDirs`, default the
 * parsed files' ancestors) and workspace package manifests from disk. Every walked TS / JS file is a module-existence
 * target (a specifier resolving to a walked file is never "unresolved"), only `rels` are parsed.
 */
export function repoTsImportGraph(
  rels: ReadonlySet<string>, fileText: ReadonlyMap<string, string>, repoRoot: string | undefined,
  configDirs: ReadonlySet<string> = ancestorDirs(rels),
): { readonly graph: ImportGraph; readonly manifestsTruncated: number } {
  const sources = [...rels].sort().flatMap(rel => {
    const text = fileText.get(rel)
    return text === undefined ? [] : [{ path: rel, sf: ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, false) }]
  })
  const configs: RouteIRSourceFile[] = []
  const moduleFiles = [...fileText.keys()].filter(isTsLike)
  const ws = repoRoot ? readWorkspaceManifests(repoRoot, ancestorDirs(moduleFiles)) : { manifests: [], truncated: 0 }
  for (const d of repoRoot ? configDirs : []) {
    for (const name of ['tsconfig.json', 'jsconfig.json']) {
      const abs = join(repoRoot!, d, name)
      if (!existsSync(abs)) continue
      const st = statSync(abs, { throwIfNoEntry: false })
      if (!st?.isFile() || st.size > MAX_ALIAS_CONFIG_BYTES) continue
      configs.push({ path: d ? `${d}/${name}` : name, content: readFileSync(abs, 'utf8') })
    }
  }
  const graph = buildImportGraph(sources, configs, { packageManifests: ws.manifests, moduleFiles })
  return { graph, manifestsTruncated: ws.truncated }
}

/** Last statement-level line index set of `body` (lines at the body's base indentation: never inside a branch / callback). */
function topLevelLines(body: readonly string[]): readonly string[] {
  const live = body.filter(l => {
    const t = l.trimStart()
    return t && !')}]'.includes(t[0]!) && !t.startsWith('//') && t[0] !== '#' && t[0] !== '*'
  })
  const base = Math.min(...live.map(indentOf))
  return live.filter(l => indentOf(l) === base)
}
/** Call-site name tokens `name(` of `t` (token indexes). */
const callSites = (t: readonly Tok[]): number[] => t.flatMap((x, i) => (isWord(x) && t[i + 1]?.k === K.OpenParenToken ? [i] : []))
/** Scanner token kinds of a variable declaration head (`const` / `let` / `var`). */
const DECL_KINDS: ReadonlySet<ts.SyntaxKind> = new Set([K.ConstKeyword, K.LetKeyword, K.VarKeyword])
/**
 * Statement-level head before call-site token `end`: `[return] [const|let|var <binding> =] [await] (word.)*` (`await x(..)`,
 * `const r = x(..)`, `return this.f.x(..)`); any other head (a condition, an argument, a callback) is not unconditional.
 */
function statementHead(t: readonly Tok[], end: number): boolean {
  let i = 0
  if (wordOf(t[i]) === 'return' && gapAfter(t, i) && i < end) i += 1
  if (t[i] && DECL_KINDS.has(t[i]!.k) && gapAfter(t, i) && i < end) {
    let j = i + 1
    while (j < end && !t[j]!.text.includes('=')) j += 1
    if (j === i + 1 || j >= end || t[j]!.k !== K.EqualsToken) return false
    i = j + 1
  }
  if (wordOf(t[i]) === 'await' && gapAfter(t, i) && i < end) i += 1
  for (; i < end; i += 2) {
    if (!isWord(t[i]) || t[i + 1]?.k !== K.DotToken || !abuts(t[i], t[i + 1]) || !abuts(t[i + 1], t[i + 2])) return false
  }
  return i === end
}
/** Names called at statement level on one line (`await x(..)`, `const r = x(..)`, `return x(..)`). */
export function statementCallees(line: string): string[] {
  const t = tokensOf(line)
  return callSites(t).filter(i => statementHead(t, i)).map(i => t[i]!.text)
}
/** Unconditional statement-level call of `callee` (`await x(..)`, `const r = await x(..)`, `return x(..)`, `this.f.x(..)`). */
const statementCalls = (lines: readonly string[], callee: string): boolean =>
  lines.some(l => l.includes(callee) && statementCallees(l).includes(callee))
/**
 * Does `text` call any of `names` (a parse-set superset gate, any language)? Lexed line by line, so a literal or a `#` comment
 * quirk of a non-C-family file (a stray backtick) never hides calls on later lines; early exit at the first call.
 */
function callsAny(text: string, names: ReadonlySet<string>): boolean {
  const named = [...names]
  return text.split('\n').some(l => {
    if (!named.some(n => l.includes(n))) return false
    const t = tokensOf(l)
    return callSites(t).some(i => names.has(t[i]!.text))
  })
}
/** Member call `<ns>.callee(..)` anywhere in `text` (a namespace-imported module member). */
function memberCalls(text: string, callee: string): boolean {
  const t = tokensOf(text)
  return callSites(t).some(i => t[i]!.text === callee && (t[i - 1]?.k === K.DotToken || t[i - 1]?.k === K.QuestionDotToken))
}
/** Statement-start re-export (`export * from`, `export * as ns from`, `export [type] { a } from`) at offset `at` of `text`. */
function reexportAt(text: string, at: number): boolean {
  let st: 'export' | 'head' | 'star' | 'as' | 'brace' | 'from' | 'spec' = 'export', hit = false, typed = false, prev = -1
  lex(text, at, x => {
    const w = wordOf(x), touching = x.start === prev
    prev = x.end
    if (st === 'export') return w === 'export' && (st = 'head') === 'head'
    if (st === 'head') {
      if (touching) return false
      if (w === 'type' && !typed) return (typed = true)
      st = x.k === K.AsteriskToken ? 'star' : 'brace'
      return x.k === K.AsteriskToken || x.k === K.OpenBraceToken
    }
    if (st === 'brace') {
      if (x.k === K.CloseBraceToken) st = 'from'
      return true
    }
    if (st === 'star' && w === 'as') return (st = 'as') === 'as'
    if (st === 'as') return isWord(x) && (st = 'from') === 'from'
    if (st === 'star' || st === 'from') return w === 'from' && (st = 'spec') === 'spec'
    hit = x.k === K.StringLiteral
    return false
  })
  return hit
}
/** A re-export barrel file: some line opens with a re-export statement. */
function isReexportBarrel(text: string): boolean {
  if (!text.includes('export')) return false
  for (let at = 0; at < text.length; ) {
    const nl = text.indexOf('\n', at), end = nl < 0 ? text.length : nl
    let s = at
    while (s < end && isWs(text[s])) s += 1
    if (text.startsWith('export', s) && reexportAt(text, s)) return true
    at = end + 1
  }
  return false
}
/** Injected-service facts of one TS / JS file from the compiler AST. */
interface DiFacts {
  /** Typed fields / parameter properties (`private readonly teams: TeamsService`); a field typed twice reads `null`. */
  readonly fields: ReadonlyMap<string, string | null>
  /** `this.<field>.<method>(..)` calls with the 1-based line of `this`, in source order. */
  readonly calls: readonly { readonly field: string; readonly method: string; readonly line: number }[]
}
const ACCESS_MODIFIERS: ReadonlySet<ts.SyntaxKind> = new Set([K.PrivateKeyword, K.ProtectedKeyword, K.PublicKeyword, K.ReadonlyKeyword])
/** Leading class name of a field type (`Service`, `Repo<T>`, `Service | null`, `Service[]`), uppercase-initial only. */
function typeHead(ty: ts.TypeNode): string | undefined {
  if (ts.isTypeReferenceNode(ty)) {
    let n: ts.EntityName = ty.typeName
    while (ts.isQualifiedName(n)) n = n.left
    return isUpperCh(n.text[0]) ? n.text : undefined
  }
  if (ts.isUnionTypeNode(ty) || ts.isIntersectionTypeNode(ty)) return ty.types[0] && typeHead(ty.types[0])
  return ts.isArrayTypeNode(ty) ? typeHead(ty.elementType) : undefined
}
function diFactsOf(rel: string, text: string): DiFacts {
  const fields = new Map<string, string | null>(), calls: Array<DiFacts['calls'][number]> = []
  if (!isTsLike(rel)) return { fields, calls }
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, false)
  const visit = (n: ts.Node): void => {
    if ((ts.isParameter(n) || ts.isPropertyDeclaration(n) || ts.isPropertySignature(n)) && ts.isIdentifier(n.name) && n.type) {
      const last = (ts.canHaveModifiers(n) ? ts.getModifiers(n) : undefined)?.at(-1)
      const cls = last && ACCESS_MODIFIERS.has(last.kind) && !n.questionToken ? typeHead(n.type) : undefined
      const f = n.name.text
      if (cls && !(ts.isPropertyDeclaration(n) && n.exclamationToken)) fields.set(f, fields.has(f) && fields.get(f) !== cls ? null : cls)
    }
    // An optional call (`this.f.m?.(..)`) is conditional and a `#private` member is no injected field: neither binds.
    const c = ts.isCallExpression(n) && !n.questionDotToken ? n.expression : undefined
    if (c && ts.isPropertyAccessExpression(c) && !c.questionDotToken && ts.isPropertyAccessExpression(c.expression)
      && !c.expression.questionDotToken && c.expression.expression.kind === K.ThisKeyword && ts.isIdentifier(c.name)
      && ts.isIdentifier(c.expression.name)) {
      const line = sf.getLineAndCharacterOfPosition(c.getStart(sf)).line + 1
      calls.push({ field: c.expression.name.text, method: c.name.text, line })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { fields, calls }
}

/**
 * Resolve callee guards for every handler-like unit. Must run on the units' OWN (unresolved) guards, before the extractor
 * merges class / route / helper guards into them. `privRoles` keeps only privileged roles; `rankRoles` orders.
 */
export function collectCalleeGuards<U extends CalleeUnitLike>(
  units: readonly U[], fileText: ReadonlyMap<string, string>,
  privRoles: (roles: readonly string[]) => string[], rankRoles: (roles: readonly string[]) => string[],
  opts: CalleeGuardOptions = {},
): CalleeGuardResult<U> {
  const byName = new Map<string, CalleeDef<U>[]>(), byMethod = new Map<string, CalleeDef<U>[]>()
  const addDef = (u: U, roles: readonly string[], text: string, hops: number): void => {
    const d: CalleeDef<U> = { unit: u, roles, text: text.slice(0, 160), hops }
    if (distinctiveName(u.name)) byName.set(u.name, [...(byName.get(u.name) ?? []), d])
    if (u.cls) byMethod.set(`${u.cls}#${u.name}`, [...(byMethod.get(`${u.cls}#${u.name}`) ?? []), d])
  }
  const isDefCandidate = (u: U): boolean => !u.routeHint && (distinctiveName(u.name) || !!u.cls)
  for (const u of units) {
    if (!isDefCandidate(u)) continue
    const own = u.guards.filter(g => privRoles(g.roles).length > 0)
    if (own.length) addDef(u, privRoles(own.flatMap(g => g.roles)), own[0]!.text, 1)
  }
  const byUnit = new Map<U, CalleeGuardHit[]>()
  const linesCache = new Map<string, readonly string[]>(), importCache = new Map<string, ReadonlySet<string>>()
  const linesOf = (rel: string): readonly string[] => {
    let ls = linesCache.get(rel)
    if (!ls) { ls = (fileText.get(rel) ?? '').split('\n'); linesCache.set(rel, ls) }
    return ls
  }
  const bodyOf = (u: U): readonly string[] => (u.start && u.end ? linesOf(u.file).slice(u.start, Math.max(u.start, u.end - 1)) : [])
  const importsOf = (rel: string): ReadonlySet<string> => {
    let s = importCache.get(rel)
    if (!s) { s = importedModulePaths(fileText.get(rel) ?? '', rel); importCache.set(rel, s) }
    return s
  }
  // NestJS-style injected field types and `this.<field>.<method>(..)` calls per file (compiler AST, parsed once per file).
  const diFacts = new Map<string, DiFacts>()
  const diOf = (rel: string): DiFacts => {
    let f = diFacts.get(rel)
    if (!f) diFacts.set(rel, (f = diFactsOf(rel, fileText.get(rel) ?? '')))
    return f
  }
  const fieldTypeOf = (rel: string, field: string): string | undefined => diOf(rel).fields.get(field) ?? undefined
  // Statement-level calls through a local identifier (bare / namespace member / injected field): their files join the
  // graph so an import that resolves to no walked file (or a body that fails to parse) marks the handler unresolved.
  const unresolvedCands = unresolvedCallCandidates(units, {
    source: rel => fileText.get(rel) ?? '', fieldTypeOf, distinctive: distinctiveName,
  })
  let manifestsTruncated = 0
  const buildGraph = (rels: Set<string>): ImportGraph => {
    for (const u of unresolvedCands.keys()) rels.add(u.file)
    for (const [rel, text] of fileText) if (isTsLike(rel) && isReexportBarrel(text)) rels.add(rel)
    const built = repoTsImportGraph(rels, fileText, opts.repoRoot)
    manifestsTruncated = built.manifestsTruncated
    return built.graph
  }
  if (byName.size === 0 && byMethod.size === 0) {
    const unresolvedCallers = unresolvedCands.size ? unresolvedCallersOf(unresolvedCands, buildGraph(new Set())) : new Set<U>()
    return { byUnit, capped: manifestsTruncated > 0, rolesOfCall: () => [], unresolvedCallers }
  }
  const diRefs = (u: U): Array<{ readonly ref: string; readonly cls: string; readonly method: string }> => {
    if (!u.cls || !isTsLike(u.file) || !u.start || !u.end) return []
    const out: Array<{ ref: string; cls: string; method: string }> = []
    for (const c of diOf(u.file).calls) {
      if (c.line <= u.start || c.line >= u.end) continue // outside the unit body (lines `start + 1` .. `end - 1`)
      const cls = fieldTypeOf(u.file, c.field)
      if (cls && byMethod.has(`${cls}#${c.method}`)) out.push({ ref: `${c.field}.${c.method}`, cls, method: c.method })
    }
    return out
  }
  // TS / JS import graph over every file a candidate edge can touch (callers naming a helper candidate, injected-service
  // callers, definitions) plus re-export barrels; built once, on the first cross-file edge.
  // Name-level hop closure (no graph): guarded helper names (bare compound names; injected-service method names) plus
  // the helpers that call them, MAX_CALLEE_HOPS deep. Only files naming one of them join the import graph.
  const bare = new Set(byName.keys()), di = new Set([...byMethod.keys()].map(k => k.slice(k.indexOf('#') + 1)))
  const callsInto = (u: U, b: ReadonlySet<string>, m: ReadonlySet<string>): boolean =>
    [...u.tokens].some(t => t !== u.name && (b.has(t) || (m.has(t) && !!u.cls && u.tokens.has('this'))))
  for (let hop = 2, fb = new Set(bare), fm = new Set(di); hop <= MAX_CALLEE_HOPS && fb.size + fm.size; hop += 1) {
    const nb = new Set<string>(), nm = new Set<string>()
    for (const u of units) {
      if (!isDefCandidate(u) || !callsInto(u, fb, fm)) continue
      if (isCompoundName(u.name) && !bare.has(u.name)) nb.add(u.name)
      if (u.cls && !di.has(u.name)) nm.add(u.name)
    }
    for (const n of nb) bare.add(n)
    for (const n of nm) di.add(n)
    ;[fb, fm] = [nb, nm]
  }
  const touches = (u: U): boolean => isDef.has(u) || callsInto(u, bare, di)
  let graphState: ImportGraph | undefined
  const graph = (): ImportGraph => {
    if (graphState) return graphState
    return (graphState = buildGraph(new Set(units.filter(u => isTsLike(u.file) && touches(u)).map(u => u.file))))
  }
  const closures = new Map<string, ReadonlySet<string>>()
  const closureOf = (rel: string): ReadonlySet<string> => {
    let c = closures.get(rel)
    if (c) return c
    const seen = new Set<string>()
    let frontier = [rel]
    for (let level = 0; level < MAX_CALLEE_HOPS && frontier.length; level += 1) {
      frontier = frontier.flatMap(f => graph().importsOf(f)).filter(f => !seen.has(f) && f !== rel)
      for (const f of frontier) seen.add(f)
    }
    closures.set(rel, (c = seen))
    return c
  }
  /** Definitions of bare name `ref` the caller `u` structurally reaches (single-file check by the caller). */
  const reachByName = (u: U, ref: string, cands: readonly CalleeDef<U>[]): CalleeDef<U>[] => {
    const others = cands.filter(d => d.unit !== u), local = others.filter(d => d.unit.file === u.file)
    if (local.length) return local
    if (u.lang === 'go') {
      return others.filter(d => d.unit.lang === 'go'
        && (dirOf(d.unit.file) === dirOf(u.file) || [...importsOf(u.file)].some(p => sameModulePath(modulePathOf(d.unit.file, 'go'), p))))
    }
    if (!isTsLike(u.file))
      return others.filter(d => [...importsOf(u.file)].some(p => sameModulePath(modulePathOf(d.unit.file, d.unit.lang), p)))
    const b = graph().resolveBinding(u.file, ref)
    if (b === null) return [] // imported from a module the graph cannot resolve: fail closed
    const inClosure = others.filter(d => closureOf(u.file).has(d.unit.file))
    if (b.file !== u.file) return inClosure.some(d => d.unit.file === b.file && d.unit.name === b.name) ? inClosure : []
    // Not imported by name: only a namespace member call (`ns.ref(..)`) of an imported module can reach it.
    return memberCalls(bodyOf(u).join('\n'), ref) ? inClosure : []
  }
  const reachByMethod = (u: U, cls: string, cands: readonly CalleeDef<U>[]): CalleeDef<U>[] => {
    const local = cands.filter(d => d.unit !== u && d.unit.file === u.file)
    if (local.length) return local
    const b = graph().resolveBinding(u.file, cls)
    return b && b.file !== u.file ? cands.filter(d => d.unit.file === b.file && d.unit.cls === b.name) : []
  }
  /** Resolved guarded callees of `u` (`statementOnly`: unconditional top-level calls only, for helper -> helper hops). */
  const edgesOf = (u: U, statementOnly: boolean): Array<{ readonly ref: string; readonly defs: CalleeDef<U>[] }> => {
    const out: Array<{ ref: string; defs: CalleeDef<U>[] }> = [], top = statementOnly ? topLevelLines(bodyOf(u)) : []
    for (const tok of u.tokens) {
      const cands = tok === u.name ? undefined : byName.get(tok)
      if (!cands || (statementOnly && !statementCalls(top, tok))) continue
      const pick = reachByName(u, tok, cands)
      if (pick.length && new Set(pick.map(d => d.unit.file)).size === 1) out.push({ ref: tok, defs: pick })
    }
    for (const di of diRefs(u)) {
      if (statementOnly && !statementCalls(top, di.method)) continue
      const pick = reachByMethod(u, di.cls, byMethod.get(`${di.cls}#${di.method}`) ?? [])
      if (pick.length && new Set(pick.map(d => d.unit.file)).size === 1) out.push({ ref: di.ref, defs: pick })
    }
    return out
  }
  // Helper -> helper hops: a helper with no own guard inherits one it calls unconditionally (bounded rounds).
  const isDef = new Set<U>([...byName.values(), ...byMethod.values()].flat().map(d => d.unit))
  for (let hop = 2; hop <= MAX_CALLEE_HOPS; hop += 1) {
    const derived: Array<[U, string, CalleeDef<U>[]]> = []
    for (const u of units) {
      if (isDef.has(u) || !isDefCandidate(u)) continue
      const e = edgesOf(u, true)[0]
      if (e) derived.push([u, e.ref, e.defs])
    }
    for (const [u, ref, defs] of derived) {
      isDef.add(u)
      addDef(u, rankRoles(defs.flatMap(d => d.roles)), `${ref} -> ${defs[0]!.text}`, Math.max(...defs.map(d => d.hops)) + 1)
    }
    if (!derived.length) break
  }
  let capped = false
  for (const u of units) {
    if (!u.handlerLike) continue
    const hits: CalleeGuardHit[] = []
    for (const { ref, defs } of edgesOf(u, false)) {
      if (hits.length >= MAX_CALLEE_GUARDS_PER_UNIT) { capped = true; break }
      const text = `${ref} -> ${defs[0]!.text}`.slice(0, 160)
      hits.push({ ref: ref.split('.').pop()!, roles: rankRoles(defs.flatMap(d => d.roles)), text })
    }
    if (hits.length) byUnit.set(u, hits)
  }
  const rolesOfCall = (file: string, ref: string): readonly string[] => {
    const caller = { name: '', file, lang: 'typescript', tokens: new Set([ref]), guards: [], handlerLike: false } as CalleeUnitLike as U
    const pick = reachByName(caller, ref, byName.get(ref) ?? [])
    return pick.length && new Set(pick.map(d => d.unit.file)).size === 1 ? rankRoles(pick.flatMap(d => d.roles)) : []
  }
  const unresolvedCallers = unresolvedCands.size ? unresolvedCallersOf(unresolvedCands, graph()) : new Set<U>()
  return { // getters: `rolesOfCall` may build the graph (and read manifests) after this returns
    byUnit, rolesOfCall, unresolvedCallers,
    get capped() { return capped || manifestsTruncated > 0 },
  }
}

/**
 * Parse-set expansion for helper -> helper hops: files the extractor skipped (no guard vocabulary, not a handler path) that
 * call a guarded compound helper (`name(`) are parsed so their helpers can inherit it, for {@link MAX_CALLEE_HOPS} - 1 rounds.
 * `parse` returns the parsed file or `undefined` for unsupported files; its units are demoted to non-handlers here.
 */
export function expandCalleeHelperFiles<
  F extends { readonly rel: string; readonly text: string }, P extends { readonly file: string; readonly units: readonly CalleeUnitLike[] },
>(files: readonly F[], parsed: P[], privRoles: (roles: readonly string[]) => string[], parse: (f: F) => P | undefined): number {
  const done = new Set(parsed.map(p => p.file))
  const named = (u: CalleeUnitLike): boolean => !u.routeHint && distinctiveName(u.name)
  const guarded = (u: CalleeUnitLike): boolean => named(u) && u.guards.some(g => privRoles(g.roles).length > 0)
  let names = new Set(parsed.flatMap(p => p.units).filter(guarded).map(u => u.name))
  let added = 0
  for (let hop = 2; hop <= MAX_CALLEE_HOPS && names.size; hop += 1) {
    const next = new Set<string>(), live = names
    for (const f of files) {
      if (done.has(f.rel) || !callsAny(f.text, live)) continue
      const p = parse(f)
      done.add(f.rel)
      if (!p) continue
      for (const u of p.units) (u as { handlerLike: boolean }).handlerLike = false // hop helpers, never handlers
      parsed.push(p)
      added += 1
      for (const u of p.units) if (named(u)) next.add(u.name)
    }
    names = next
  }
  return added
}

/** Callees whose object argument is a write payload / response body, never a role restriction (case-insensitive). */
const NON_GUARD_CALLEES: ReadonlySet<string> = new Set(['json', 'send', 'render', 'respond', 'reply', 'status', 'ok', 'created',
  'push', 'emit', 'log', 'info', 'warn', 'error', 'debug', 'assign', 'parse', 'stringify'])
const NON_GUARD_CALLEE_STEMS = ['create', 'update', 'upsert', 'insert', 'save', 'set', 'add', 'seed', 'invite', 'register']
const WRITE_PAYLOAD_KEYS: ReadonlySet<string> = new Set(['data', 'values', 'create', 'update', 'set'])
const nonGuardCallee = (name: string): boolean => {
  const n = name.toLowerCase()
  return NON_GUARD_CALLEES.has(n) || (allChars(name, isWordCh) && NON_GUARD_CALLEE_STEMS.some(p => n.startsWith(p)))
}
/**
 * Innermost still-open `callee({ ...` object-literal argument at the end of `before` (`requireTeamRole({`, `.meta({`): token
 * index of the callee, when the open object holds no call parentheses and at most one level of closed nested objects.
 */
function openCallObjectArg(t: readonly Tok[]): number | undefined {
  for (let j = t.length - 1, depth = 0; j >= 0; j -= 1) {
    const k = t[j]!.k
    if (k === K.OpenParenToken || k === K.CloseParenToken) return undefined
    if (k === K.CloseBraceToken && (depth += 1) > 1) return undefined
    if (k !== K.OpenBraceToken) continue
    if (depth > 0) depth -= 1
    else return t[j - 1]?.k === K.OpenParenToken && isWord(t[j - 2]) ? j - 2 : undefined
  }
  return undefined
}

const inWhereCtx = (before: string): boolean => before.lastIndexOf('where') > Math.max(before.lastIndexOf('data'), before.lastIndexOf('values'))
/**
 * Plural `roles:` key is a role restriction when it sits in a query filter (`where`, incl. `buildXWhereQuery({`) or is
 * an object argument to a guard-ish call (`requireTeamRole({ roles })`, `.meta({ roles })`), never a write payload.
 */
function rolesArgCtx(before: string): boolean {
  if (inWhereCtx(before.toLowerCase())) return true
  const t = tokensOf(before), at = openCallObjectArg(t)
  if (at === undefined || nonGuardCallee(t[at]!.text)) return false
  return !t.some((x, i) => i >= at && WRITE_PAYLOAD_KEYS.has(wordOf(x)) && t[i + 1]?.k === K.ColonToken)
}
/** Restriction context of a role-set key: plural `roles` also as a guard-call argument, any other key only in a query filter. */
const roleKeyContext = (key: string, before: string): boolean => (key === 'roles' ? rolesArgCtx(before) : inWhereCtx(before))
/**
 * Interpret one `role(s):` key match (groups: 1 key, 2 `{ in: [..] }`, 3 `[..]`, 4 value, 5 map key). Singular `role:` counts
 * only inside a query filter; plural `roles:` also as a guard-call argument. A constant-map lookup (`SOME_MAP['MANAGE_X']`) is
 * never read here: the file-aware pass (`policy-call-arg-guards.ts`, `policy-const-role-maps.ts`) resolves its definition and
 * binds roles only when EVERY entry is privileged; an unresolved map never defaults to a role (0-FP direction).
 */
export function roleKeyGuardPart(
  m: RegExpExecArray, before: string, rolesInArgs: (text: string) => string[],
): { readonly roles: string[]; readonly action?: string } | undefined {
  if (m[5] !== undefined || !roleKeyContext(m[1]!, before)) return undefined
  return { roles: rolesInArgs(m[2] ?? m[3] ?? m[4] ?? '') }
}

// ---- restriction-shape & route-anchor hygiene (0-FP direction) --------------------------------------------------
//
// A white-box `admin` premise must come from a guard that DENIES non-privileged callers on THAT route. These
// shared primitives (used by every guard rule, so helpers, 1-hop callees, and handler bodies all pass through them)
// drop four non-restrictive shapes and one unanchored-route shape:
//   - explicit opt-out / delegated guards (`NoPermissionGuard`, `PublicEndpointGuard`, `CustomPermissionGuard`);
//   - dynamic `*PermissionGuard` classes / factories without a static flag (`canActivate` is resolved; see `nestGuardShape`);
//   - privileged fast-paths that only GRANT (`if (role === 'ADMIN') return true`, `return true if user.admin?`, early data
//     returns `if (isAdmin) return svc.all()`) unless the very next statement unconditionally denies,
//     alternatives (`isAdmin || hasPermission(..)`), and data-scoping role reads (`role === 'ADMIN' ? all : own`, `members.filter(m => m.role === 'ADMIN')`);
//   - route hints whose class prefix or path argument is not a string literal, or whose path is all wildcards
//     (`GET /:a/:b`), which would bind the premise to every route of that arity.

/** Guards that declare "no permission here" or delegate the check elsewhere: never a role restriction. */
const OPT_OUT_PREFIXES = ['No', 'Public', 'Custom', 'Optional', 'Skip', 'Anonymous']
/** One `\w` word naming an opt-out guard: `<OptOut><Upper>…Guard` (`NoPermissionGuard`, `PublicEndpointGuard`). */
const optOutWord = (w: string): boolean =>
  w.endsWith('Guard') && OPT_OUT_PREFIXES.some(p => w.startsWith(p) && isUpperCh(w[p.length]) && w.length >= p.length + 5)
/** Maximal `\w` runs of `s`, with their offsets. */
function wordRuns(s: string): Array<{ readonly at: number; readonly word: string }> {
  const out: Array<{ at: number; word: string }> = []
  for (let i = 0; i < s.length; i += 1) {
    if (!isWordCh(s[i])) continue
    let j = i
    while (isWordCh(s[j])) j += 1
    out.push({ at: i, word: s.slice(i, j) })
    i = j
  }
  return out
}
export const isOptOutGuard = (name: string): boolean => optOutWord(wordRuns(name.trim()).find(r => r.at === 0)?.word ?? '')
/** `@UseGuards(...)` argument list with opt-out / delegated guards removed. */
export function stripOptOutGuards(inner: string): string {
  let out = '', from = 0
  for (const r of wordRuns(inner)) {
    if (!optOutWord(r.word)) continue
    out += inner.slice(from, r.at)
    from = r.at + r.word.length
  }
  return out + inner.slice(from)
}

/**
 * One fixed permission-flag argument at token `i` (`Flag.X`, `CONST_CASE`, `'scope:verb'`): the index after it, else -1.
 * A factory over them binds a role only by `staticFlagsExclusive`.
 */
function staticFlagEnd(t: readonly Tok[], i: number): number {
  const x = t[i], body = quotedBody(x)
  if (body !== undefined) return allChars(body, c => isWordCh(c) || ':. -'.includes(c)) ? i + 1 : -1
  if (!isPlainWord(x) || !isUpperCh(x.text[0])) return -1
  let j = i + 1
  while (t[j]?.k === K.DotToken && abuts(t[j - 1], t[j]) && isPlainWord(t[j + 1]) && abuts(t[j], t[j + 1])) j += 2
  return j > i + 1 || allChars(x.text, c => isUpperCh(c) || (c >= '0' && c <= '9') || c === '_') ? j : -1
}
/** `Flag.X, 'a:b'` / `[Flag.X]`: an (optionally bracketed) comma list of fixed permission flags only. */
function staticPermArgs(args: string): boolean {
  const t = tokensOf(args)
  let i = t[0]?.k === K.OpenBracketToken ? 1 : 0, e = t.length
  if (e > i && t[e - 1]!.k === K.CloseBracketToken) e -= 1
  if (e > i && t[e - 1]!.k === K.CommaToken) e -= 1
  if (e <= i) return false
  for (;;) {
    const n = staticFlagEnd(t, i)
    if (n < 0 || n > e) return false
    if (n === e) return true
    if (t[n]!.k !== K.CommaToken) return false
    i = n + 1
  }
}
/** `s` without a leading (`  [`) and a trailing (`]  `) bracket, each removed only when present. */
function stripBrackets(s: string): string {
  const head = s.trimStart(), tail = s.trimEnd()
  const from = head.startsWith('[') ? s.length - head.length + 1 : 0, to = tail.endsWith(']') ? tail.length - 1 : s.length
  return s.slice(from, Math.max(from, to))
}
/** Role-shaped guard-class names: a defang selector only (`dropVacuousGuards` / `namesNonVacuousGuard`), never a restriction. */
const ROLE_NAMED_GUARD_RE = /^\w*(?:Admin|Owner|Staff|Role)\w*Guard$/
const isRoleNamedGuard = (id: string): boolean => ROLE_NAMED_GUARD_RE.test(id)
/** `*PermissionGuard` / `*PermissionsGuard` class names (one shared matcher; the name only routes to body resolution, it never certifies). */
const isPermissionNamedGuard = (name: string): boolean => name.endsWith('PermissionGuard') || name.endsWith('PermissionsGuard')
/**
 * Static factory flags certify a role only when every argument is a static flag and at least one of them is granted by NO
 * non-privileged repo role preset (`memberFlagGrants`, structural AST); no grant predicate on the index fails closed.
 */
const staticFlagsExclusive = (args: string, granted: ((flag: string) => boolean) | undefined): boolean => {
  if (!granted || !staticPermArgs(args)) return false
  const flags = topLevelItems(stripBrackets(args)).map(staticFlagOf)
  return flags.length > 0 && flags.every(f => f !== undefined) && flags.some(f => !granted(f!))
}
/** NestJS guard-list shape: does it restrict by role, may it default to `admin`, and which guard classes need `canActivate` resolution? */
export interface NestGuardShape { readonly restricts: boolean; readonly adminDefault: boolean; readonly refs: readonly string[] }

/** One guard-list item `[new] a.b.Guard[(args)]`: the dotted path and the raw argument text (closing paren dropped). */
function guardListItem(item: string): { readonly path: string; readonly args: string | undefined } | undefined {
  const t = tokensOf(item), i = wordOf(t[0]) === 'new' && gapAfter(t, 0) ? 1 : 0
  if (!t[i] || item.slice(0, t[0]!.start).trim()) return undefined
  const e = runEnd(t, i, x => x.k === K.DotToken || isWord(x))
  if (e === i) return undefined
  const path = spanOf(item, t, i, e)
  if (e === t.length) return { path, args: undefined }
  if (t[e]!.k !== K.OpenParenToken) return undefined
  const rest = item.slice(t[e]!.end).trimEnd()
  return { path, args: rest.endsWith(')') ? rest.slice(0, -1) : rest }
}
/**
 * Role-restriction shape of a `@UseGuards(...)` argument list (opt-outs already stripped) or a single `*PermissionGuard(...)`
 * factory. Only proven bare guard classes and a permission factory over STATIC
 * flags (`XPermissionGuard(Flag.X)`) whose `canActivate` body is proven AND one of whose flags no non-privileged repo
 * preset grants (`staticFlagsExclusive`; flag names never decide) may default to `admin`. A dynamic factory
 * (`PermissionGuard(req => req.params.scope)`) never does, and a bare `*PermissionGuard` class is returned in `refs` so the
 * extractor resolves its `canActivate` body instead (a grant-only admin fast-path there is not a restriction). Guard classes in
 * `vacuous` (`collectVacuousGuardNames`: the body grants with no identity / role check) never restrict, whatever their name.
 * C6-P1: when `vacuous` carries body verdicts (`GuardVerdictIndex`), ONLY a `proven_enforced` role / privilege body restricts
 * (even under an opaque name); unresolved / unknown / vacuous guards never do. A guard-class or flag-enum NAME never restricts
 * nor defaults to `admin` (with or without verdicts): only a `*PermissionGuard` shape routes to body resolution (`refs`).
 */
export function nestGuardShape(list: string, vacuous?: FlagGrantIndex): NestGuardShape {
  const items: string[] = []
  let depth = 0, cur = ''
  for (const ch of list) {
    if (ch === ',' && depth === 0) { items.push(cur); cur = ''; continue }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1)
    cur += ch
  }
  items.push(cur)
  let restricts = false, adminDefault = false
  const refs: string[] = []
  for (const item of items) {
    const m = guardListItem(item)
    const name = m?.path.split('.').pop() ?? ''
    if (!m || !name) continue
    if (vacuous?.has(name)) continue // body-inspected guard that grants unconditionally: a name is not a restriction
    const ev = vacuous?.verdicts?.get(name), proven = ev?.verdict === 'proven_enforced' && ev.admin
    if (isOptOutGuard(name) || (vacuous?.verdicts && !proven)) continue // C6-P1: with body evidence, an unproven body never restricts
    const permNamed = isPermissionNamedGuard(name)
    // A proven body certifies a bare guard class; a generic policy FACTORY (`XPolicyGuard(policy)`) restricts only as its
    // policy argument does (`extractNestPermissionFlagHits`), never by its proven body or a CONST_CASE argument alone.
    if (proven && !permNamed && m.args === undefined) { restricts = adminDefault = true; continue }
    if (!permNamed) continue
    restricts = true
    if (m.args === undefined) refs.push(name)
    // A static-flag factory defaults to `admin` only with a PROVEN `canActivate` body and a flag no member preset grants.
    else if (proven && staticFlagsExclusive(m.args, vacuous?.memberGranted)) adminDefault = true
  }
  return { restricts, adminDefault, refs }
}

/** Role vocabulary of a condition operand (a connective alternative without it is not a role check). */
const ROLE_WORD_RE = /role|admin|owner|staff|superuser|manager|maintainer|moderator/i
const namesRoleWord = (s: string): boolean => ROLE_WORD_RE.test(s)
/** Tokens of a statement that starts at offset 0 (an indented / comment-led fragment has no statement head: none). */
const stmtTokens = (stmt: string): Tok[] => {
  const t = tokensOf(stmt)
  return t[0]?.start === 0 ? t : []
}
/** Every `\w` run of tokens `t[from..]` (words, numbers, and the words inside string literals / `#` comments). */
const lexemesFrom = (t: readonly Tok[], from: number): string[] =>
  t.slice(from).flatMap(x => wordRuns(x.text).map(r => r.word.toLowerCase()))
const is40x = (s: string): boolean => s.startsWith('401') || s.startsWith('403')
const DENY_HEADS: ReadonlySet<string> = new Set(['halt', 'throw', 'raise', 'abort', 'deny'])
const FALSY_RETURNS: ReadonlySet<string> = new Set(['nil', 'false', 'null', 'none'])
/** One lowercased lexeme naming a 401 / 403 deny. */
const DENY_RETURN_WORD_RE = /^(?:40[13]|forbidden|unauthori[sz]ed|permissiondenied|accessdenied)$/
/** `(` token index of a Go / framework deny writer call head (`c.JsonApiErr(`, `c.AbortWithStatus(`, `http.Error(`), else -1. */
function denyWriterOpen(t: readonly Tok[]): number {
  const at = (i: number): number => {
    const w = lowWord(t[i])
    if (w === 'jsonapierr' || w === 'writeheader' || w.startsWith('abort')) return t[i + 1]?.k === K.OpenParenToken ? i + 1 : -1
    const httpError = (w === 'http' || w === 'response') && t[i + 1]?.k === K.DotToken && lowWord(t[i + 2]) === 'error'
    return httpError && t[i + 3]?.k === K.OpenParenToken ? i + 3 : -1
  }
  const direct = at(0)
  return direct >= 0 || !isPlainWord(t[0]) || t[1]?.k !== K.DotToken ? direct : at(2)
}
/** `:forbidden` symbol at token `j` (a colon touching a `forbidden…` word). */
const forbiddenSymbolAt = (t: readonly Tok[], j: number): boolean =>
  t[j]?.k === K.ColonToken && abuts(t[j], t[j + 1]) && lowWord(t[j + 1]).startsWith('forbidden')
/**
 * Halting / named deny statements (case-insensitive): `throw` / `raise` / `abort` / `deny` / Sinatra `halt`, `return nil|false|null`,
 * `next(new ForbiddenError())` / `next(err)`, a member call whose first argument is a 401 / 403 status literal
 * (`res.status(403)`, `c.JSON(403, ..)`), a `return` naming 401 / 403 / forbidden / unauthorized, Rails
 * `head :forbidden` / `render .. :forbidden`, and Go writers (`c.JsonApiErr(403, ..)`, `http.Error(w, .., http.StatusForbidden)`).
 */
function isDenyStatement(stmt: string): boolean {
  const t = stmtTokens(stmt), w0 = lowWord(t[0])
  if (!t.length) return false
  if (DENY_HEADS.has(w0)) return true
  const ret = w0 === 'return' && gapAfter(t, 0), i = ret ? 1 : 0
  if (ret && FALSY_RETURNS.has(lowWord(t[1]))) return true
  const arg = lowWord(t[i + 2])
  if (lowWord(t[i]) === 'next' && t[i + 1]?.k === K.OpenParenToken && (arg === 'new' || arg.startsWith('err'))) return true
  if (isPlainWord(t[i]) && t[i + 1]?.k === K.DotToken && isPlainWord(t[i + 2]) && t[i + 3]?.k === K.OpenParenToken
    && t[i + 4]?.k === K.NumericLiteral && is40x(t[i + 4]!.text)) return true
  if (w0 === 'return' && lexemesFrom(t, 1).some(x => DENY_RETURN_WORD_RE.test(x))) return true
  if (w0 === 'head' && forbiddenSymbolAt(t, t[1]?.k === K.OpenParenToken ? 2 : 1)) return true
  if (w0 === 'render' && t.some((_, j) => j > 0 && forbiddenSymbolAt(t, j))) return true
  const open = denyWriterOpen(t)
  return open >= 0 && lexemesFrom(t, open + 1).some(x => is40x(x) || x.startsWith('statusforbidden') || x.startsWith('statusunauthorized'))
}
const ASSIGN_OPS: ReadonlySet<ts.SyntaxKind> = new Set([K.EqualsToken, K.MinusEqualsToken, K.PlusEqualsToken, K.AsteriskEqualsToken,
  K.BarEqualsToken, K.AmpersandEqualsToken])
const APPEND_OPS: ReadonlySet<ts.SyntaxKind> = new Set([K.BarBarEqualsToken, K.LessThanLessThanToken, K.LessThanLessThanEqualsToken])
/** Local data-scoping statement (`coreFilter = "1"`, `filter := x`, `scope = scope.where(..)`, `@items <<`): narrows data, never denies. */
function isAssignStatement(stmt: string): boolean {
  // One whitespace-separated declarator word (`let` / `my` / `local` / a type name) may head the assigned target; it may also
  // be the assigned name itself (`local = ..`).
  const t = stmtTokens(stmt)
  return (isPlainWord(t[0]) && gapAfter(t, 0) && assignsFrom(stmt, t, 1)) || assignsFrom(stmt, t, 0)
}
/** `[@|$]{0,2}name[.name|@name]*[\[..\]] <assign-op>` from token `i` (`=` / `op=` / `:=` / `||=` / `<<`, never `==` / `=~` / `=>`). */
function assignsFrom(stmt: string, t: readonly Tok[], i: number): boolean {
  let sigils = 0
  for (; t[i]?.k === K.AtToken && abuts(t[i], t[i + 1]); i += 1) sigils += 1
  const head = wordOf(t[i])
  let d = 0
  while (head[d] === '$') d += 1
  const c = head[d]
  if (sigils + d > 2 || !c || !(c === '_' || isUpperCh(c) || (c >= 'a' && c <= 'z'))) return false
  let j = runEnd(t, i, x => x.k === K.DotToken || x.k === K.AtToken || isWord(x))
  if (t[j]?.k === K.OpenBracketToken && abuts(t[j - 1], t[j])) {
    const close = t.findIndex((x, k) => k > j && x.k === K.CloseBracketToken)
    if (close < 0) return false
    j = close + 1
  }
  const op = t[j]
  if (!op) return false
  if (ASSIGN_OPS.has(op.k)) return !'=~>'.includes(stmt[op.end] ?? ' ')
  return APPEND_OPS.has(op.k) || stmt.startsWith(':=', op.start)
}
/** `if` / `unless` (after an optional `}` and `else`) opening `lineBefore`. */
function opensPrefixCondition(lineBefore: string, t: readonly Tok[]): boolean {
  if (!t[0] || t[0].start !== leadOf(lineBefore)) return false
  const i = t[0].k === K.CloseBraceToken ? 1 : 0
  const w = wordOf(t[i]) === 'else' ? wordOf(t[i + 1]) : wordOf(t[i]).startsWith('else') ? wordOf(t[i]).slice(4) : wordOf(t[i])
  return COND_OPENERS.has(w)
}
export const COND_OPENERS: ReadonlySet<string> = new Set(['if', 'elif', 'elsif', 'unless'])
/**
 * A privileged branch's consequent that GRANTS: `return true` / `next()`, or an early data return (`return this.svc.a(id)`,
 * `return ctx.db.project.findMany()`) that is not itself a deny (`return res.status(403)`, `return null`).
 */
function isGrantStatement(stmt: string): boolean {
  const t = stmtTokens(stmt), w = (i: number): string => lowWord(t[i])
  const n = w(0) === 'await' && gapAfter(t, 0) ? 1 : 0
  if (w(n) === 'next' && t[n + 1]?.k === K.OpenParenToken && t[n + 2]?.k === K.CloseParenToken) return true
  if (w(0) !== 'return' || !gapAfter(t, 0)) return false
  const i = w(1) === 'await' && gapAfter(t, 1) ? 2 : 1
  if (w(i) === 'true') return true
  const called = t[i + 1]?.k === K.OpenParenToken, arg = w(i + 2)
  if (called && (w(i) === 'handler' || w(i) === 'resolve' || (w(i) === 'next' && arg !== 'new' && !arg.startsWith('err')))) return true
  return !isDenyStatement(stmt)
}
const COLLECTION_CALLBACKS: ReadonlySet<string> =
  new Set(['filter', 'map', 'sort', 'count', 'reduce', 'groupBy', 'partition', 'reject', 'select', 'flatMap'])
/** Token index ending a callback head `.filter(m =>` / `.map((m) =>` / `.select(lambda` / `.select { |` opened at dot `i`, else -1. */
function callbackHeadEnd(t: readonly Tok[], i: number): number {
  if (!abuts(t[i], t[i + 1]) || !COLLECTION_CALLBACKS.has(wordOf(t[i + 1]))) return -1
  if (t[i + 2]?.k === K.OpenBraceToken) return t[i + 3]?.k === K.BarToken ? i + 3 : -1
  if (t[i + 2]?.k !== K.OpenParenToken) return -1
  if (wordOf(t[i + 3]) === 'lambda') return i + 3
  let j = t[i + 3]?.k === K.OpenParenToken ? i + 4 : i + 3
  if (!isWord(t[j])) return -1
  j = t[j + 1]?.k === K.CloseParenToken ? j + 2 : j + 1
  return t[j]?.k === K.EqualsGreaterThanToken ? j : -1
}
/** Role read inside a collection callback / comprehension (`members.filter(m => m.role === 'ADMIN')`): data, not the caller. */
function readsInCollectionCallback(lineBefore: string, t: readonly Tok[]): boolean {
  const parenFree = (from: number): boolean => !lineBefore.slice(from).includes('(') && !lineBefore.slice(from).includes(')')
  return t.some((x, i) => {
    const e = x.k === K.DotToken || x.k === K.QuestionDotToken ? callbackHeadEnd(t, i) : -1
    if (e >= 0 && parenFree(t[e]!.end)) return true
    return wordOf(x) === 'for' && isPlainWord(t[i + 1]) && wordOf(t[i + 2]) === 'in' && !lineBefore.slice(t[i + 2]!.end).includes(']')
      && t.some((y, j) => j > i + 2 && wordOf(y) === 'if')
  })
}
const COND_KEYWORDS: ReadonlySet<string> = new Set(['if', 'elif', 'elsif', 'unless', 'when', 'return'])
const hasWord = (t: readonly Tok[], words: readonly string[]): boolean => t.some(x => words.includes(wordOf(x)))
/** Statement lines of `post` (trimmed), closer-only lines (`}`, `});`, `]`) dropped. */
const stmtLines = (post: string): string[] =>
  post.split('\n').map(l => l.trim()).filter(l => l && !allChars(l.endsWith(';') ? l.slice(0, -1) : l, c => '})]'.includes(c)))
/** `s` past a leading `:` and / or `{` (a Python `cond: stmt` / brace-block consequent head). */
function stripConsequentLead(s: string): string {
  let r = s.trimStart()
  if (r.startsWith(':')) r = r.slice(1).trimStart()
  return r.startsWith('{') ? r.slice(1).trimStart() : r
}

/** Condition of the statement holding the match (balanced `if (...)`, else up to `:` / `;` / `{`) and the text after it. */
function conditionOf(lineBefore: string, rest: string): readonly [string, string] {
  let kwEnd = -1
  for (const k of tokensOf(lineBefore)) if (COND_KEYWORDS.has(wordOf(k))) kwEnd = k.end
  const s = kwEnd < 0 ? rest : `${lineBefore.slice(kwEnd)}${rest}`.trimStart()
  if (kwEnd >= 0 && s.startsWith('(')) {
    for (let k = 0, d = 0; k < s.length; k += 1) {
      if (s[k] === '(') d += 1
      else if (s[k] === ')' && (d -= 1) === 0) return [s.slice(1, k), s.slice(k + 1)]
    }
  }
  // The first `:` / `;` / `{` followed only by the end, a `return` statement, or a `#` comment separates condition and tail.
  const sep = tokensOf(s).find(x => {
    if (x.k !== K.ColonToken && x.k !== K.SemicolonToken && x.k !== K.OpenBraceToken) return false
    const r = s.slice(x.end).trimStart()
    return r === '' || r[0] === '#' || (r.startsWith('return') && !isWordCh(r[6]))
  })
  return sep ? [s.slice(0, sep.start), s.slice(sep.end)] : [s, '']
}
/** Does `lineBefore` leave the match under an open negation (`if (!user.`, `if !c.`, `not x.`)? */
function underNegation(lineBefore: string): boolean {
  const bang = lineBefore.lastIndexOf('!')
  if (bang >= 0) {
    const r = lineBefore.slice(bang + 1).trimStart()
    if (r === '' || allChars(r, c => isWordCh(c) || `$.?[]'"()`.includes(c))) return true
  }
  for (let i = lineBefore.indexOf('not'); i >= 0; i = lineBefore.indexOf('not', i + 1)) {
    if (isWordCh(lineBefore[i - 1]) || !isWs(lineBefore[i + 3])) continue
    const r = lineBefore.slice(i + 3).trimStart()
    if (r === '' || allChars(r, c => isWordCh(c) || '$.('.includes(c))) return true
  }
  return false
}
/** `cond` split at its top connectives (`&&` / `and` under a negation, else `||` / `or`). */
function connectiveParts(cond: string, negated: boolean): string[] {
  const parts: string[] = []
  let from = 0
  for (const x of tokensOf(cond)) {
    const hit = negated ? x.k === K.AmpersandAmpersandToken || wordOf(x) === 'and' : x.k === K.BarBarToken || wordOf(x) === 'or'
    if (!hit) continue
    parts.push(cond.slice(from, x.start))
    from = x.end
  }
  return [...parts, cond.slice(from)]
}
/** Ruby postfix guard head `return <value> if ..` / `next if ..` (no `;` after the `if`) in `lineBefore`, else undefined. */
function postfixGuardHead(lineBefore: string, t: readonly Tok[]): string | undefined {
  const plainAfter = (k: number): boolean => !t.slice(k).some(x => x.k === K.SemicolonToken)
  for (let i = 0; i < t.length; i += 1) {
    const w = wordOf(t[i])
    if (w === 'next' && wordOf(t[i + 1]) === 'if' && gapAfter(t, i)) {
      if (plainAfter(i + 2)) return 'next'
      continue
    }
    if (w !== 'return' || !gapAfter(t, i)) continue
    for (let j = i + 2; j < t.length && t[j]!.k !== K.SemicolonToken; j += 1) {
      if (wordOf(t[j]) !== 'if' || !gapAfter(t, j - 1)) continue
      if (plainAfter(j + 1)) return lineBefore.slice(t[i]!.start, t[j - 1]!.end)
      break
    }
  }
  return undefined
}

/**
 * True when a role comparison / role flag match is NOT a restriction on the caller (see section header). `before` is the
 * text preceding the match (incl. up to two earlier lines), `matched` the match, `after` the rest of its line, `post` the
 * next few source lines (may be empty). Multi-line conditions keep today's behavior (restrictive).
 */
export function nonRestrictiveRoleCheck(before: string, matched: string, after: string, post: string): boolean {
  const lineBefore = before.slice(before.lastIndexOf('\n') + 1), lb = tokensOf(lineBefore)
  if (readsInCollectionCallback(lineBefore, lb)) return true
  const next = after.trimStart().startsWith(')') ? after.trimStart().slice(1).trimStart() : after.trimStart()
  if (next[0] === '?' && next[1] !== '.' && next[1] !== '?') return true // a ternary arm: data selection, not a guard
  const mt = tokensOf(matched)
  const negated = mt.some((x, i) => x.k === K.ExclamationEqualsToken || x.k === K.ExclamationEqualsEqualsToken
    || (wordOf(x) === 'not' && wordOf(mt[i + 1]) === 'in')) || underNegation(lineBefore)
  const [cond, tail] = conditionOf(lineBefore, `${matched}${after}`)
  const parts = connectiveParts(cond, negated)
  if (parts.length > 1 && parts.some(p => p.trim() && !namesRoleWord(p))) return true
  if (negated || hasWord(lb, ['unless'])) return scopesDataOnMiss(lineBefore, `${matched}${after}`, post)
  const postfix = postfixGuardHead(lineBefore, lb)
  if (!postfix && !hasWord(lb, ['if', 'elif', 'elsif'])) return false
  const lines = stmtLines(post), inline = postfix ? '' : stripConsequentLead(tail).trim()
  const raw = postfix === 'next' ? 'return true' : postfix || inline || lines.shift() || ''
  const consequent = raw.startsWith('{') ? raw.slice(1).trimStart() : raw
  if (!isGrantStatement(consequent)) return false
  return !isDenyStatement(lines[0] ?? '')
}

/**
 * True when the `if` / `unless` statement holding a match denies: its inline consequent (after the balanced condition, or a
 * Python `cond: stmt` tail), else its next statement line, is a deny statement. One deny grammar with {@link nonRestrictiveRoleCheck}.
 */
export function deniesOnMatch(lineBefore: string, matchedAndAfter: string, post: string): boolean {
  return isDenyStatement(consequentStatements(lineBefore, matchedAndAfter, post)[0] ?? '')
}

/** Body of a one-line brace block ending `s` (`.. { f = "1" }`, no other brace), else undefined. */
function oneLineBlock(s: string): string | undefined {
  const o = s.indexOf('{'), c = s.indexOf('}')
  if (o < 0 || c < o || s.indexOf('{', o + 1) >= 0 || s.indexOf('}', c + 1) >= 0 || s.slice(c + 1).trim()) return undefined
  return s.slice(o + 1, c).trim() || undefined
}
/** Python inline `cond: stmt` tail of `cond` (a lone `:`, never `::` nor a Ruby `:symbol`), else undefined. */
function colonTail(cond: string): string | undefined {
  for (let i = cond.indexOf(':'); i >= 0; i = cond.indexOf(':', i + 1)) {
    if (cond[i - 1] === ':' || cond[i + 1] === ':' || isWordCh(cond[i + 1])) continue
    const r = cond.slice(i + 1).trimStart()
    if (r && !['\n', '\r', '\u2028', '\u2029'].some(c => r.includes(c))) return r
  }
  return undefined
}
/**
 * Consequent statements of the `if` / `unless` holding a match: the inline tail after the balanced condition, a one-line
 * brace block (`if !c.HasRole(x) { f = "1" }`), or a Python `cond: stmt` tail (never a Ruby `:symbol`), then the next lines.
 */
function consequentStatements(lineBefore: string, matchedAndAfter: string, post: string): string[] {
  const [cond, tail] = conditionOf(lineBefore, matchedAndAfter)
  const inline = stripConsequentLead(tail || oneLineBlock(matchedAndAfter) || colonTail(cond) || '').trim()
  const lines = stmtLines(post)
  return inline ? [inline, ...lines] : lines
}

/**
 * A NEGATED role check (`if !c.HasRole(ADMIN) {`, `unless user.admin?`, `scope = x unless admin?`) whose consequent only
 * narrows data (assignment) and is not followed by a deny scopes results for non-privileged callers: never a role guard.
 * A denying consequent, an unrecognized one, or a negation outside an `if` / `unless` keeps today's (restrictive) behavior.
 */
function scopesDataOnMiss(lineBefore: string, matchedAndAfter: string, post: string): boolean {
  const t = tokensOf(lineBefore)
  if (!opensPrefixCondition(lineBefore, t)) {
    const j = t.findIndex((x, k) => k > 0 && (wordOf(x) === 'if' || wordOf(x) === 'unless') && gapAfter(t, k - 1))
    const postfix = j > 0 ? lineBefore.slice(leadOf(lineBefore), t[j - 1]!.end) : undefined
    return postfix !== undefined && isAssignStatement(postfix) && !isDenyStatement(postfix)
  }
  const [first = '', next = ''] = consequentStatements(lineBefore, matchedAndAfter, post)
  return isAssignStatement(first) && !isDenyStatement(first) && !isDenyStatement(next)
}

/** Sentinel class prefix for `@Controller(SOME_CONST)` / multi-line / template prefixes the extractor cannot resolve. */
export const UNRESOLVED_ROUTE_PREFIX = '\u0000unresolved'
const CLASS_ROUTE_DECORATORS: ReadonlySet<string> = new Set(['Controller', 'RequestMapping', 'RestController'])
/**
 * Literal class route prefix (`@Controller('x')`, `@Controller({ path: 'x' })`, `@Controller(['x'])`, `@RequestMapping(value = "x")`),
 * else sentinel. Only a single-element array literal resolves; a multi-element array mounts several prefixes (fail closed).
 */
export function classRoutePrefix(line: string): string | undefined {
  const t = tokensOf(line)
  const at = t.findIndex((x, i) => x.k === K.AtToken && abuts(x, t[i + 1]) && CLASS_ROUTE_DECORATORS.has(wordOf(t[i + 1]))
    && t[i + 2]?.k === K.OpenParenToken && abuts(t[i + 1], t[i + 2]))
  if (at < 0) return undefined
  const close = t.find((x, i) => i > at + 2 && x.k === K.CloseParenToken)
  const raw = line.slice(t[at + 2]!.end, close ? close.start : line.length).trim(), r = tokensOf(raw)
  if (!raw && close) return undefined
  const single = r[0]?.k === K.OpenBracketToken && staticQuoted(r[1]) !== undefined
    && r[r[2]?.k === K.CommaToken ? 3 : 2]?.k === K.CloseBracketToken
  let i = single ? 1 : r[0]?.k === K.OpenBraceToken ? 1 : 0
  const key = wordOf(r[i])
  if (!single && (key === 'value' || key === 'path') && (r[i + 1]?.k === K.EqualsToken || r[i + 1]?.k === K.ColonToken)) i += 2
  return staticQuoted(r[i]) ?? UNRESOLVED_ROUTE_PREFIX
}
const ROUTE_VERBS: ReadonlySet<string> = new Set(['Get', 'Post', 'Put', 'Patch', 'Delete', 'All'])
const ROUTE_METHODS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'patch', 'delete', 'route'])
export const trimSlashes = (s: string): string => {
  let a = 0, b = s.length
  while (s[a] === '/') a += 1
  while (b > a && s[b - 1] === '/') b -= 1
  return s.slice(a, b)
}
/** `(` token index of a method route decorator call at `@` token `i` (`@Get(`, `@GetMapping(`, `@app.get(`), else -1. */
function routeDecoratorOpen(t: readonly Tok[], i: number): number {
  if (t[i]!.k !== K.AtToken || !abuts(t[i], t[i + 1])) return -1
  const name = wordOf(t[i + 1])
  const o = ROUTE_VERBS.has(name.endsWith('Mapping') ? name.slice(0, -7) : name) ? i + 2
    : isPlainWord(t[i + 1]) && t[i + 2]?.k === K.DotToken && abuts(t[i + 1], t[i + 2]) && abuts(t[i + 2], t[i + 3])
      && ROUTE_METHODS.has(wordOf(t[i + 3])) ? i + 4 : -1
  return o > 0 && t[o]?.k === K.OpenParenToken && abuts(t[o - 1], t[o]) ? o : -1
}
/** Route path of a method route decorator under `prefix`: literal (or empty) path arguments only, else `undefined`. */
export function decoratorRoutePath(line: string, prefix: string | undefined): string | undefined {
  if (prefix === UNRESOLVED_ROUTE_PREFIX) return undefined
  const t = tokensOf(line)
  for (let i = 0; i < t.length; i += 1) {
    const o = routeDecoratorOpen(t, i)
    if (o < 0) continue
    const key = wordOf(t[o + 1]), a = (key === 'value' || key === 'path') && t[o + 2]?.k === K.EqualsToken ? o + 3 : o + 1
    const path = staticQuoted(t[a])
    if (path === undefined && t[a]?.k !== K.CloseParenToken && t[a]?.k !== K.CommaToken) continue
    return `/${[prefix ?? '', path ?? ''].map(trimSlashes).filter(Boolean).join('/')}`
  }
  return undefined
}
/** Route path segment with no static text: `:id` / `:id?`, `{id}`, `[id]` / `[...slug]` / `[[...slug]]`, `*` / `*rest`, `<int:id>`. */
function wildcardSegment(s: string): boolean {
  const inner = s.slice(1, -1), last = s[s.length - 1]
  switch (s[0]) {
    case ':':
      return allChars(s.endsWith('?') ? s.slice(1, -1) : s.slice(1), isWordCh)
    case '*':
      return [...s.slice(1)].every(isWordCh)
    case '{':
    case '<':
      return s.length >= 2 && last === (s[0] === '{' ? '}' : '>') && !inner.includes(last)
    case '[': {
      const body = inner.endsWith(']') ? inner.slice(0, -1) : inner
      return last === ']' && body.length > 0 && !body.includes(']')
    }
    default:
      return false
  }
}
/** `METHOD /path` hint with no static path segment (`GET /:a/:b`, `GET /{id}`): it would bind to every route of that arity. */
export function unanchoredRouteHint(hint: string | undefined): boolean {
  const h = hint?.trim() ?? ''
  let sp = 0
  while (sp < h.length && !isWs(h[sp])) sp += 1
  const path = h.slice(sp).trimStart()
  if (!allChars(h.slice(0, sp), isUpperCh) || !path.startsWith('/') || [...path].some(c => isWs(c) || c === '#' || c === '?')) return false
  const segs = path.split('/').filter(Boolean)
  return segs.length > 0 && segs.every(wildcardSegment)
}

/** Identifier-shaped words of `label` (`[\w$]` runs, leading digits dropped). */
function identifierWords(label: string): string[] {
  const out: string[] = []
  const identCh = (c: string | undefined): boolean => isWordCh(c) || c === '$'
  for (let i = 0; i < label.length; i += 1) {
    if (!identCh(label[i])) continue
    let j = i
    while (identCh(label[j])) j += 1
    let k = i
    while (k < j && label[k]! >= '0' && label[k]! <= '9') k += 1
    if (k < j) out.push(label.slice(k, j))
    i = j
  }
  return out
}
/** Guard-class identifiers whose NAME alone made a NestJS guard list restrictive (`*AdminGuard`, `*RoleGuard`, `*PermissionGuard`). */
const nameTrustedGuardIds = (label: string): string[] =>
  identifierWords(label).filter(id => (isRoleNamedGuard(id) || isPermissionNamedGuard(id)) && !isOptOutGuard(id))
/** Does `text` name a restricting guard class / factory (`*AdminGuard`, `*PermissionGuard(..)`) whose body is not proven vacuous? */
export const namesNonVacuousGuard = (text: string, index: GuardVerdictIndex): boolean =>
  nameTrustedGuardIds(text).some(id => !index.has(id))

/**
 * Drop guards whose every guard-like identifier names a vacuous guard class / middleware (body-inspected, not name-trusted).
 * C6-P1: when `vacuous` carries body verdicts (`GuardVerdictIndex`), also drop guards restrictive only by a guard-class NAME
 * (`@UseGuards(AdminGuard)`, `XPermissionGuard(FLAG)`) unless one of those classes / factories has a
 * `proven_enforced` role / privilege body: an unresolved or unknown guard never certifies a route nor suppresses a lead.
 */
export function dropVacuousGuards<G extends { readonly text: string }>(guards: readonly G[], vacuous: GuardVerdictIndex): G[] {
  const verdicts = vacuous.verdicts
  if (vacuous.size === 0 && !verdicts) return [...guards]
  return guards.filter(g => {
    if (isVacuousGuardLabel(g.text, vacuous)) return false
    const named = verdicts ? nameTrustedGuardIds(g.text) : []
    return named.length === 0 || named.some(id => { const ev = verdicts!.get(id); return ev?.verdict === 'proven_enforced' && ev.admin })
  })
}

// ---- NestJS `mixin(...)` guard factories: `policy-mixin-guard-factories.ts` ----------------------------------------

export { buildPolicyGuardIndex, collectMixinFactoryVerdicts, withMixinFactoryVerdicts } from './policy-mixin-guard-factories.ts'

// ---- source block grammar (shared by the extractor and its schema parser) ----------------------------------------

/** `l` with string literals blanked and a trailing `//` comment of its last line cut. */
export function stripStrings(l: string): string {
  const s = replaceQuotedLiterals(l, () => '""')
  const lastLine = Math.max(...['\n', '\r', '\u2028', '\u2029'].map(c => s.lastIndexOf(c))) + 1, at = s.indexOf('//', lastLine)
  return at < 0 ? s : s.slice(0, at)
}
export const indentOf = (l: string): number => l.length - l.trimStart().length
/** Last line (0-based) of the block opened at `start`: brace balance, or indentation for Python / Ruby. */
export function blockEnd(lines: readonly string[], start: number, brace: boolean): number {
  if (!brace) {
    const ind = indentOf(lines[start] ?? '')
    for (let i = start + 1; i < lines.length; i += 1) {
      const t = (lines[i] ?? '').trim()
      if (t && !t.startsWith('#') && indentOf(lines[i] ?? '') <= ind) return t === 'end' ? i : i - 1
    }
    return lines.length - 1
  }
  let depth = 0, opened = false
  for (let i = start; i < lines.length && i - start < 4_000; i += 1) {
    const s = stripStrings(lines[i] ?? ''), t = s.trim()
    for (const ch of s) { if (ch === '{') { depth += 1; opened = true } else if (ch === '}') depth -= 1 }
    if (depth < 0) return i
    if (opened && depth === 0 && (i === start ? t.endsWith('}') : t.startsWith('}') || t.endsWith('}'))) return i
    if (!opened && (t.endsWith(';') || i - start >= 12)) return i
  }
  return Math.min(lines.length - 1, start + 4_000)
}
