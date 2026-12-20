#!/usr/bin/env node
/**
 * Semantic-Regex Ban + Monotonic Ratchet (Council 6 Phase 1, Move 3).
 *
 * Fast (<1.5s), parser-only (`ts.createSourceFile`, no typechecker) AST scan over `src/server/**\/*.ts`
 * (excluding `*.test.ts` / `*.spec.ts` / `*.d.ts`). Authorization semantics must come from structure
 * (CFG, AST, receipts), never from matching app vocabulary (`admin`, `owner`, `tenant`, ...) with regexes or
 * word lists: a renamed guard / cookie / role defeats every such shortcut. Four invariants:
 *
 *   - `NO-SEMANTIC-REGEX` — a regex literal or `RegExp(...)` / `new RegExp(...)` whose pattern contains
 *     >= 2 distinct stems of the locked `SEMANTIC_LEXICON`. Identifier / string arguments of `RegExp(...)` are
 *     resolved through same-file `const` initializers (bounded depth) so building the pattern elsewhere in the
 *     file does not launder it.
 *   - `NO-SEMANTIC-WORDLIST-MATCHER` (anti-laundering) — an array literal (incl. `new Set([...])` /
 *     `new Map([...])` bodies) holding >= 4 string literals, an object literal with >= 4 `UPPER_SNAKE` keys
 *     (`{ UNAUTHORIZED: 1, PERMISSION_DENIED: 2, ... }`), or a split string (any non-identifier delimiter), whose
 *     words carry >= 3 distinct lexicon stems (`CATEGORY_TOKENS`, `AUTH_CHECK_TOKENS`, ...).
 *   - Laundering closures for rule 1: `\x` / `\u` escapes decode and single-letter classes (`[e]`) collapse before
 *     the stem search; `RegExp` reached through parens, casts, or a same-file `const` alias still counts; an exported
 *     regex-source string (`export const X = 'admin|owner'`: alternation, no whitespace) counts at its declaration.
 *   - `MONOTONIC-RATCHET` — per-file, per-rule counts are compared against `scripts/semantic-regex-ratchet.json`:
 *     a file absent from the ratchet must have 0 violations; a count above its baseline fails. Decreases pass
 *     (lower the baseline with `--update-baseline`).
 *   - `TOMBSTONE` — retired identifiers (`tombstones` in the ratchet JSON) may never reappear as an identifier,
 *     property name, or string literal anywhere in the scanned tree. Absolute, never ratcheted.
 *   - Base-relative ratchet — with `KOVO_GATE_BASE_REF` set, the committed ratchet may not raise any allowance (ledger
 *     conserved mass) or drop any tombstone relative to the base ref's ratchet (`scripts/lib/ratchet-base-compare.ts`).
 *
 * Exemption: a regex / word list tagged `// @syntactic-regex: <rfc|wire-grammar|canary|redaction|lexer>` (same
 * line or the contiguous comment block directly above) is exempt ONLY inside `SYNTACTIC_ALLOWLIST_FILES` (exact codec,
 * redaction, lexer, and grammar-only files; no directory waivers). The tag is ignored (and reported in the reason) anywhere else.
 *
 * Usage:
 *   node scripts/check-no-semantic-regex.ts [--root <repo>] [--json]
 *   node scripts/check-no-semantic-regex.ts --update-baseline [--force-init]
 *     `--update-baseline` rewrites the ratchet with the current counts, refusing any increase or new file
 *     unless `--force-init` (initial bootstrap only). Tombstones are preserved.
 *
 * Exit codes: 0 = PASS, 1 = violations / refused update, 2 = usage/IO error.
 */
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { listRepoTree, readRepoTreeFile } from './lib/fast-test-repo-snapshot.mts'
import { comparePooledRuleCounts, loadLiveShimPooling, loadRepoMoveLedger, pooledGroupLabel } from './lib/path-aliases.ts'
import type { PathMoveLedger } from './lib/path-aliases.ts'
import { enforceBaseRatchet, raisedCountTables } from './lib/ratchet-base-compare.ts'

export type SemanticRuleId = 'NO-SEMANTIC-REGEX' | 'NO-SEMANTIC-WORDLIST-MATCHER'
export type SemanticInvariantId = SemanticRuleId | 'MONOTONIC-RATCHET' | 'TOMBSTONE'

/** Locked semantic lexicon. Extending it is allowed; shrinking it needs a reviewed Contract-change. */
export const SEMANTIC_LEXICON: readonly string[] = Object.freeze([
  'admin', 'owner', 'superuser', 'staff', 'member', 'guest', 'role', 'tenant', 'workspace', 'organization',
  'authorize', 'forbidden', 'unauthorized', 'permission', 'policy', 'ability', 'guard', 'billing', 'wallet',
  'invoice', 'payout', 'subscription', 'callback', 'locale', 'consent', 'session', 'cookie',
])

/** Incidental English words that merely contain a stem (`remember` ⊃ `member`). Removed before stem search. */
const INCIDENTAL_WORDS: readonly string[] = Object.freeze([
  'remember', 'availability', 'probability', 'reliability', 'durability', 'readability', 'stability',
  'suitability', 'usability', 'variability', 'scalability', 'portability', 'observability', 'guardian', 'parole',
])

export const SYNTACTIC_TAG_KINDS: ReadonlySet<string> = new Set(['rfc', 'wire-grammar', 'canary', 'redaction', 'lexer'])

/**
 * Exact `src/server`-relative files where a `@syntactic-regex` tag is honoured. Files only — never a directory
 * prefix: a blanket directory waiver would exempt every future semantic regex added beneath it.
 */
export const SYNTACTIC_ALLOWLIST_FILES: ReadonlySet<string> = new Set([
  'redact.ts',
  'boundary/egress/sanitizer.ts',
  'safe-regex.ts',
  'discovery/audit/guard-body-liveness.ts',
  // Wave BL-4: tracked wire-token sets (RFC 6749 / OIDC `error` codes; non-credential shaping header names).
  'core/http/auth-custody-facts.ts',
  'core/http/credential-headers.ts',
  // DJ-BL5-S1: exact structured auth-denial wire codes (`UNAUTHORIZED`, `PERMISSION_DENIED`), whole-string lookup only.
  'core/http/auth-denial-codes.ts',
])

export const MIN_REGEX_STEMS = 2
export const MIN_WORDLIST_STRINGS = 4
export const MIN_WORDLIST_STEMS = 3
const MAX_CONST_RESOLVE_DEPTH = 4
const TAG_RE = /@syntactic-regex:\s*([a-z-]+)/

export interface Tombstone {
  readonly identifier: string
  readonly reason: string
}

export interface SemanticRatchet {
  readonly version: 1
  readonly description?: string
  readonly tombstones: readonly Tombstone[]
  /** `src/server`-relative POSIX path -> per-rule violation count (only non-zero rules / files listed). */
  readonly files: Readonly<Record<string, Readonly<Partial<Record<SemanticRuleId, number>>>>>
}

export interface SemanticViolation {
  readonly invariant: SemanticInvariantId
  /** `src/server`-relative POSIX path. */
  readonly file: string
  readonly line: number
  readonly stems: readonly string[]
  readonly reason: string
}

export interface SemanticCheckReport {
  readonly ok: boolean
  readonly root: string
  readonly filesScanned: number
  /** Every rule-1/rule-2 hit (ratcheted ones included). */
  readonly hits: readonly SemanticViolation[]
  /** Failing violations: ratchet overruns, new-file hits, tombstones. */
  readonly violations: readonly SemanticViolation[]
  readonly counts: Readonly<Record<string, Partial<Record<SemanticRuleId, number>>>>
  /** Files whose current count is below the baseline (ratchet can be lowered). */
  readonly lowerable: readonly string[]
  readonly durationMs: number
}

// ---------------------------------------------------------------------------------------------------------------
// Stem extraction
// ---------------------------------------------------------------------------------------------------------------

/** `\xHH` / `\uHHHH` / `\u{H..}` escapes decoded to the letters they spell (an escape never splits a word). */
function decodeCharEscapes(source: string): string {
  return source.replace(/\\(?:x([0-9A-Fa-f]{2})|u\{([0-9A-Fa-f]{1,6})\}|u([0-9A-Fa-f]{4}))/g, (m, x?: string, ub?: string, u?: string) => {
    const code = Number.parseInt(x ?? ub ?? u ?? '', 16)
    return Number.isFinite(code) && code <= 0x10ffff ? String.fromCodePoint(code) : m
  })
}

/**
 * Normalizes regex source so syntax cannot split a word: `\x` / `\u` escapes decode (`forbidd\x65n` -> `forbidden`),
 * group openers / closers vanish (`adm(?:in)` -> `admin`), a single-letter class collapses (`[e]`, `[Aa]` -> the
 * letter), and escapes (`\b`, `\s`, `\w`, ...) become separators. Deferred: multi-letter classes (`[sz]`) stay word
 * breaks until their two pre-existing hits (one in a hard-fenced kernel file) are deleted; the ratchet cannot rise.
 */
function normalizeRegexSource(source: string): string {
  return decodeCharEscapes(source)
    .replace(/\\[bBdDsSwWnrtfv]/g, ' ')
    .replace(/\[([A-Za-z]+)\]/g, (m, letters: string) => (new Set(letters.toLowerCase()).size === 1 ? letters[0]! : m))
    .replace(/\(\?(?:[:=!]|<[=!]|<[A-Za-z_]\w*>)?/g, '')
    .replace(/[()]/g, '')
    .replace(/\\(.)/g, '$1')
}

/** Distinct lexicon stems carried by free text (camelCase / snake / kebab split, case-insensitive substring per word). */
export function semanticStems(text: string): string[] {
  const found = new Set<string>()
  const words = text.replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z]+/)
  for (let word of words) {
    if (word.length < 4) continue
    for (const incidental of INCIDENTAL_WORDS) if (word.includes(incidental)) word = word.split(incidental).join(' ')
    for (const stem of SEMANTIC_LEXICON) if (word.includes(stem)) found.add(stem)
  }
  return [...found].sort()
}

export const regexSemanticStems = (source: string): string[] => semanticStems(normalizeRegexSource(source))

// ---------------------------------------------------------------------------------------------------------------
// AST scan
// ---------------------------------------------------------------------------------------------------------------

export function isSyntacticAllowlisted(rel: string): boolean {
  return SYNTACTIC_ALLOWLIST_FILES.has(rel)
}

function syntacticTagOf(lines: readonly string[], line0: number): string | null {
  const same = TAG_RE.exec(lines[line0] ?? '')
  if (same) return same[1]!
  for (let k = line0 - 1; k >= 0 && k >= line0 - 6; k -= 1) {
    const t = (lines[k] ?? '').trim()
    if (!/^(?:\/\/|\/\*|\*)/.test(t)) break
    const m = TAG_RE.exec(t)
    if (m) return m[1]!
  }
  return null
}

const unwrapParens = (expr: ts.Expression): ts.Expression => {
  let e = expr
  while (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e) || ts.isSatisfiesExpression(e)) {
    e = e.expression
  }
  return e
}

/** `RegExp`, `globalThis.RegExp` (any parens / casts), or a same-file `const` alias of either (bounded depth). */
function isRegExpCallee(expr: ts.Expression, consts: ReadonlyMap<string, ts.Expression>, depth = 0): boolean {
  const e = unwrapParens(expr)
  if (ts.isIdentifier(e)) {
    if (e.text === 'RegExp') return true
    const init = consts.get(e.text)
    return init !== undefined && depth < MAX_CONST_RESOLVE_DEPTH && isRegExpCallee(init, consts, depth + 1)
  }
  return ts.isPropertyAccessExpression(e) && e.name.text === 'RegExp' && ts.isIdentifier(unwrapParens(e.expression))
}

function stringLikeText(node: ts.Node): string | null {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text
  return null
}

/** Collects every string fragment reachable from `node`, following same-file `const` initializers (bounded). */
function collectPatternText(node: ts.Node, consts: ReadonlyMap<string, ts.Expression>, depth: number, out: string[]): void {
  const s = stringLikeText(node)
  if (s !== null) { out.push(s); return }
  if (ts.isRegularExpressionLiteral(node)) { out.push(node.text); return }
  if (ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) { out.push(node.text); return }
  if (ts.isIdentifier(node)) {
    const init = consts.get(node.text)
    if (init && depth < MAX_CONST_RESOLVE_DEPTH) collectPatternText(init, consts, depth + 1, out)
    return
  }
  if (ts.isPropertyAccessExpression(node)) {
    // `X.source` / `X.flags` on a resolvable const: follow the receiver only.
    collectPatternText(node.expression, consts, depth, out)
    return
  }
  ts.forEachChild(node, child => collectPatternText(child, consts, depth, out))
}

function collectConsts(sf: ts.SourceFile): Map<string, ts.Expression> {
  const consts = new Map<string, ts.Expression>()
  const visit = (node: ts.Node): void => {
    if (ts.isVariableDeclarationList(node) && (node.flags & ts.NodeFlags.Const) !== 0) {
      for (const decl of node.declarations) {
        if (ts.isIdentifier(decl.name) && decl.initializer && !consts.has(decl.name.text)) consts.set(decl.name.text, decl.initializer)
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return consts
}

/** Non-identifier delimiter of a split word list (`'a/b/c'.split('/')`, `'a b'.split(' ')`): any delimiter is honoured. */
const NON_IDENT_CHUNK_RE = /[^A-Za-z0-9_$]+/
/** `UPPER_SNAKE` property name of a keyed code table (`{ UNAUTHORIZED: 1, PERMISSION_DENIED: 2 }`). */
const UPPER_SNAKE_KEY_RE = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/

function propertyKeyText(name: ts.PropertyName): string | null {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) return name.text
  if (ts.isComputedPropertyName(name)) return stringLikeText(name.expression)
  return null
}

/** Words of a string-literal word list (array elements, `UPPER_SNAKE` object-table keys, or a split string receiver). */
function wordlistStrings(node: ts.Node): string[] | null {
  if (ts.isArrayLiteralExpression(node)) {
    const strings: string[] = []
    for (const el of node.elements) {
      // `new Map([['admin', 1], ...])` entries: the key string counts as a word.
      const s = stringLikeText(ts.isArrayLiteralExpression(el) && el.elements.length > 0 ? el.elements[0]! : el)
      if (s !== null) strings.push(s)
    }
    return strings.length >= MIN_WORDLIST_STRINGS ? strings : null
  }
  if (ts.isObjectLiteralExpression(node)) {
    // A keyed table (`Object.freeze({ UNAUTHORIZED: 'x', FORBIDDEN: 'y', ... })`) is a word list over its keys.
    const keys: string[] = []
    for (const prop of node.properties) {
      if (!ts.isPropertyAssignment(prop) && !ts.isShorthandPropertyAssignment(prop)) continue
      const key = propertyKeyText(prop.name)
      if (key !== null && UPPER_SNAKE_KEY_RE.test(key)) keys.push(key)
    }
    return keys.length >= MIN_WORDLIST_STRINGS ? keys : null
  }
  if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === 'split') {
    const s = stringLikeText(node.expression.expression)
    if (s === null) return null
    const parts = s.split(NON_IDENT_CHUNK_RE).filter(Boolean)
    return parts.length >= MIN_WORDLIST_STRINGS ? parts : null
  }
  return null
}

/** Regex-source text: an alternation with no raw whitespace (`'admin|owner'`), never prose. */
const isRegexSourceText = (text: string): boolean => text.includes('|') && !/\s/.test(text)

/** Pattern text of an exported string-like `const` (literal / template / `+` concat), else `null`. */
function exportedSourceText(
  node: ts.VariableStatement,
  decl: ts.VariableDeclaration,
  consts: ReadonlyMap<string, ts.Expression>,
): string | null {
  const exported = node.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword) === true
  if (!exported || (node.declarationList.flags & ts.NodeFlags.Const) === 0 || !decl.initializer) return null
  const init = unwrapParens(decl.initializer)
  const stringLike = ts.isStringLiteral(init) || ts.isNoSubstitutionTemplateLiteral(init) || ts.isTemplateExpression(init)
  if (!stringLike && !ts.isBinaryExpression(init)) return null
  const parts: string[] = []
  collectPatternText(init, consts, 0, parts)
  const text = parts.join('')
  return isRegexSourceText(text) ? text : null
}

export interface ScanOptions {
  /** `src/server`-relative path used for allowlisting and reporting. */
  readonly rel: string
  readonly tombstones?: readonly Tombstone[]
}

/** Rule-1/rule-2 hits and tombstone violations for one source file. */
export function scanSemanticSource(source: string, opts: ScanOptions): { hits: SemanticViolation[]; tombstones: SemanticViolation[] } {
  const { rel } = opts
  // No parent links needed (`getStart(sf)` is parent-free): ~40% faster parse keeps the gate under 1.5s.
  const sf = ts.createSourceFile(rel, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)
  const lines = source.split('\n')
  const allowlisted = isSyntacticAllowlisted(rel)
  // Per-node tombstone lookups only for files whose raw text mentions a retired identifier at all.
  const tombstoneIds = new Map((opts.tombstones ?? []).filter(t => source.includes(t.identifier)).map(t => [t.identifier, t.reason]))
  let consts: Map<string, ts.Expression> | null = null
  const hits: SemanticViolation[] = []
  const tombstones: SemanticViolation[] = []

  const lineOf = (node: ts.Node): number => sf.getLineAndCharacterOfPosition(node.getStart(sf)).line
  const report = (invariant: SemanticRuleId, node: ts.Node, stems: string[], what: string): void => {
    const line0 = lineOf(node)
    const tag = syntacticTagOf(lines, line0)
    if (tag !== null && SYNTACTIC_TAG_KINDS.has(tag) && allowlisted) return
    const tagNote = tag === null
      ? ''
      : !SYNTACTIC_TAG_KINDS.has(tag)
        ? ` (tag '@syntactic-regex: ${tag}' is not a recognised kind)`
        : ' (@syntactic-regex tags are honoured only in allowlisted codec / redaction / lexer files)'
    hits.push({
      invariant,
      file: rel,
      line: line0 + 1,
      stems,
      reason: `${what} matches semantic vocabulary [${stems.join(', ')}]; derive authorization semantics from structure, not names${tagNote}`,
    })
  }

  const visit = (node: ts.Node): void => {
    if (ts.isRegularExpressionLiteral(node)) {
      const body = node.text.slice(1, node.text.lastIndexOf('/'))
      const stems = regexSemanticStems(body)
      if (stems.length >= MIN_REGEX_STEMS) report('NO-SEMANTIC-REGEX', node, stems, 'regex literal')
    } else if ((ts.isNewExpression(node) || ts.isCallExpression(node)) && isRegExpCallee(node.expression, (consts ??= collectConsts(sf)))) {
      const arg = node.arguments?.[0]
      if (arg) {
        const parts: string[] = []
        collectPatternText(arg, consts, 0, parts)
        const stems = regexSemanticStems(parts.join(' '))
        if (stems.length >= MIN_REGEX_STEMS) report('NO-SEMANTIC-REGEX', node, stems, 'RegExp(...) construction')
      }
    } else if (ts.isVariableStatement(node)) {
      // An exported regex-source string (`export const X = 'admin|owner'`) launders a pattern across files.
      for (const decl of node.declarationList.declarations) {
        const text = exportedSourceText(node, decl, (consts ??= collectConsts(sf)))
        const stems = text === null ? [] : regexSemanticStems(text)
        if (stems.length >= MIN_REGEX_STEMS) report('NO-SEMANTIC-REGEX', decl, stems, 'exported regex-source string')
      }
    } else {
      const words = wordlistStrings(node)
      if (words !== null) {
        const stems = semanticStems(words.join(' '))
        if (stems.length >= MIN_WORDLIST_STEMS) report('NO-SEMANTIC-WORDLIST-MATCHER', node, stems, `string word list (${words.length} entries)`)
      }
    }
    if (tombstoneIds.size > 0) {
      const text = ts.isIdentifier(node) || ts.isPrivateIdentifier(node) ? node.text : stringLikeText(node)
      const reason = text === null ? undefined : tombstoneIds.get(text.replace(/^#/, ''))
      if (reason !== undefined) {
        tombstones.push({
          invariant: 'TOMBSTONE',
          file: rel,
          line: lineOf(node) + 1,
          stems: [],
          reason: `retired identifier '${text}' must not be reintroduced: ${reason}`,
        })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return { hits, tombstones }
}

// ---------------------------------------------------------------------------------------------------------------
// Tree walk + ratchet
// ---------------------------------------------------------------------------------------------------------------

/** Thrown when the `src/server` walk cannot read a subtree; `main` maps it to exit 2. */
class IncompleteScanError extends Error {
  constructor(detail: string) {
    super(`incomplete scan: unreadable subtree src/server/${detail}`)
    this.name = 'IncompleteScanError'
  }
}

const SKIP_FILE_RE = /(?:\.test|\.spec)\.[^./\\]+$|\.d\.ts$/i

function collectTsFiles(dirPath: string, relPrefix: string, out: string[]): void {
  let entries
  try {
    entries = [...listRepoTree(dirPath)]
  } catch (err) {
    // Fail closed: an unreadable subtree is an incomplete scan, never a silent pass.
    throw new IncompleteScanError(`${relPrefix || './'}: ${err instanceof Error ? err.message : String(err)}`)
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  for (const entry of entries) {
    const rel = `${relPrefix}${entry.name}`
    if (entry.kind === 'directory') {
      if (entry.name === 'node_modules') continue
      collectTsFiles(join(dirPath, entry.name), `${rel}/`, out)
    } else if (entry.kind === 'file' && entry.name.endsWith('.ts') && !SKIP_FILE_RE.test(entry.name)) {
      out.push(rel)
    }
  }
}

export const DEFAULT_BASELINE_REL = 'scripts/semantic-regex-ratchet.json'
export const EMPTY_RATCHET: SemanticRatchet = Object.freeze({ version: 1, tombstones: [], files: {} })

function parseRatchet(text: string, label: string): SemanticRatchet {
  const parsed = JSON.parse(text) as Partial<SemanticRatchet>
  if (parsed.version !== 1 || typeof parsed.files !== 'object' || parsed.files === null) {
    throw new Error(`malformed semantic regex ratchet: ${label}`)
  }
  return { version: 1, description: parsed.description, tombstones: decodeTombstones(parsed.tombstones, label), files: parsed.files }
}

function decodeTombstones(raw: unknown, label: string): Tombstone[] {
  if (!Array.isArray(raw)) throw new Error(`malformed semantic regex ratchet: ${label}: 'tombstones' must be an array`)
  return raw.map((entry: unknown, i): Tombstone => {
    if (typeof entry !== 'object' || entry === null) {
      throw new Error(`malformed semantic regex ratchet: ${label}: tombstones[${i}] must be an object`)
    }
    const { identifier, reason } = entry as Record<string, unknown>
    if (typeof identifier !== 'string' || identifier.length === 0 || typeof reason !== 'string') {
      throw new Error(`malformed semantic regex ratchet: ${label}: tombstones[${i}] needs string 'identifier' and 'reason'`)
    }
    return { identifier, reason }
  })
}

export function loadRatchet(path: string): SemanticRatchet | null {
  return existsSync(path) ? parseRatchet(readFileSync(path, 'utf8'), path) : null
}

/** Per-rule count tables keyed by repo-relative path (ledger-resolvable) for the base-relative comparison. */
function ratchetCountTable(ratchet: SemanticRatchet): Record<string, Record<string, number>> {
  return Object.fromEntries(RULES.map(rule => [
    rule,
    Object.fromEntries(
      Object.entries(ratchet.files).flatMap(([rel, perRule]) => (perRule[rule] ? [[`src/server/${rel}`, perRule[rule]]] : [])),
    ),
  ]))
}

/** Allowances raised (and absolute tombstones dropped) by the branch's ratchet relative to the base ref's ratchet. */
function raisedAboveBase(base: SemanticRatchet, candidate: SemanticRatchet, ledger: PathMoveLedger): string[] {
  const kept = new Set(candidate.tombstones.map(t => t.identifier))
  return [
    ...base.tombstones.filter(t => !kept.has(t.identifier)).map(t => `tombstone '${t.identifier}' removed (tombstones are absolute)`),
    ...raisedCountTables(ratchetCountTable(base), ratchetCountTable(candidate), ledger),
  ]
}

const RULES: readonly SemanticRuleId[] = ['NO-SEMANTIC-REGEX', 'NO-SEMANTIC-WORDLIST-MATCHER']

export function runSemanticRegexCheck(root: string, ratchet: SemanticRatchet): SemanticCheckReport {
  const started = Date.now()
  const serverDir = join(resolve(root), 'src', 'server')
  const files: string[] = []
  collectTsFiles(serverDir, '', files)
  const hits: SemanticViolation[] = []
  const violations: SemanticViolation[] = []
  const counts: Record<string, Partial<Record<SemanticRuleId, number>>> = {}
  for (const rel of files) {
    const source = readRepoTreeFile(join(serverDir, rel))
    const res = scanSemanticSource(source, { rel, tombstones: ratchet.tombstones })
    violations.push(...res.tombstones)
    if (res.hits.length === 0) continue
    hits.push(...res.hits)
    const perRule: Partial<Record<SemanticRuleId, number>> = {}
    for (const hit of res.hits) perRule[hit.invariant as SemanticRuleId] = (perRule[hit.invariant as SemanticRuleId] ?? 0) + 1
    counts[rel] = perRule
  }
  // Conserved mass: a validated live-shim split (`liveShimUntil`) is one pooled group; every other file is per-file.
  const toServerRel = (p: string) => (p.startsWith('src/server/') ? p.slice('src/server/'.length) : null)
  const pooling = loadLiveShimPooling(resolve(root), loadRepoMoveLedger(resolve(root)), toServerRel)
  const deltas = comparePooledRuleCounts(counts, ratchet.files, RULES, pooling)
  for (const d of deltas.filter(x => x.current > x.baseline)) {
    const fileHits = hits.filter(h => d.files.includes(h.file) && h.invariant === d.rule)
    const header = d.files.every(f => ratchet.files[f] === undefined)
      ? `new file ${d.key} has ${d.current} ${d.rule} violation(s); files absent from the ratchet must have 0`
      : `${pooledGroupLabel(d)} ${d.rule} count rose ${d.baseline} -> ${d.current}; the ratchet only moves down`
    const at = { file: fileHits[0]?.file ?? d.key, line: fileHits[0]?.line ?? 1 }
    violations.push({ invariant: 'MONOTONIC-RATCHET', ...at, stems: [], reason: header })
    violations.push(...fileHits)
  }
  const lowerable = [...new Set(deltas.filter(d => d.current < d.baseline).map(pooledGroupLabel))]
  return {
    ok: violations.length === 0,
    root: resolve(root),
    filesScanned: files.length,
    hits,
    violations,
    counts,
    lowerable: lowerable.sort(),
    durationMs: Date.now() - started,
  }
}

/**
 * Next ratchet from the current counts. Without `forceInit`, any count above the baseline (or a new file with hits)
 * is refused and listed in `refused`; decreases and deletions always apply.
 */
export function nextRatchet(prev: SemanticRatchet, counts: SemanticCheckReport['counts'], forceInit: boolean): { ratchet: SemanticRatchet; refused: string[] } {
  const refused: string[] = []
  const files: Record<string, Partial<Record<SemanticRuleId, number>>> = {}
  for (const rel of Object.keys(counts).sort()) {
    const base = prev.files[rel]
    const entry: Partial<Record<SemanticRuleId, number>> = {}
    for (const rule of RULES) {
      const cur = counts[rel]![rule] ?? 0
      const allowed = base?.[rule] ?? 0
      if (cur > allowed && !forceInit) {
        refused.push(`${rel} ${rule} ${allowed} -> ${cur}`)
        if (allowed > 0) entry[rule] = allowed
        continue
      }
      if (cur > 0) entry[rule] = cur
    }
    if (Object.keys(entry).length > 0) files[rel] = entry
  }
  return {
    ratchet: {
      version: 1,
      description: prev.description ?? 'Generated by scripts/check-no-semantic-regex.ts --update-baseline. Counts only move down.',
      tombstones: prev.tombstones,
      files,
    },
    refused,
  }
}

/** Stable JSON with one line per file entry (small, reviewable diffs when the ratchet moves down). */
export function serializeRatchet(ratchet: SemanticRatchet): string {
  const head = JSON.stringify({ version: ratchet.version, description: ratchet.description, tombstones: ratchet.tombstones }, null, 2)
  const entries = Object.keys(ratchet.files).sort().map(rel => `    ${JSON.stringify(rel)}: ${JSON.stringify(ratchet.files[rel]).replace(/,"/g, ', "').replace(/":/g, '": ')}`)
  const files = entries.length === 0 ? '{}' : `{\n${entries.join(',\n')}\n  }`
  return `${head.slice(0, -2)},\n  "files": ${files}\n}\n`
}

// ---------------------------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------------------------

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  const args = [...argv]
  if (args.includes('-h') || args.includes('--help')) {
    console.log('usage: node scripts/check-no-semantic-regex.ts [--root <repo>] [--json] [--update-baseline [--force-init]]')
    return 0
  }
  const valueOf = (flag: string): string | undefined => {
    const i = args.indexOf(flag)
    return i >= 0 ? args[i + 1] : undefined
  }
  const root = resolve(valueOf('--root') ?? process.cwd())
  const baselinePath = resolve(root, DEFAULT_BASELINE_REL)
  const json = args.includes('--json')
  const update = args.includes('--update-baseline')
  const forceInit = args.includes('--force-init')
  if (!existsSync(join(root, 'src', 'server')) || !statSync(join(root, 'src', 'server')).isDirectory()) {
    console.error(`check-no-semantic-regex: src/server not found under ${root}`)
    return 2
  }
  let ratchet: SemanticRatchet | null
  try {
    ratchet = loadRatchet(baselinePath)
  } catch (err) {
    console.error(`check-no-semantic-regex: ${err instanceof Error ? err.message : String(err)}`)
    return 2
  }
  if (!update) {
    let ledger: PathMoveLedger
    try {
      ledger = loadRepoMoveLedger(root)
    } catch (err) {
      console.error(`check-no-semantic-regex: ${err instanceof Error ? err.message : String(err)}`)
      return 2
    }
    const gate = enforceBaseRatchet({
      root,
      baselineRel: relative(root, baselinePath),
      candidate: ratchet,
      parse: parseRatchet,
      compare: (base, candidate) => raisedAboveBase(base, candidate, ledger),
    })
    for (const m of gate.messages) console.error(`check-no-semantic-regex: ${m}`)
    if (gate.exitCode !== 0) return gate.exitCode
  }
  if (ratchet === null && !(update && forceInit)) {
    console.error(`check-no-semantic-regex: ratchet ${baselinePath} missing (bootstrap with --update-baseline --force-init)`)
    return 2
  }
  let report: SemanticCheckReport
  try {
    report = runSemanticRegexCheck(root, ratchet ?? EMPTY_RATCHET)
  } catch (err) {
    if (!(err instanceof IncompleteScanError)) throw err
    console.error(`check-no-semantic-regex: ${err.message}`)
    return 2
  }

  if (update) {
    // Validate tombstones before any write: an outstanding violation exits 1 with the baseline untouched.
    const tombstoneHits = report.violations.filter(v => v.invariant === 'TOMBSTONE')
    if (tombstoneHits.length > 0) {
      for (const v of tombstoneHits) console.error(`src/server/${v.file}:${v.line} [${v.invariant}] ${v.reason}`)
      console.error('check-no-semantic-regex: tombstone violation(s) outstanding; ratchet not written')
      return 1
    }
    const { ratchet: next, refused } = nextRatchet(ratchet ?? EMPTY_RATCHET, report.counts, forceInit)
    if (refused.length > 0) {
      for (const r of refused.slice(0, 25)) console.error(`check-no-semantic-regex: refusing to raise ${r}`)
      if (refused.length > 25) console.error(`check-no-semantic-regex: ... and ${refused.length - 25} more`)
      console.error('check-no-semantic-regex: the ratchet only moves down (--force-init is for the initial bootstrap / reviewed file moves only)')
      return 1
    }
    mkdirSync(dirname(baselinePath), { recursive: true })
    writeFileSync(baselinePath, serializeRatchet(next))
    console.log(`check-no-semantic-regex: ratchet written (${Object.keys(next.files).length} files, ${report.hits.length} hits) -> ${baselinePath}`)
    return 0
  }

  if (json) {
    console.log(JSON.stringify(report, null, 2))
  } else if (report.ok) {
    const lower = report.lowerable.length > 0 ? `; ${report.lowerable.length} file(s) below baseline — lower it with --update-baseline` : ''
    console.log(`check-no-semantic-regex: PASS (${report.filesScanned} files, ${report.hits.length} ratcheted hits, ${report.durationMs}ms${lower})`)
  } else {
    for (const v of report.violations) console.error(`src/server/${v.file}:${v.line} [${v.invariant}] ${v.reason}`)
    console.error(`check-no-semantic-regex: FAIL (${report.filesScanned} files, ${report.violations.length} violation(s), ${report.durationMs}ms)`)
  }
  return report.ok ? 0 : 1
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  process.exit(main())
}
