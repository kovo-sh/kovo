/**
 * The pure per-file scan of `scripts/check-no-semantic-regex.ts` (locked lexicon, stem search, regex / word-list
 * detection, tombstones; see that check for the rule catalogue). `@syntactic-regex` tags follow the shared grammar of
 * `./syntactic-tag.mts` (real comments only, `<kind> <citation>`); word lists of an AST-verified closed enum
 * (`./bl-vocabulary-source.mts`) are exempt. Split out so the per-file findings cache
 * (`static-check-file-cache.mts`) pins exactly this code closure: a scan result depends only on the file's
 * `src/server`-relative path, its text and the tombstones that text mentions.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'
import { closedEnumContainers, type ClosedEnumFact } from './bl-vocabulary-source.mts'
import { collectSyntacticTags, SYNTACTIC_TAG_KINDS, type SyntacticTag } from './syntactic-tag.mts'

export { SYNTACTIC_TAG_KINDS }

/** The findings-cache rule module of `scanSemanticSource` (`perFileFindingsCache(..)` pins this closure). */
export const SEMANTIC_REGEX_SCAN_MODULE_URL = import.meta.url

export type SemanticRuleId = 'NO-SEMANTIC-REGEX' | 'NO-SEMANTIC-WORDLIST-MATCHER'
export type SemanticInvariantId = SemanticRuleId | 'MONOTONIC-RATCHET' | 'TOMBSTONE'

/** Locked semantic lexicon. Extending it is allowed; shrinking it needs a reviewed Contract-change. */
export const SEMANTIC_LEXICON: readonly string[] = Object.freeze([
  'admin',
  'owner',
  'superuser',
  'staff',
  'member',
  'guest',
  'role',
  'tenant',
  'workspace',
  'organization',
  'authorize',
  'forbidden',
  'unauthorized',
  'permission',
  'policy',
  'ability',
  'guard',
  'billing',
  'wallet',
  'invoice',
  'payout',
  'subscription',
  'callback',
  'locale',
  'consent',
  'session',
  'cookie',
])

/** Incidental English words that merely contain a stem (`remember` ⊃ `member`). Removed before stem search. */
const INCIDENTAL_WORDS: readonly string[] = Object.freeze([
  'remember',
  'availability',
  'probability',
  'reliability',
  'durability',
  'readability',
  'stability',
  'suitability',
  'usability',
  'variability',
  'scalability',
  'portability',
  'observability',
  'guardian',
  'parole',
])

/**
 * Exact `src/server`-relative files where a `@syntactic-regex` tag is honoured. Files only — never a directory
 * prefix: a blanket directory waiver would exempt every future semantic regex added beneath it.
 */
export const SYNTACTIC_ALLOWLIST_FILES: ReadonlySet<string> = new Set([
  'redact.ts',
  'boundary/egress/sanitizer.ts',
  'safe-regex.ts',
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

/** 0-based marker line -> parsed tag, for every `@syntactic-regex` marker in a real comment of `sf`. */
function syntacticTagLines(sf: ts.SourceFile): Map<number, SyntacticTag> {
  return new Map(collectSyntacticTags(sf).map(t => [t.line - 1, t.tag]))
}

export interface Tombstone {
  readonly identifier: string
  readonly reason: string
}

export interface SemanticViolation {
  readonly invariant: SemanticInvariantId
  /** `src/server`-relative POSIX path. */
  readonly file: string
  readonly line: number
  readonly stems: readonly string[]
  readonly reason: string
}

// ---------------------------------------------------------------------------------------------------------------
// Stem extraction
// ---------------------------------------------------------------------------------------------------------------

/** `\xHH` / `\uHHHH` / `\u{H..}` escapes decoded to the letters they spell (an escape never splits a word). */
function decodeCharEscapes(source: string): string {
  return source.replace(
    /\\(?:x([0-9A-Fa-f]{2})|u\{([0-9A-Fa-f]{1,6})\}|u([0-9A-Fa-f]{4}))/g,
    (m, x?: string, ub?: string, u?: string) => {
      const code = Number.parseInt(x ?? ub ?? u ?? '', 16)
      return Number.isFinite(code) && code <= 0x10ffff ? String.fromCodePoint(code) : m
    },
  )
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
    .replace(/\[([A-Za-z]+)\]/g, (m, letters: string) =>
      new Set(letters.toLowerCase()).size === 1 ? letters[0]! : m,
    )
    .replace(/\(\?(?:[:=!]|<[=!]|<[A-Za-z_]\w*>)?/g, '')
    .replace(/[()]/g, '')
    .replace(/\\(.)/g, '$1')
}

/** Distinct lexicon stems carried by free text (camelCase / snake / kebab split, case-insensitive substring per word). */
export function semanticStems(text: string): string[] {
  const found = new Set<string>()
  const words = text
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z]+/)
  for (let word of words) {
    if (word.length < 4) continue
    for (const incidental of INCIDENTAL_WORDS)
      if (word.includes(incidental)) word = word.split(incidental).join(' ')
    for (const stem of SEMANTIC_LEXICON) if (word.includes(stem)) found.add(stem)
  }
  return [...found].sort()
}

export const regexSemanticStems = (source: string): string[] =>
  semanticStems(normalizeRegexSource(source))

// ---------------------------------------------------------------------------------------------------------------
// AST scan
// ---------------------------------------------------------------------------------------------------------------

export function isSyntacticAllowlisted(rel: string): boolean {
  return SYNTACTIC_ALLOWLIST_FILES.has(rel)
}

/**
 * The `@syntactic-regex` tag (shared grammar, real comments only) on 0-based `line0` or in the contiguous comment
 * block directly above it (up to 6 lines), else null.
 */
function syntacticTagOf(
  lines: readonly string[],
  tagsByLine: ReadonlyMap<number, SyntacticTag>,
  line0: number,
): SyntacticTag | null {
  const same = tagsByLine.get(line0)
  if (same) return same
  for (let k = line0 - 1; k >= 0 && k >= line0 - 6; k -= 1) {
    const t = (lines[k] ?? '').trim()
    if (!/^(?:\/\/|\/\*|\*)/.test(t)) break
    const tag = tagsByLine.get(k)
    if (tag) return tag
  }
  return null
}

/** `RegExp`, `globalThis.RegExp` (any parens / casts), or a same-file `const` alias of either (bounded depth). */
function isRegExpCallee(
  expr: ts.Expression,
  consts: ReadonlyMap<string, ts.Expression>,
  depth = 0,
): boolean {
  const e = unwrapExpression(expr)
  if (ts.isIdentifier(e)) {
    if (e.text === 'RegExp') return true
    const init = consts.get(e.text)
    return (
      init !== undefined &&
      depth < MAX_CONST_RESOLVE_DEPTH &&
      isRegExpCallee(init, consts, depth + 1)
    )
  }
  return (
    ts.isPropertyAccessExpression(e) &&
    e.name.text === 'RegExp' &&
    ts.isIdentifier(unwrapExpression(e.expression))
  )
}

function stringLikeText(node: ts.Node): string | null {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text
  return null
}

/** Collects every string fragment reachable from `node`, following same-file `const` initializers (bounded). */
function collectPatternText(
  node: ts.Node,
  consts: ReadonlyMap<string, ts.Expression>,
  depth: number,
  out: string[],
): void {
  const s = stringLikeText(node)
  if (s !== null) {
    out.push(s)
    return
  }
  if (ts.isRegularExpressionLiteral(node)) {
    out.push(node.text)
    return
  }
  if (ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) {
    out.push(node.text)
    return
  }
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
        if (ts.isIdentifier(decl.name) && decl.initializer && !consts.has(decl.name.text))
          consts.set(decl.name.text, decl.initializer)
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
  if (ts.isIdentifier(name) || ts.isStringLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name))
    return name.text
  if (ts.isComputedPropertyName(name)) return stringLikeText(name.expression)
  return null
}

/** Words of a string-literal word list (array elements, `UPPER_SNAKE` object-table keys, or a split string receiver). */
function wordlistStrings(node: ts.Node): string[] | null {
  if (ts.isArrayLiteralExpression(node)) {
    const strings: string[] = []
    for (const el of node.elements) {
      // `new Map([['admin', 1], ...])` entries: the key string counts as a word.
      const s = stringLikeText(
        ts.isArrayLiteralExpression(el) && el.elements.length > 0 ? el.elements[0]! : el,
      )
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
  if (
    ts.isCallExpression(node) &&
    ts.isPropertyAccessExpression(node.expression) &&
    node.expression.name.text === 'split'
  ) {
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
  if (!exported || (node.declarationList.flags & ts.NodeFlags.Const) === 0 || !decl.initializer)
    return null
  const init = unwrapExpression(decl.initializer)
  const stringLike =
    ts.isStringLiteral(init) ||
    ts.isNoSubstitutionTemplateLiteral(init) ||
    ts.isTemplateExpression(init)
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
export function scanSemanticSource(
  source: string,
  opts: ScanOptions,
): { hits: SemanticViolation[]; tombstones: SemanticViolation[] } {
  const { rel } = opts
  // No parent links needed (`getStart(sf)` is parent-free): ~40% faster parse keeps the gate under 1.5s.
  const sf = ts.createSourceFile(rel, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS)
  const lines = source.split('\n')
  const allowlisted = isSyntacticAllowlisted(rel)
  // Per-node tombstone lookups only for files whose raw text mentions a retired identifier at all.
  const tombstoneIds = new Map(
    (opts.tombstones ?? [])
      .filter(t => source.includes(t.identifier))
      .map(t => [t.identifier, t.reason]),
  )
  let consts: Map<string, ts.Expression> | null = null
  let tagsByLine: Map<number, SyntacticTag> | null = null
  let closedEnums: Map<ts.Node, ClosedEnumFact> | null = null
  const hits: SemanticViolation[] = []
  const tombstones: SemanticViolation[] = []

  const lineOf = (node: ts.Node): number => sf.getLineAndCharacterOfPosition(node.getStart(sf)).line
  const report = (
    invariant: SemanticRuleId,
    node: ts.Node,
    stems: string[],
    what: string,
  ): void => {
    const line0 = lineOf(node)
    const tag = syntacticTagOf(lines, (tagsByLine ??= syntacticTagLines(sf)), line0)
    if (tag?.kind === 'valid' && allowlisted) return
    const tagNote =
      tag === null
        ? ''
        : tag.kind === 'rejected'
          ? ` (tag '@syntactic-regex: ${tag.raw}' rejected: ${tag.rejection}; grammar is` +
            ` '<${SYNTACTIC_TAG_KINDS.join('|')}> <citation> [— reason]')`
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
    } else if (
      (ts.isNewExpression(node) || ts.isCallExpression(node)) &&
      isRegExpCallee(node.expression, (consts ??= collectConsts(sf)))
    ) {
      const arg = node.arguments?.[0]
      if (arg) {
        const parts: string[] = []
        collectPatternText(arg, consts, 0, parts)
        const stems = regexSemanticStems(parts.join(' '))
        if (stems.length >= MIN_REGEX_STEMS)
          report('NO-SEMANTIC-REGEX', node, stems, 'RegExp(...) construction')
      }
    } else if (ts.isVariableStatement(node)) {
      // An exported regex-source string (`export const X = 'admin|owner'`) launders a pattern across files.
      for (const decl of node.declarationList.declarations) {
        const text = exportedSourceText(node, decl, (consts ??= collectConsts(sf)))
        const stems = text === null ? [] : regexSemanticStems(text)
        if (stems.length >= MIN_REGEX_STEMS)
          report('NO-SEMANTIC-REGEX', decl, stems, 'exported regex-source string')
      }
    } else {
      const words = wordlistStrings(node)
      if (words !== null) {
        const stems = semanticStems(words.join(' '))
        // An AST-verified closed enum (same-file literal-union pin, exact membership only) is a discriminant set.
        if (
          stems.length >= MIN_WORDLIST_STEMS &&
          !(closedEnums ??= closedEnumContainers(sf)).has(node)
        )
          report(
            'NO-SEMANTIC-WORDLIST-MATCHER',
            node,
            stems,
            `string word list (${words.length} entries)`,
          )
      }
    }
    if (tombstoneIds.size > 0) {
      const text =
        ts.isIdentifier(node) || ts.isPrivateIdentifier(node) ? node.text : stringLikeText(node)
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
