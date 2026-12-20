#!/usr/bin/env node
/**
 * C79-W0D2-IDENTITY-PRIMITIVE-RATCHET: shrink-only kernel identity-primitive ratchet (syntax-only, one parse per file).
 *
 * Scans every file listed in `scripts/kernel-manifest.json` for two failure classes that circumvent the ONE identity
 * primitive table in `src/server/core/ports/kernel-host-ports.ts`:
 *   - `anonLabelTable`: an ad-hoc unauthenticated-label table: an array literal (incl. `new Set([...])` arguments) with a
 *     string element that is an unauthenticated persona alias, or a regex literal whose alphabetic tokens include one.
 *   - `anonLabelCompare`: an ad-hoc unauthenticated-label test: `x === '<alias>'` (any (in)equality operator) or
 *     `case '<alias>':`. Route through `isUnauthenticatedPersonaId` / `canonicalPersonaId` instead.
 *   - `tolerantIdentity`: a fail-open identity comparison on an `actor` / `handle` / `tenantId` / `ownerId` read (or a
 *     camel-suffixed `...Actor` / `...Handle` / `...TenantId` / `...OwnerId`):
 *       * a guarded inequality `a && b && a !== b` (a truthiness / non-blank conjunct of a compared operand in the same
 *         `&&` chain), or its De Morgan twin `!a || !b || a === b`: a blank side silently reads as "same principal";
 *       * an empty-string fallthrough `(a ?? '') === b` / `(a || '') !== (b || '')`: two blanks compare equal.
 * The alias vocabulary is read from the primitive file's AST at run time (never duplicated here), minus labels that are
 * also `TypedOutcome` kind tags in `typed-outcome.ts` (a denial outcome, not a persona); an unreadable table fails
 * closed (exit 2). Per-file counts are pinned in the shrink-only `scripts/kernel-identity-primitives-baseline.json`
 * (`pins.<kind>.<file>`): a file above its pin (or unpinned with sites) fails; a pin above the current count is stale
 * and fails until pruned with `--write-baseline`, which only ever lowers pins.
 * Conserved mass: a validated `liveShimUntil` split (`scripts/path-moves.json` + `path-moves.d/`) is ONE pooled group per
 * kind (`sum(from, ...targets) <= pin(from) + pins(targets)`), so a verbatim monolith split passes with zero baseline
 * churn; +1 site anywhere in the group, or any site in a file outside every group, still fails. `--write-baseline`
 * re-keys a non-grown group onto its members' current counts (never raising the group total).
 *
 * QA-4C9322568-FLUSH1-DUP-QUERY-KEYS: a zero-tolerance `firstWinsQueryRead` ban rides the same scan: `.get(...)` on a
 * `URLSearchParams` receiver (`new URLSearchParams(..)`, `<x>.searchParams`, or a local / parameter bound to either or
 * annotated `URLSearchParams`) silently folds a repeated query key to its FIRST value, while WHATWG/Rack/Express servers
 * read the LAST one; credit-side identity binds through the one `DecodedParamPlane` (`sameQueryReading` /
 * `sameBodyReading` in `tenancy-visibility.ts`). Legacy non-credit sites are exact-pinned in
 * {@link FIRST_WINS_QUERY_READ_LEGACY} (growth fails; a pin above the count of an existing file is stale and fails).
 * QA-A306F7B55: a `lossyQueryMap` ban rides it too: a `for..of` over `URLSearchParams` pairs storing into a case-folded
 * key it never tests first (`out[k.toLowerCase()] = v`, `m.set(lk, v)`: a case / whitespace variant duplicate wins
 * last). Pins: {@link LOSSY_QUERY_MAP_LEGACY}. Sorted query pairs are banned by ONE guard: rule 10 `sorted-query-pairs`
 * of `scripts/check-lossless-binding-firewall.ts` (never re-detected here).
 * QA-61AB3307A: a `localQueryParser` ban: outside the {@link QUERY_CODEC_OWNERS} no kernel file declares a retired
 * `parseQueryMap` / `canonicalQueryPairs`, folds `URLSearchParams` / `.split('&')` pairs through `Object.fromEntries` /
 * `new Map`, or stores them by key in a `for..of` that neither tests (`has` / `in`) nor accumulates (`get`) first.
 * Pins: {@link LOCAL_QUERY_PARSER_LEGACY}.
 *
 * Usage: node scripts/check-kernel-identity-primitives.ts [--json] [--root <dir>] [--write-baseline]
 */
import { existsSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { isTransparentExpressionWrapper, unwrapExpression } from './lib/ts-unwrap-expression.mts'
import { comparePooledCounts, loadLiveShimPooling, pooledGroupLabel } from './lib/path-aliases.ts'
import type { LiveShimPooling } from './lib/path-aliases.ts'

export const BASELINE_FILE = 'scripts/kernel-identity-primitives-baseline.json'
export const MANIFEST_FILE = 'scripts/kernel-manifest.json'
export const PRIMITIVE_FILE = 'src/server/core/ports/kernel-host-ports.ts'
/** The alias table + canonical id declared by {@link PRIMITIVE_FILE}. */
/**
 * Canonical identity-ADT owners exempt from the scan: the alias table itself and the `PrincipalBinding` union, whose
 * `kind: 'anonymous'` tag is the typed replacement for ad-hoc label compares.
 */
const IDENTITY_ADT_OWNERS: ReadonlySet<string> = new Set([
  PRIMITIVE_FILE,
  'src/server/core/auth/principal-binding.ts',
])
const ALIAS_TABLE_NAME = 'UNAUTHENTICATED_PERSONA_ALIASES'
const CANONICAL_ID_NAME = 'ANONYMOUS_PERSONA'
/** The typed-outcome union: its `kind` tags are a denial vocabulary, never persona labels (see readAliasVocabulary). */
export const OUTCOME_FILE = 'src/server/kernel/support/typed-outcome.ts'
const OUTCOME_TYPE_NAME = 'TypedOutcome'

export const SITE_KINDS = ['anonLabelTable', 'anonLabelCompare', 'tolerantIdentity'] as const
export type SiteKind = (typeof SITE_KINDS)[number]

/** Identity field names from the W0-D2 spec; a camel-suffixed variant (`victimTenantId`) counts too. */
const IDENTITY_FIELDS: readonly string[] = ['actor', 'handle', 'tenantId', 'ownerId']
const EQUALITY_OPERATORS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])
const INEQUALITY_OPERATORS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])
/** Normalizing calls that keep an identity read an identity read (`a.trim().toLowerCase()`, `String(a)`). */
const NORMALIZING_METHODS: ReadonlySet<string> = new Set([
  'trim',
  'toLowerCase',
  'toUpperCase',
  'normalize',
])
const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

export interface IdentitySite {
  readonly file: string
  readonly line: number
  readonly kind: SiteKind
  readonly detail: string
}

export type KindCounts = Record<SiteKind, Record<string, number>>

export interface IdentityReport {
  readonly ok: boolean
  readonly scannedFiles: number
  /** Non-zero per-file counts per kind. */
  readonly counts: KindCounts
  readonly sites: IdentitySite[]
  /** Raw first-wins query reads (legacy-pinned ones included). */
  readonly firstWinsQueryReads: FirstWinsQueryRead[]
  /** Raw lossy query maps (legacy-pinned ones included). */
  readonly lossyQueryMaps: FirstWinsQueryRead[]
  /** Raw local query-pair parsers (legacy-pinned ones included). */
  readonly localQueryParsers: FirstWinsQueryRead[]
  readonly errors: string[]
}

/** A raw `URLSearchParams#get` read: one repeated query key folded to its first value. */
export interface FirstWinsQueryRead {
  readonly file: string
  readonly line: number
  readonly detail: string
}

/**
 * Exact per-file pins for legacy first-wins query reads outside every credit-side identity binding (shrink-only; edit
 * by hand only to lower or delete). Every other kernel file is held at zero.
 */
const FIRST_WINS_QUERY_READ_LEGACY: Readonly<Record<string, number>> = {
  // pctDecoded: veto-polarity path-segment decoder (the raw segment is vetoed too); an `&x=` inside a segment truncates
  // the decoded spelling. Follow-up: decode via the DecodedParamPlane under an oracles lease.
  'src/server/kernel/oracles/tenancy-context-swap.ts': 1,
  // decodePair: decodes one `&`-split plain pair's value (a single key by construction), never a repeated-key read.
  'src/server/kernel/support/resource-identity.ts': 1,
}

/** QA-A306F7B55: exact per-file pins for legacy `lossyQueryMap` sites (shrink-only, like the first-wins pins). */
const LOSSY_QUERY_MAP_LEGACY: Readonly<Record<string, number>> = {}

/** QA-61AB3307A: exact per-file pins for legacy `localQueryParser` sites (shrink-only, like the first-wins pins). */
const LOCAL_QUERY_PARSER_LEGACY: Readonly<Record<string, number>> = {
  // fields/valuesByPath: a form-shaped string body's field observation map (last value wins per path).
  'src/server/kernel/invariants/oracle-invariants-3.ts': 1,
  // decodeQueryInto (last value wins per key).
  'src/server/proof-kernel/reflection.ts': 1,
}
/** The one lossless query codec (`DecodedParamPlane` + its kernel reading): the only home of query-pair parsing. */
const QUERY_CODEC_OWNERS: ReadonlySet<string> = new Set([
  'src/server/core/http/decoded-param-plane.ts',
  'src/server/kernel/support/decoded-request-plane.ts',
])
const RETIRED_QUERY_PARSER = /^(?:parseQueryMap|canonicalQueryPairs)$/

interface Baseline {
  readonly version: 1
  readonly description: string
  readonly primitive: string
  readonly pins: KindCounts
}

const emptyCounts = (): KindCounts => ({
  anonLabelTable: {},
  anonLabelCompare: {},
  tolerantIdentity: {},
})

const unwrap = unwrapExpression

const normalizeLabel = (s: string): string => s.trim().toLowerCase()

const parseRepoFile = (root: string, rel: string, what: string): ts.SourceFile => {
  const path = join(root, rel)
  if (!existsSync(path)) throw new Error(`${rel} is missing (${what})`)
  return ts.createSourceFile(rel, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest, true)
}

/** The `kind` string-literal tags of the `TypedOutcome` union in {@link OUTCOME_FILE}. Throws when absent. */
export function readOutcomeKinds(root: string): ReadonlySet<string> {
  const sf = parseRepoFile(root, OUTCOME_FILE, 'typed-outcome union')
  const kinds = new Set<string>()
  const collect = (n: ts.Node): void => {
    if (
      ts.isPropertySignature(n) &&
      ts.isIdentifier(n.name) &&
      n.name.text === 'kind' &&
      n.type &&
      ts.isLiteralTypeNode(n.type) &&
      ts.isStringLiteral(n.type.literal)
    )
      kinds.add(normalizeLabel(n.type.literal.text))
    ts.forEachChild(n, collect)
  }
  for (const st of sf.statements)
    if (ts.isTypeAliasDeclaration(st) && st.name.text === OUTCOME_TYPE_NAME) collect(st.type)
  if (kinds.size === 0)
    throw new Error(`${OUTCOME_FILE}: cannot read ${OUTCOME_TYPE_NAME} kind tags (union moved?)`)
  return kinds
}

/**
 * The unauthenticated persona-label vocabulary, read structurally from the primitive file: the string elements of the
 * `UNAUTHENTICATED_PERSONA_ALIASES` table plus the `ANONYMOUS_PERSONA` literal, minus every label that is also a
 * `TypedOutcome` kind tag (`'unauthenticated'` is a denial outcome far more often than a persona id, so a literal of it
 * is syntactically ambiguous and never counted). Throws (fail closed) when either table is unreadable.
 */
export function readAliasVocabulary(root: string): ReadonlySet<string> {
  const sf = parseRepoFile(root, PRIMITIVE_FILE, 'identity primitive table')
  const aliases = new Set<string>()
  let canonical: string | null = null
  let tableSeen = false
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      const init = unwrap(n.initializer)
      if (n.name.text === CANONICAL_ID_NAME && ts.isStringLiteralLike(init)) canonical = init.text
      if (n.name.text === ALIAS_TABLE_NAME) {
        tableSeen = true
        const arr =
          ts.isNewExpression(init) && init.arguments?.length === 1
            ? unwrap(init.arguments[0]!)
            : init
        if (ts.isArrayLiteralExpression(arr))
          for (const el of arr.elements) {
            const v = unwrap(el as ts.Expression)
            if (ts.isStringLiteralLike(v)) aliases.add(normalizeLabel(v.text))
          }
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  if (canonical === null || !tableSeen)
    throw new Error(
      `${PRIMITIVE_FILE}: cannot read ${CANONICAL_ID_NAME} / ${ALIAS_TABLE_NAME} (identity table moved?)`,
    )
  aliases.add(normalizeLabel(canonical))
  aliases.delete('')
  for (const k of readOutcomeKinds(root)) aliases.delete(k)
  if (aliases.size === 0)
    throw new Error(`${PRIMITIVE_FILE}: no unambiguous persona alias left to scan for`)
  return aliases
}

/** `x.tenantId` / `x['ownerId']` / bare `victimActor`: the identity field name, or null. */
function identityFieldName(e: ts.Expression): string | null {
  const x = unwrap(e)
  const name = ts.isPropertyAccessExpression(x)
    ? x.name.text
    : ts.isElementAccessExpression(x) && ts.isStringLiteralLike(x.argumentExpression)
      ? x.argumentExpression.text
      : ts.isIdentifier(x)
        ? x.text
        : null
  if (name === null) return null
  for (const f of IDENTITY_FIELDS) {
    if (name === f) return name
    const suffix = f[0]!.toUpperCase() + f.slice(1)
    if (name.length > suffix.length && name.endsWith(suffix)) return name
  }
  return null
}

const isEmptyString = (e: ts.Expression): boolean => {
  const x = unwrap(e)
  return ts.isStringLiteralLike(x) && x.text === ''
}

interface IdentityOperand {
  /** Normalized source text of the identity read (the key truthiness guards are matched by). */
  readonly key: string
  readonly field: string
  /** The operand blanks a missing side to `''` (`a ?? ''` / `a || ''`). */
  readonly emptyFallback: boolean
}

/** An identity read, optionally wrapped in normalizing calls and/or an empty-string fallback. */
function identityOperand(e: ts.Expression, sf: ts.SourceFile): IdentityOperand | null {
  let x = unwrap(e)
  let emptyFallback = false
  for (;;) {
    if (
      ts.isBinaryExpression(x) &&
      (x.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
        x.operatorToken.kind === ts.SyntaxKind.BarBarToken) &&
      isEmptyString(x.right)
    ) {
      emptyFallback = true
      x = unwrap(x.left)
    } else if (
      ts.isCallExpression(x) &&
      ts.isIdentifier(x.expression) &&
      x.expression.text === 'String' &&
      x.arguments.length === 1
    )
      x = unwrap(x.arguments[0]!)
    else if (
      ts.isCallExpression(x) &&
      ts.isPropertyAccessExpression(x.expression) &&
      NORMALIZING_METHODS.has(x.expression.name.text)
    )
      x = unwrap(x.expression.expression)
    else break
  }
  const field = identityFieldName(x)
  return field === null ? null : { key: guardKey(x, sf), field, emptyFallback }
}

/** Source text without optional-chain / non-null noise, so `a?.tenantId` guards `a.tenantId`. */
const guardKey = (e: ts.Expression, sf: ts.SourceFile): string =>
  unwrap(e).getText(sf).replace(/\?\./g, '.').replace(/!/g, '').replace(/\s+/g, '')

/** The operand key a conjunct asserts non-blank (`a`, `a !== ''`, `a != null`, `Boolean(a)`, `a.length > 0`), or null. */
function presenceKey(e: ts.Expression, sf: ts.SourceFile): string | null {
  const x = unwrap(e)
  if (
    ts.isCallExpression(x) &&
    ts.isIdentifier(x.expression) &&
    x.expression.text === 'Boolean' &&
    x.arguments.length === 1
  )
    return presenceKey(x.arguments[0]!, sf)
  if (ts.isBinaryExpression(x) && INEQUALITY_OPERATORS.has(x.operatorToken.kind)) {
    const blank = (s: ts.Expression): boolean => {
      const u = unwrap(s)
      return (
        isEmptyString(u) ||
        u.kind === ts.SyntaxKind.NullKeyword ||
        (ts.isIdentifier(u) && u.text === 'undefined')
      )
    }
    if (blank(x.right)) return presenceKey(x.left, sf)
    if (blank(x.left)) return presenceKey(x.right, sf)
    return null
  }
  if (
    ts.isBinaryExpression(x) &&
    x.operatorToken.kind === ts.SyntaxKind.GreaterThanToken &&
    ts.isNumericLiteral(unwrap(x.right)) &&
    unwrap(x.right).getText(sf) === '0'
  ) {
    const l = unwrap(x.left)
    return ts.isPropertyAccessExpression(l) && l.name.text === 'length'
      ? guardKey(l.expression, sf)
      : null
  }
  if (ts.isPropertyAccessExpression(x) || ts.isElementAccessExpression(x) || ts.isIdentifier(x))
    return guardKey(x, sf)
  return null
}

/** The operand key a disjunct asserts blank (`!a`, `a === ''`, `a == null`), or null. */
function absenceKey(e: ts.Expression, sf: ts.SourceFile): string | null {
  const x = unwrap(e)
  if (ts.isPrefixUnaryExpression(x) && x.operator === ts.SyntaxKind.ExclamationToken)
    return presenceKey(x.operand, sf)
  if (
    ts.isBinaryExpression(x) &&
    (x.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
      x.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken)
  ) {
    const blank = (s: ts.Expression): boolean => {
      const u = unwrap(s)
      return (
        isEmptyString(u) ||
        u.kind === ts.SyntaxKind.NullKeyword ||
        (ts.isIdentifier(u) && u.text === 'undefined')
      )
    }
    if (blank(x.right)) return guardKey(x.left, sf)
    if (blank(x.left)) return guardKey(x.right, sf)
  }
  return null
}

/** Every operand of the maximal `op` chain containing `n` (flattening nested parens of the same operator). */
function chainOperands(n: ts.Expression, op: ts.SyntaxKind): ts.Expression[] {
  let top: ts.Node = n
  for (;;) {
    let p: ts.Node = top.parent
    while (isTransparentExpressionWrapper(p)) p = p.parent
    if (ts.isBinaryExpression(p) && p.operatorToken.kind === op) top = p
    else break
  }
  const out: ts.Expression[] = []
  const flatten = (e: ts.Expression): void => {
    const x = unwrap(e)
    if (ts.isBinaryExpression(x) && x.operatorToken.kind === op) {
      flatten(x.left)
      flatten(x.right)
    } else out.push(e)
  }
  flatten(top as ts.Expression)
  return out
}

/** Alphabetic tokens of a regex literal body that are unauthenticated aliases. */
function regexAliases(re: ts.RegularExpressionLiteral, aliases: ReadonlySet<string>): string[] {
  const body = re.text.slice(1, re.text.lastIndexOf('/'))
  return [...new Set(body.split(/[^A-Za-z]+/).map(normalizeLabel))].filter(t => aliases.has(t))
}

/** Every identity-primitive circumvention site in one source file. */
export function findIdentitySites(
  file: string,
  text: string,
  aliases: ReadonlySet<string>,
): IdentitySite[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const sites: IdentitySite[] = []
  const push = (n: ts.Node, kind: SiteKind, detail: string): void => {
    sites.push({
      file,
      line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
      kind,
      detail,
    })
  }
  const aliasOf = (e: ts.Expression): string | null => {
    const x = unwrap(e)
    if (!ts.isStringLiteralLike(x)) return null
    const v = normalizeLabel(x.text)
    return aliases.has(v) ? v : null
  }
  const visit = (n: ts.Node): void => {
    if (ts.isArrayLiteralExpression(n)) {
      const hits = n.elements
        .map(el => aliasOf(el as ts.Expression))
        .filter((v): v is string => v !== null)
      if (hits.length > 0)
        push(n, 'anonLabelTable', `ad-hoc unauthenticated label table [${hits.join(', ')}]`)
    } else if (ts.isRegularExpressionLiteral(n)) {
      const hits = regexAliases(n, aliases)
      if (hits.length > 0)
        push(n, 'anonLabelTable', `ad-hoc unauthenticated label regex (${hits.join(', ')})`)
    } else if (ts.isCaseClause(n)) {
      const v = aliasOf(n.expression)
      if (v !== null) push(n, 'anonLabelCompare', `ad-hoc unauthenticated label case '${v}'`)
    } else if (ts.isBinaryExpression(n) && EQUALITY_OPERATORS.has(n.operatorToken.kind)) {
      // `<expr>.kind === 'anonymous'` is a discriminated-union tag check, not a raw persona-label compare.
      const isKindTag = (e: ts.Expression): boolean => {
        const x = unwrap(e)
        return ts.isPropertyAccessExpression(x) && x.name.text === 'kind'
      }
      const v =
        (isKindTag(n.right) ? null : aliasOf(n.left)) ??
        (isKindTag(n.left) ? null : aliasOf(n.right))
      if (v !== null) push(n, 'anonLabelCompare', `ad-hoc unauthenticated label compare '${v}'`)
      const l = identityOperand(n.left, sf)
      const r = identityOperand(n.right, sf)
      const ops = [l, r].filter((o): o is IdentityOperand => o !== null)
      const op = ts.tokenToString(n.operatorToken.kind) ?? '?'
      if (ops.length > 0) {
        const field = ops[0]!.field
        const keys = new Set(ops.map(o => o.key))
        // `(a ?? '') !== b` rejects a blank `a` (fail closed) unless `b` blanks too; `===` lets two blanks match.
        const fallbacks = ops.filter(o => o.emptyFallback).length
        if (fallbacks === 2 || (fallbacks === 1 && !INEQUALITY_OPERATORS.has(n.operatorToken.kind)))
          push(n, 'tolerantIdentity', `empty-string fallthrough '${field}' ${op}`)
        else if (INEQUALITY_OPERATORS.has(n.operatorToken.kind)) {
          const guards = chainOperands(n, ts.SyntaxKind.AmpersandAmpersandToken)
            .filter(c => unwrap(c) !== n)
            .map(c => presenceKey(c, sf))
          if (guards.some(g => g !== null && keys.has(g)))
            push(
              n,
              'tolerantIdentity',
              `blank-tolerant guarded '${field}' ${op} (a && b && a !== b)`,
            )
        } else {
          const guards = chainOperands(n, ts.SyntaxKind.BarBarToken)
            .filter(c => unwrap(c) !== n)
            .map(c => absenceKey(c, sf))
          if (guards.some(g => g !== null && keys.has(g)))
            push(
              n,
              'tolerantIdentity',
              `blank-tolerant guarded '${field}' ${op} (!a || !b || a === b)`,
            )
        }
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return sites
}

/** `new URLSearchParams(..)` or `<x>.searchParams`: an expression that is surely a `URLSearchParams`. */
function isSearchParamsSource(e: ts.Expression): boolean {
  const x = unwrap(e)
  return (
    (ts.isNewExpression(x) &&
      ts.isIdentifier(x.expression) &&
      x.expression.text === 'URLSearchParams') ||
    (ts.isPropertyAccessExpression(x) && x.name.text === 'searchParams')
  )
}

const isSearchParamsType = (t: ts.TypeNode | undefined): boolean =>
  !!t &&
  ts.isTypeReferenceNode(t) &&
  ts.isIdentifier(t.typeName) &&
  t.typeName.text === 'URLSearchParams'

/** `<x>.split('&')`: raw query (or form) pairs split by hand. */
function isAmpSplit(x: ts.Expression): boolean {
  const sep = methodCall(x, /^split$/) ? x.arguments[0] : undefined
  return sep !== undefined && ts.isStringLiteralLike(sep) && sep.text === '&'
}

/** `e` reads (a chain over) a `URLSearchParams`: a source or bound name, `[...x]`, `Array.from(x)`, `x.m(..)`, `x.p`; with
 * `amp`, a `.split('&')` chain counts as a source too. */
function overParams(e: ts.Expression, bound: ReadonlySet<string>, amp = false): boolean {
  const x = unwrap(e)
  if (
    isSearchParamsSource(x) ||
    (ts.isIdentifier(x) && bound.has(x.text)) ||
    (amp && isAmpSplit(x))
  )
    return true
  if (ts.isArrayLiteralExpression(x))
    return x.elements.some(el => ts.isSpreadElement(el) && overParams(el.expression, bound, amp))
  const callee = ts.isCallExpression(x) ? x.expression : x
  return (
    ts.isPropertyAccessExpression(callee) &&
    (overParams(callee.expression, bound, amp) ||
      (ts.isCallExpression(x) && x.arguments.some(a => overParams(a, bound, amp))))
  )
}
/** `n` (or a descendant) satisfies `hit`. */
const anyNode = (n: ts.Node, hit: (c: ts.Node) => boolean): boolean =>
  hit(n) || ts.forEachChild(n, c => anyNode(c, hit) || undefined) === true
type MethodCall = ts.CallExpression & { expression: ts.PropertyAccessExpression }
const methodCall = (n: ts.Node, re: RegExp): n is MethodCall =>
  ts.isCallExpression(n) &&
  ts.isPropertyAccessExpression(n.expression) &&
  re.test(n.expression.name.text)
const CASE_FOLD = /^to(?:Locale)?(?:Lower|Upper)Case$/

/** A loop body storing into a case-folded key (`out[k.toLowerCase()] = v`, `m.set(lk, v)`) it never tests first
 * (`.has(key)` / `Object.hasOwn(.., key)`: a duplicate-rejecting map is not lossy). */
function storesFoldedKey(body: ts.Node): boolean {
  const named = new Set<string>()
  anyNode(body, n => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer)
      if (anyNode(n.initializer, c => methodCall(c, CASE_FOLD))) named.add(n.name.text)
    return false
  })
  const key = (e: ts.Expression | undefined): boolean =>
    !!e && anyNode(e, c => methodCall(c, CASE_FOLD) || (ts.isIdentifier(c) && named.has(c.text)))
  const stored = anyNode(
    body,
    n =>
      (ts.isBinaryExpression(n) &&
        n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isElementAccessExpression(n.left) &&
        key(n.left.argumentExpression)) ||
      (methodCall(n, /^set$/) && key(n.arguments[0])),
  )
  return stored && !anyNode(body, n => methodCall(n, /^(?:has|hasOwn)$/) && n.arguments.some(key))
}

/** QA-61AB3307A: a loop body storing by a computed key (`o[k] = v`, `m.set(k, v)`) it neither tests nor accumulates. */
const storesKeyLossily = (body: ts.Node): boolean =>
  anyNode(
    body,
    n =>
      (ts.isBinaryExpression(n) &&
        n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isElementAccessExpression(n.left) &&
        !ts.isLiteralExpression(n.left.argumentExpression)) ||
      (methodCall(n, /^set$/) && n.arguments.length === 2),
  ) &&
  !anyNode(
    body,
    n =>
      methodCall(n, /^(?:has|hasOwn|get)$/) ||
      (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.InKeyword),
  )

/** `n` declares a retired parser name or folds raw query pairs into a keyed object (QA-61AB3307A). */
function localQueryParser(n: ts.Node, bound: ReadonlySet<string>): string | null {
  const name = ts.isFunctionDeclaration(n) || ts.isVariableDeclaration(n) ? n.name : undefined
  if (name && ts.isIdentifier(name) && RETIRED_QUERY_PARSER.test(name.text))
    return `retired local query parser ${name.text}`
  const folded =
    (methodCall(n, /^fromEntries$/) &&
      ts.isIdentifier(n.expression.expression) &&
      n.expression.expression.text === 'Object') ||
    (ts.isNewExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === 'Map')
  const arg = folded ? (n as ts.CallExpression | ts.NewExpression).arguments?.[0] : undefined
  if (arg && overParams(arg, bound, true)) return 'raw query pairs folded into a keyed object'
  if (
    ts.isForOfStatement(n) &&
    overParams(n.expression, bound, true) &&
    storesKeyLossily(n.statement)
  )
    return 'raw query pairs stored by key (last value wins)'
  return null
}

/**
 * Raw first-wins `URLSearchParams#get` reads (`reads`), QA-A306F7B55 `lossyQueryMap` sites (`maps`) and QA-61AB3307A
 * `localQueryParser` sites (`parsers`; never in a codec owner, never double-counted as a map) of one source file
 * (syntax only; local bindings by name).
 */
function querySites(file: string, text: string): Record<QueryBucket, FirstWinsQueryRead[]> {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const bound = new Set<string>()
  const bind = (n: ts.Node): void => {
    if (
      (ts.isVariableDeclaration(n) || ts.isParameter(n)) &&
      ts.isIdentifier(n.name) &&
      (isSearchParamsType(n.type) ||
        (n.initializer !== undefined &&
          (isSearchParamsSource(n.initializer) || isAmpSplit(unwrap(n.initializer)))))
    )
      bound.add(n.name.text)
    ts.forEachChild(n, bind)
  }
  bind(sf)
  const out: Record<QueryBucket, FirstWinsQueryRead[]> = { reads: [], maps: [], parsers: [] }
  const push = (to: QueryBucket, n: ts.Node, detail: string): void => {
    out[to].push({ file, line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1, detail })
  }
  anyNode(sf, n => {
    if (ts.isCallExpression(n)) {
      const callee = unwrap(n.expression)
      const [recv, name] = ts.isPropertyAccessExpression(callee)
        ? [callee.expression, callee.name.text]
        : ts.isElementAccessExpression(callee) && ts.isStringLiteralLike(callee.argumentExpression)
          ? [callee.expression, callee.argumentExpression.text]
          : [null, null]
      const r = recv && unwrap(recv)
      if (
        r &&
        name === 'get' &&
        (isSearchParamsSource(r) || (ts.isIdentifier(r) && bound.has(r.text)))
      )
        push('reads', n, `first-wins query read ${r.getText(sf)}.get(..)`)
    }
    const map =
      ts.isForOfStatement(n) && overParams(n.expression, bound) && storesFoldedKey(n.statement)
    if (map) push('maps', n, 'last-wins case-folded query map')
    const parser = map || QUERY_CODEC_OWNERS.has(file) ? null : localQueryParser(n, bound)
    if (parser) push('parsers', n, parser)
    return false
  })
  return out
}

/** Every raw first-wins `URLSearchParams#get` read in one source file (syntax only; local bindings by name). */
export const findFirstWinsQueryReads = (file: string, text: string): FirstWinsQueryRead[] =>
  querySites(file, text).reads

type QueryBucket = 'reads' | 'maps' | 'parsers'
type QueryRule = readonly [kind: string, pins: Readonly<Record<string, number>>, remedy: string]
/** Errors for query sites above their legacy pin (default 0) or a stale pin on an existing scanned file. */
function judgeQuerySites(
  root: string,
  files: readonly string[],
  reads: readonly FirstWinsQueryRead[],
  [kind, pins, remedy]: QueryRule,
): string[] {
  const errors: string[] = []
  for (const f of [...new Set([...files, ...Object.keys(pins)])].sort()) {
    const here = reads.filter(r => r.file === f)
    const pin = pins[f] ?? 0
    if (here.length > pin)
      errors.push(
        `${f}: ${here.length} ${kind} site(s) > allowed ${pin}; ${remedy}:\n    ` +
          here.map(r => `${r.file}:${r.line} ${r.detail}`).join('\n    '),
      )
    else if (here.length < pin && files.includes(f) && existsSync(join(root, f)))
      errors.push(`${f}: ${kind} legacy pin ${pin} is stale (now ${here.length}); lower its pin`)
  }
  return errors
}
const QUERY_REMEDY =
  'read query identity through the DecodedParamPlane (wire order, repeated keys kept)'
const QUERY_RULES: readonly QueryRule[] = [
  [
    'firstWinsQueryRead',
    FIRST_WINS_QUERY_READ_LEGACY,
    `${QUERY_REMEDY}, never URLSearchParams#get`,
  ],
  ['lossyQueryMap', LOSSY_QUERY_MAP_LEGACY, `${QUERY_REMEDY}, never a case-folded map`],
  [
    'localQueryParser',
    LOCAL_QUERY_PARSER_LEGACY,
    `${QUERY_REMEDY}: decodeUrlencodedPlane (kernel/support/decoded-request-plane.ts), never a local parser`,
  ],
]

/** The `.ts` files listed in the kernel manifest (the primitive file itself is exempt). */
export function listKernelFiles(root: string): string[] {
  const path = join(root, MANIFEST_FILE)
  if (!existsSync(path)) throw new Error(`${MANIFEST_FILE} is missing`)
  const raw = JSON.parse(readFileSync(path, 'utf8')) as { files?: unknown }
  if (!Array.isArray(raw.files) || !raw.files.every(f => typeof f === 'string'))
    throw new Error(`${MANIFEST_FILE}: expected { files: string[] }`)
  const files = (raw.files as string[]).filter(
    f => f.endsWith('.ts') && !IDENTITY_ADT_OWNERS.has(f),
  )
  const missing = files.filter(f => !existsSync(join(root, f)))
  if (missing.length > 0)
    throw new Error(`${MANIFEST_FILE} lists missing file(s): ${missing.join(', ')}`)
  return [...files].sort()
}

const pinMap = (v: unknown): v is Record<string, number> =>
  !!v &&
  typeof v === 'object' &&
  Object.values(v).every(n => Number.isSafeInteger(n) && (n as number) > 0)

function readBaseline(root: string): Baseline {
  const path = join(root, BASELINE_FILE)
  if (!existsSync(path)) throw new Error(`${BASELINE_FILE} is missing`)
  const raw = JSON.parse(readFileSync(path, 'utf8')) as Partial<Baseline> | null
  const pins = raw?.pins as Partial<KindCounts> | undefined
  if (
    !raw ||
    raw.version !== 1 ||
    typeof raw.description !== 'string' ||
    raw.primitive !== PRIMITIVE_FILE ||
    !pins ||
    Object.keys(pins).some(k => !(SITE_KINDS as readonly string[]).includes(k)) ||
    !SITE_KINDS.every(k => pinMap(pins[k]))
  )
    throw new Error(
      `${BASELINE_FILE}: expected { version: 1, description, primitive: '${PRIMITIVE_FILE}', pins: { ${SITE_KINDS.join(' | ')}: { <file>: <positive int> } } }`,
    )
  for (const k of SITE_KINDS) {
    const keys = Object.keys(pins[k]!)
    if (keys.join('\n') !== [...keys].sort().join('\n'))
      throw new Error(`${BASELINE_FILE}: pins.${k} are not sorted`)
  }
  return raw as Baseline
}

const REMEDY: Record<SiteKind, string> = {
  anonLabelTable: `use the one alias table in ${PRIMITIVE_FILE} (isUnauthenticatedPersonaId / canonicalPersonaId)`,
  anonLabelCompare: `test through isUnauthenticatedPersonaId / canonicalPersonaId (${PRIMITIVE_FILE})`,
  tolerantIdentity:
    'compare identities fail-closed: a blank side must veto, never read as "same principal"',
}

function scan(root: string): {
  files: string[]
  sites: IdentitySite[]
  counts: KindCounts
  reads: FirstWinsQueryRead[]
  maps: FirstWinsQueryRead[]
  parsers: FirstWinsQueryRead[]
} {
  const aliases = readAliasVocabulary(root)
  const files = listKernelFiles(root)
  const texts = files.map(f => [f, readFileSync(join(root, f), 'utf8')] as const)
  const sites = texts.flatMap(([f, text]) => findIdentitySites(f, text, aliases))
  const found = texts.map(([f, text]) => querySites(f, text))
  const [reads, maps, parsers] = (['reads', 'maps', 'parsers'] as const).map(b =>
    found.flatMap(q => q[b]),
  )
  const counts = emptyCounts()
  for (const s of sites) counts[s.kind][s.file] = (counts[s.kind][s.file] ?? 0) + 1
  return { files, sites, counts, reads: reads!, maps: maps!, parsers: parsers! }
}

/** Scan `root` and judge it against its shrink-only baseline. */
export function checkKernelIdentityPrimitives(root: string): IdentityReport {
  const { files, sites, counts, reads, maps, parsers } = scan(root)
  const base = readBaseline(root)
  const pooling = loadLiveShimPooling(root)
  const errors = [reads, maps, parsers].flatMap((r, i) =>
    judgeQuerySites(root, files, r, QUERY_RULES[i]!),
  )
  for (const kind of SITE_KINDS) {
    for (const d of comparePooledCounts(counts[kind], base.pins[kind], pooling)) {
      const label = pooledGroupLabel(d)
      if (d.current < d.baseline) {
        errors.push(
          `${label}: pins.${kind} ${d.baseline} is stale (now ${d.current}); prune with --write-baseline (shrink-only)`,
        )
        continue
      }
      const where = sites
        .filter(s => d.files.includes(s.file) && s.kind === kind)
        .map(s => `${s.file}:${s.line} ${s.detail}`)
      errors.push(
        `${label}: ${d.current} ${kind} site(s) > baseline ${d.baseline}; ${REMEDY[kind]}:\n    ${where.join('\n    ')}`,
      )
    }
  }
  return {
    ok: errors.length === 0,
    scannedFiles: files.length,
    counts,
    sites,
    firstWinsQueryReads: reads,
    lossyQueryMaps: maps,
    localQueryParsers: parsers,
    errors,
  }
}

/**
 * Next pins for one kind: a singleton file only ever lowers to its current count; a non-grown live-shim group is re-keyed
 * onto its members' current counts (group total never rises); a grown group keeps its old pins (reported as grown).
 */
function shrinkPins(
  pins: Record<string, number>,
  counts: Record<string, number>,
  pooling: LiveShimPooling,
): { readonly next: Record<string, number>; readonly grown: string[] } {
  const deltas = comparePooledCounts(counts, pins, pooling).filter(d => d.current > d.baseline)
  const grownFiles = new Set(deltas.flatMap(d => d.files))
  const next: Record<string, number> = {}
  for (const f of [...new Set([...Object.keys(pins), ...Object.keys(counts)])].sort()) {
    const [pin, now] = [pins[f] ?? 0, counts[f] ?? 0]
    const n = !pooling.canonicalOf.has(f) ? Math.min(pin, now) : grownFiles.has(f) ? pin : now
    if (n > 0) next[f] = n
  }
  return { next, grown: deltas.map(pooledGroupLabel) }
}

/** Lower every pin to its current count (drop zeroed files); never raises a pin or a pooled group's total. */
export function shrinkBaseline(root: string): { readonly grown: string[] } {
  const base = readBaseline(root)
  const pooling = loadLiveShimPooling(root)
  const { counts } = scan(root)
  const grown: string[] = []
  const pins = emptyCounts()
  for (const kind of SITE_KINDS) {
    const shrunk = shrinkPins(base.pins[kind], counts[kind], pooling)
    pins[kind] = shrunk.next
    grown.push(...shrunk.grown.map(g => `${g} (${kind})`))
  }
  writeFileSync(join(root, BASELINE_FILE), `${JSON.stringify({ ...base, pins }, null, 2)}\n`)
  return { grown }
}

const total = (c: Record<string, number>): number => Object.values(c).reduce((s, n) => s + n, 0)

export function main(argv: readonly string[] = process.argv.slice(2)): number {
  let root = REPO_ROOT
  let json = false
  let write = false
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--json') json = true
    else if (a === '--write-baseline') write = true
    else if (a === '--root' && argv[i + 1] !== undefined) root = resolve(argv[++i]!)
    else {
      process.stderr.write(`check-kernel-identity-primitives: unknown argument ${a}\n`)
      return 2
    }
  }
  const t0 = performance.now()
  try {
    if (write) {
      const { grown } = shrinkBaseline(root)
      process.stdout.write(
        `check-kernel-identity-primitives: pruned ${BASELINE_FILE} (shrink-only)\n`,
      )
      if (grown.length > 0)
        process.stderr.write(
          `check-kernel-identity-primitives: NOT pinned (new sites): ${grown.join(', ')}\n`,
        )
      return grown.length > 0 ? 1 : 0
    }
    const report = checkKernelIdentityPrimitives(root)
    const ms = Math.round(performance.now() - t0)
    if (json) process.stdout.write(`${JSON.stringify({ ...report, durationMs: ms })}\n`)
    else if (report.ok)
      process.stdout.write(
        `check-kernel-identity-primitives PASS (${ms}ms): ${report.scannedFiles} kernel files, baselined legacy sites ` +
          SITE_KINDS.map(k => `${k}=${total(report.counts[k])}`).join(' ') +
          ` firstWinsQueryRead=${report.firstWinsQueryReads.length} lossyQueryMap=${report.lossyQueryMaps.length}` +
          ` localQueryParser=${report.localQueryParsers.length}\n`,
      )
    else
      process.stderr.write(
        `check-kernel-identity-primitives FAIL (${ms}ms):\n${report.errors.map(e => `  - ${e}`).join('\n')}\n`,
      )
    return report.ok ? 0 : 1
  } catch (err) {
    process.stderr.write(
      `check-kernel-identity-primitives: FAIL [config] ${(err as Error).message}\n`,
    )
    return 2
  }
}

/** realpath: a symlinked script (fixture repos) must still run main(), never exit 0 as a no-op. */
function isMainModule(argv1: string | undefined): boolean {
  if (argv1 === undefined) return false
  try {
    return import.meta.url === pathToFileURL(realpathSync(resolve(argv1))).href
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false
    throw err
  }
}

if (isMainModule(process.argv[1])) process.exit(main())
