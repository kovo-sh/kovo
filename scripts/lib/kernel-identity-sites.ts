/**
 * The identity-site scan of `scripts/check-kernel-identity-primitives.ts` (which documents the site kinds and owns the
 * alias vocabulary, the pins and the CLI): ad-hoc unauthenticated-label tables / compares and blank-tolerant identity
 * comparisons in one source file. Pure: text in, sites out.
 */
import ts from 'typescript-v6'
import { isTransparentExpressionWrapper, unwrapExpression } from './ts-unwrap-expression.mts'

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

export interface IdentitySite {
  readonly file: string
  readonly line: number
  readonly kind: SiteKind
  readonly detail: string
}

const unwrap = unwrapExpression

/** The one label normalization, shared with the alias vocabulary reader. */
export const normalizeLabel = (s: string): string => s.trim().toLowerCase()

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
