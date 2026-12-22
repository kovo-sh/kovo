/**
 * QA c60-481b8fb72b (guard leak after c60-7c632de649), widened by QA-5A51-A (c60-d2fd53434a): the REST envelope decode
 * read `semanticOutcome: 'not_found'` / `'denied'` on a served `2xx` whose body still returned the record beside an
 * `error` / `errors[]` NOT_FOUND / UNAUTHENTICATED / FORBIDDEN member. Every bare reader of that decode then decided on
 * its own whether to also weigh status, substance or canary presence, and several credited a served record as refused
 * (an RBAC delete readback, a committed write read as refused, an anonymous-session witness, a pre-chain control).
 *
 * The refusal reading lives in ONE module, `src/server/kernel/fact-graph/predicates.ts`: credit polarity asks
 * `isRefusalOutcome` / `isAuthDenied` / `isNotFoundOutcome` (fact) or `typedOutcomeIsRefusal` (typed fold), veto / gate
 * polarity asks `decodesRefusal` / `decodesDenied` / `decodesNotFound`. Flagged under `src/` (AST, comments and strings
 * ignored):
 *   - any `==` / `===` / `!=` / `!==` comparison of a `semanticOutcome` member against a refusal literal (`denied`,
 *     `not_found`, `unauthenticated`, `forbidden`), and any such `case` of a `switch` over a `semanticOutcome` member;
 *   - any `foldTranscriptEntryOutcome(...).kind` read outside the predicates / typed-outcome modules, unless it is only
 *     compared against a non-refusal literal (`.kind === 'redirect'`); QA-4F35-A: the same for a local `const` bound to
 *     the fold (`const o = fold(...)` or `c ? fold(...) : foldStatus(s)`, then `o.kind`) and a destructured `kind`;
 *   - QA-4F35-A (c60-2983c82ba7): any negation (`!p(f)`, `p(f) === false`, `p(f) !== true`) of a refusal predicate
 *     (`isDeniedOrNotFoundFact`, `decodesRefusal` / `decodesDenied` / `decodesNotFound`, `isRefusalOutcome`,
 *     `isNotFoundOutcome`). A negated veto-polarity refusal reads a served 2xx beside a refusal member as "not served"
 *     or "not landed"; ask `servedRecord` / `servedWithoutRefusal` (predicates) or `mayHaveLanded` (fact-graph builder).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { isTransparentExpressionWrapper, unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'src'
const PREDICATES = 'src/server/kernel/fact-graph/predicates.ts'
const TYPED_OUTCOME = 'src/server/kernel/support/typed-outcome.ts'
const MEMBER = 'semanticOutcome'
const FOLD = 'foldTranscriptEntryOutcome'
const REFUSALS: ReadonlySet<string> = new Set([
  'denied',
  'not_found',
  'unauthenticated',
  'forbidden',
])
const NEGATION_BANNED: ReadonlySet<string> = new Set([
  'isDeniedOrNotFoundFact',
  'decodesRefusal',
  'decodesDenied',
  'decodesNotFound',
  'isRefusalOutcome',
  'isNotFoundOutcome',
])
const SOURCE_EXTS = ['.ts', '.tsx', '.mts', '.cts'] as const
const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
])

const isOutcomeMember = (raw: ts.Expression): boolean => {
  const n = unwrapExpression(raw)
  if (ts.isPropertyAccessExpression(n)) return n.name.text === MEMBER
  if (ts.isElementAccessExpression(n))
    return ts.isStringLiteralLike(n.argumentExpression) && n.argumentExpression.text === MEMBER
  return ts.isIdentifier(n) && n.text === MEMBER
}
const literalOf = (raw: ts.Expression): string | null => {
  const n = unwrapExpression(raw)
  return ts.isStringLiteralLike(n) ? n.text : null
}
const isRefusalLiteral = (raw: ts.Expression): boolean => REFUSALS.has(literalOf(raw) ?? '')
const isFoldCall = (raw: ts.Expression): boolean => {
  const call = unwrapExpression(raw)
  if (!ts.isCallExpression(call)) return false
  const callee = unwrapExpression(call.expression)
  return ts.isIdentifier(callee) && callee.text === FOLD
}
/** A `const` initializer that may hold the fold: the call itself, or either arm of a conditional (`c ? fold() : s`). */
const mayHoldFold = (raw: ts.Expression): boolean => {
  const n = unwrapExpression(raw)
  return ts.isConditionalExpression(n)
    ? mayHoldFold(n.whenTrue) || mayHoldFold(n.whenFalse)
    : isFoldCall(n)
}
/** `foldTranscriptEntryOutcome(...).kind` (optional chain / parens / non-null / casts unwrapped). */
const isFoldKindRead = (n: ts.Node): n is ts.PropertyAccessExpression =>
  ts.isPropertyAccessExpression(n) && n.name.text === 'kind' && isFoldCall(n.expression)
/** `<local>.kind` where `<local>` is a `const` bound to the fold in an enclosing scope. */
const isLocalFoldKindRead = (n: ts.Node, locals: ReadonlySet<string>): boolean => {
  if (!ts.isPropertyAccessExpression(n) || n.name.text !== 'kind') return false
  const base = unwrapExpression(n.expression)
  return ts.isIdentifier(base) && locals.has(base.text)
}
/** The callee name of a call to a refusal predicate (`p(f)` or `ns.p(f)`), else `null`. */
const bannedNegationCallee = (raw: ts.Expression): string | null => {
  const call = unwrapExpression(raw)
  if (!ts.isCallExpression(call)) return null
  const callee = unwrapExpression(call.expression)
  const name = ts.isIdentifier(callee)
    ? callee.text
    : ts.isPropertyAccessExpression(callee)
      ? callee.name.text
      : null
  return name !== null && NEGATION_BANNED.has(name) ? name : null
}
/** `!p(f)`, `p(f) === false` / `== false`, `p(f) !== true` / `!= true` (either operand order). */
const isNegatedRefusalPredicate = (n: ts.Node): boolean => {
  if (ts.isPrefixUnaryExpression(n) && n.operator === ts.SyntaxKind.ExclamationToken)
    return bannedNegationCallee(n.operand) !== null
  if (!ts.isBinaryExpression(n) || !EQUALITY.has(n.operatorToken.kind)) return false
  const negates =
    n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken ||
    n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken
      ? ts.SyntaxKind.FalseKeyword
      : ts.SyntaxKind.TrueKeyword
  const [l, r] = [unwrapExpression(n.left), unwrapExpression(n.right)]
  return (
    (r.kind === negates && bannedNegationCallee(l) !== null) ||
    (l.kind === negates && bannedNegationCallee(r) !== null)
  )
}
/** Scope nodes a `const` binding is visible in (a block-scoped `const` never escapes its block / function body). */
const isScope = (n: ts.Node): boolean =>
  ts.isSourceFile(n) ||
  ts.isBlock(n) ||
  ts.isModuleBlock(n) ||
  ts.isCaseBlock(n) ||
  ts.isFunctionLike(n)
/** The fold-kind read is only compared against a non-refusal literal (`.kind === 'redirect'`). */
const comparedToNonRefusal = (read: ts.Node): boolean => {
  let child: ts.Node = read
  let p = read.parent
  while (p && isTransparentExpressionWrapper(p)) [child, p] = [p, p.parent]
  if (!p || !ts.isBinaryExpression(p) || !EQUALITY.has(p.operatorToken.kind)) return false
  const other = p.left === child ? p.right : p.left
  const lit = literalOf(other)
  return lit !== null && !REFUSALS.has(lit)
}

type BareRead = { readonly line: number; readonly kind: 'outcome' | 'fold' | 'negated' }

/**
 * Identifier bindings declared directly in `scope` (nested scopes collect their own): `fold` holds the `const`s bound to
 * the fold, `other` every other plain binding (a parameter or a non-fold variable shadows an outer fold local).
 */
function bindingsOf(scope: ts.Node): { readonly fold: string[]; readonly other: string[] } {
  const fold: string[] = []
  const other: string[] = []
  if (ts.isFunctionLike(scope))
    for (const prm of scope.parameters) if (ts.isIdentifier(prm.name)) other.push(prm.name.text)
  const visit = (n: ts.Node): void => {
    if (n !== scope && isScope(n)) return
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
      const isConst =
        ts.isVariableDeclarationList(n.parent) && (n.parent.flags & ts.NodeFlags.Const) !== 0
      if (isConst && n.initializer !== undefined && mayHoldFold(n.initializer))
        fold.push(n.name.text)
      else other.push(n.name.text)
    }
    ts.forEachChild(n, visit)
  }
  ts.forEachChild(scope, visit)
  return { fold, other }
}

function bareReads(sf: ts.SourceFile, foldScope: boolean, negScope: boolean): BareRead[] {
  const out: BareRead[] = []
  const at = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  let locals: ReadonlySet<string> = new Set()
  const visit = (n: ts.Node): void => {
    const outer = locals
    if (foldScope && isScope(n)) {
      const own = bindingsOf(n)
      if (own.fold.length > 0 || own.other.some(x => outer.has(x)))
        locals = new Set([...[...outer].filter(x => !own.other.includes(x)), ...own.fold])
    }
    if (negScope && isNegatedRefusalPredicate(n)) out.push({ line: at(n), kind: 'negated' })
    if (
      foldScope &&
      ts.isVariableDeclaration(n) &&
      ts.isObjectBindingPattern(n.name) &&
      n.initializer !== undefined &&
      mayHoldFold(n.initializer) &&
      n.name.elements.some(e => ((e.propertyName ?? e.name) as ts.Node).getText(sf) === 'kind')
    )
      out.push({ line: at(n), kind: 'fold' })
    if (foldScope && isLocalFoldKindRead(n, locals) && !comparedToNonRefusal(n))
      out.push({ line: at(n), kind: 'fold' })
    if (
      ts.isBinaryExpression(n) &&
      EQUALITY.has(n.operatorToken.kind) &&
      ((isOutcomeMember(n.left) && isRefusalLiteral(n.right)) ||
        (isRefusalLiteral(n.left) && isOutcomeMember(n.right)))
    )
      out.push({ line: at(n), kind: 'outcome' })
    if (ts.isSwitchStatement(n) && isOutcomeMember(n.expression))
      for (const clause of n.caseBlock.clauses)
        if (ts.isCaseClause(clause) && isRefusalLiteral(clause.expression))
          out.push({ line: at(clause), kind: 'outcome' })
    if (foldScope && isFoldKindRead(n) && !comparedToNonRefusal(n))
      out.push({ line: at(n), kind: 'fold' })
    ts.forEachChild(n, visit)
    locals = outer
  }
  visit(sf)
  return out
}

const MESSAGE: Readonly<Record<BareRead['kind'], string>> = {
  outcome:
    `bare \`${MEMBER}\` refusal read: a served 2xx may carry a refusal member beside its record; credit through ` +
    `isRefusalOutcome / isAuthDenied / isNotFoundOutcome(fact), veto / gate through decodesRefusal / decodesDenied / ` +
    `decodesNotFound(fact) (${PREDICATES})`,
  fold:
    `bare \`${FOLD}(...).kind\` read: classify the typed fold through typedOutcomeIsRefusal (${PREDICATES}) or ` +
    `the typed-outcome predicates, never a bare refusal kind (a local bound to the fold included)`,
  negated:
    `negated refusal predicate: a served 2xx beside a refusal member is refused under veto polarity, so its negation ` +
    `reads a served record as "not served" / "not landed"; ask servedRecord / servedWithoutRefusal (${PREDICATES}) ` +
    `or mayHaveLanded (src/server/kernel/fact-graph/builder.ts)`,
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files(ROOT)) {
    if (!SOURCE_EXTS.some(ext => rel.endsWith(ext)) || rel === PREDICATES) continue
    const text = ctx.read(rel)
    const outcomeScope = text.includes(MEMBER) && [...REFUSALS].some(r => text.includes(r))
    const foldScope = rel !== TYPED_OUTCOME && text.includes(FOLD)
    const negScope = [...NEGATION_BANNED].some(p => text.includes(p))
    if (!outcomeScope && !foldScope && !negScope) continue
    for (const r of bareReads(ctx.sourceFile(rel), foldScope, negScope))
      out.push(`${rel}:${r.line} ${MESSAGE[r.kind]}`)
  }
  return out
}

const CLEAN_ORACLE = [
  "import { isRefusalOutcome, decodesRefusal } from '../fact-graph/predicates.ts'",
  "/** Doc comments may say semanticOutcome === 'not_found' freely. */",
  'export const gone = f => isRefusalOutcome(f)',
  'export const veto = f => decodesRefusal(f)',
  "export const ok = f => f.semanticOutcome === 'ok'",
  'export const label = "f.semanticOutcome === \'denied\'"',
  "export const other = f => f.outcome.kind === 'not_found'",
  "export const bounce = e => foldTranscriptEntryOutcome(e).kind === 'redirect'",
  'export const served = f => servedRecord(f) && isDeniedOrNotFoundFact(f)',
  'export const local = e => {',
  '  const o = foldTranscriptEntryOutcome(e)',
  "  return o.kind === 'redirect' || outcomeIsNotFound(o)",
  '}',
  '',
].join('\n')
const VIOLATING_ORACLE = [
  "export const gone = f => f.semanticOutcome === 'not_found'",
  "export const kept = f => 'denied' !== (f.semanticOutcome as string)",
  'export function kind(f) {',
  '  switch (f.semanticOutcome) {',
  "    case 'not_found':",
  '      return 1',
  '  }',
  '}',
  "export const witness = e => foldTranscriptEntryOutcome(e).kind === 'forbidden'",
  'export const passed = e => classOf(foldTranscriptEntryOutcome(e).kind)',
  'export const served = f => !isDeniedOrNotFoundFact(f)',
  'export const local = e => {',
  '  const o = foldTranscriptEntryOutcome(e)',
  "  return o.kind === 'not_found'",
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-bare-not-found-outcome',
  description:
    'decoded refusal outcomes (denied / not_found / unauthenticated / forbidden) are read only through the fact-graph ' +
    'refusal predicates, never a bare semanticOutcome compare or foldTranscriptEntryOutcome(...).kind read',
  check,
  fixtures: {
    clean: {
      [PREDICATES]:
        "export const decodesNotFound = f => f.semanticOutcome === 'not_found'\n" +
        "export const decodesDenied = f => f.semanticOutcome === 'denied'\n",
      'src/server/kernel/oracles/readback.ts': CLEAN_ORACLE,
    },
    violating: { 'src/server/kernel/oracles/readback.ts': VIOLATING_ORACLE },
  },
}
