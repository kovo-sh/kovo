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
 *     compared against a non-refusal literal (`.kind === 'redirect'`).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'src'
const PREDICATES = 'src/server/kernel/fact-graph/predicates.ts'
const TYPED_OUTCOME = 'src/server/kernel/support/typed-outcome.ts'
const MEMBER = 'semanticOutcome'
const FOLD = 'foldTranscriptEntryOutcome'
const REFUSALS: ReadonlySet<string> = new Set(['denied', 'not_found', 'unauthenticated', 'forbidden'])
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
/** `foldTranscriptEntryOutcome(...).kind` (optional chain / parens / non-null / casts unwrapped). */
const isFoldKindRead = (n: ts.Node): n is ts.PropertyAccessExpression => {
  if (!ts.isPropertyAccessExpression(n) || n.name.text !== 'kind') return false
  const call = unwrapExpression(n.expression)
  return (
    ts.isCallExpression(call) &&
    ts.isIdentifier(unwrapExpression(call.expression)) &&
    (unwrapExpression(call.expression) as ts.Identifier).text === FOLD
  )
}
/** The fold-kind read is only compared against a non-refusal literal (`.kind === 'redirect'`). */
const comparedToNonRefusal = (read: ts.Node): boolean => {
  let child: ts.Node = read
  let p = read.parent
  while (p && (ts.isParenthesizedExpression(p) || ts.isNonNullExpression(p) || ts.isAsExpression(p)))
    [child, p] = [p, p.parent]
  if (!p || !ts.isBinaryExpression(p) || !EQUALITY.has(p.operatorToken.kind)) return false
  const other = p.left === child ? p.right : p.left
  const lit = literalOf(other)
  return lit !== null && !REFUSALS.has(lit)
}

type BareRead = { readonly line: number; readonly kind: 'outcome' | 'fold' }

function bareReads(sf: ts.SourceFile, foldScope: boolean): BareRead[] {
  const out: BareRead[] = []
  const at = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const visit = (n: ts.Node): void => {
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
    `the typed-outcome predicates, never a bare refusal kind`,
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files(ROOT)) {
    if (!SOURCE_EXTS.some(ext => rel.endsWith(ext)) || rel === PREDICATES) continue
    const text = ctx.read(rel)
    const outcomeScope = text.includes(MEMBER) && [...REFUSALS].some(r => text.includes(r))
    const foldScope = rel !== TYPED_OUTCOME && text.includes(FOLD)
    if (!outcomeScope && !foldScope) continue
    for (const r of bareReads(ctx.sourceFile(rel), foldScope))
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
