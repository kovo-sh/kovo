/**
 * QA c60-481b8fb72b (guard leak after c60-7c632de649): the REST envelope decode reads `semanticOutcome: 'not_found'` on
 * a served `2xx` whose body still returns the record beside an `error` / `errors[]` NOT_FOUND member. Every bare reader
 * of that decode then decided on its own whether to also weigh status, substance or canary presence, and three credited
 * a served record as gone (an RBAC delete readback, a committed write read as refused, a canary-delete readback).
 *
 * The not-found reading lives in ONE module, `src/server/kernel/fact-graph/predicates.ts`: credit polarity asks
 * `isNotFoundOutcome(fact)`, veto / gate polarity asks `mayBeNotFoundOutcome(fact)`. Flagged under `src/`: any
 * `==` / `===` / `!=` / `!==` comparison of a `semanticOutcome` member against the literal `'not_found'`, and any
 * `case 'not_found':` of a `switch` over a `semanticOutcome` member (AST, comments and strings ignored).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ROOT = 'src'
const PREDICATES = 'src/server/kernel/fact-graph/predicates.ts'
const MEMBER = 'semanticOutcome'
const NOT_FOUND = 'not_found'
const SOURCE_EXTS = ['.ts', '.tsx', '.mts', '.cts'] as const
const EQUALITY: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
])

const unwrap = (n: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(n) || ts.isNonNullExpression(n) || ts.isAsExpression(n)
    ? unwrap(n.expression)
    : n
const isOutcomeMember = (raw: ts.Expression): boolean => {
  const n = unwrap(raw)
  if (ts.isPropertyAccessExpression(n)) return n.name.text === MEMBER
  if (ts.isElementAccessExpression(n))
    return ts.isStringLiteralLike(n.argumentExpression) && n.argumentExpression.text === MEMBER
  return ts.isIdentifier(n) && n.text === MEMBER
}
const isNotFoundLiteral = (raw: ts.Expression): boolean => {
  const n = unwrap(raw)
  return ts.isStringLiteralLike(n) && n.text === NOT_FOUND
}

function bareReadLines(sf: ts.SourceFile): number[] {
  const out: number[] = []
  const at = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const visit = (n: ts.Node): void => {
    if (
      ts.isBinaryExpression(n) &&
      EQUALITY.has(n.operatorToken.kind) &&
      ((isOutcomeMember(n.left) && isNotFoundLiteral(n.right)) ||
        (isNotFoundLiteral(n.left) && isOutcomeMember(n.right)))
    )
      out.push(at(n))
    if (ts.isSwitchStatement(n) && isOutcomeMember(n.expression))
      for (const clause of n.caseBlock.clauses)
        if (ts.isCaseClause(clause) && isNotFoundLiteral(clause.expression)) out.push(at(clause))
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files(ROOT)) {
    if (!SOURCE_EXTS.some(ext => rel.endsWith(ext)) || rel === PREDICATES) continue
    const text = ctx.read(rel)
    if (!text.includes(MEMBER) || !text.includes(NOT_FOUND)) continue
    for (const line of bareReadLines(ctx.sourceFile(rel)))
      out.push(
        `${rel}:${line} bare \`${MEMBER}\` 'not_found' read: a served 2xx may decode not_found beside its record; ` +
          `credit through isNotFoundOutcome(fact), veto / gate through mayBeNotFoundOutcome(fact) (${PREDICATES})`,
      )
  }
  return out
}

const CLEAN_ORACLE = [
  "import { isNotFoundOutcome, mayBeNotFoundOutcome } from '../fact-graph/predicates.ts'",
  "/** Doc comments may say semanticOutcome === 'not_found' freely. */",
  'export const gone = f => isNotFoundOutcome(f)',
  'export const veto = f => mayBeNotFoundOutcome(f)',
  "export const denied = f => f.semanticOutcome === 'denied'",
  "export const label = \"f.semanticOutcome === 'not_found'\"",
  "export const other = f => f.outcome.kind === 'not_found'",
  '',
].join('\n')
const VIOLATING_ORACLE = [
  "export const gone = f => f.semanticOutcome === 'not_found'",
  "export const kept = f => 'not_found' !== (f.semanticOutcome as string)",
  'export function kind(f) {',
  '  switch (f.semanticOutcome) {',
  "    case 'not_found':",
  '      return 1',
  '  }',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-bare-not-found-outcome',
  description:
    "the decoded not_found outcome is read only through isNotFoundOutcome / mayBeNotFoundOutcome, never a bare 'not_found' compare",
  check,
  fixtures: {
    clean: {
      [PREDICATES]: "export const mayBeNotFoundOutcome = f => f.semanticOutcome === 'not_found'\n",
      'src/server/kernel/oracles/readback.ts': CLEAN_ORACLE,
    },
    violating: { 'src/server/kernel/oracles/readback.ts': VIOLATING_ORACLE },
  },
}
