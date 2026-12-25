/**
 * NO-RAW-REVIEW-QUESTION-FALLBACK: what a review argues is the closed `ReviewQuestion` union (`verdict-facts-shared.ts`),
 * resolved from `oracle: string | null` by `reviewedQuestionOf` alone and read through one exhaustive switch
 * (`reviewTermsOf`). In the review modules a violation is:
 *   - `retired-name`: `anonVetoScopeOf` / `AnonVetoScope` / `UNSPECIFIED_CLASS`, the loose scope strings it replaced;
 *   - `raw-class-default`: an absent oracle or class spelled as a default one (`oracle ?? 'unspecified'`,
 *     `oracle || FALLBACK`, `oracle === null ? 'bola' : oracle`). Falling back to another stated oracle
 *     (`oracle ?? lead.oracle`), to `null` or to the name of a union arm (`UNSPECIFIED.kind`) is no
 *     default, nor is renaming a stated one.
 *
 * Limit (syntactic): only an expression named `oracle` or `vulnClass` is recognized as a stated class.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const SCOPE = 'src/server/verify/policy-corroboration'
const CONSUMERS = [
  'src/server/engine/coding-swarm/kovo-board-command.ts',
  'src/server/verify/leads/lead-admission.ts',
] as const
const RETIRED: ReadonlySet<string> = new Set([
  'anonVetoScopeOf',
  'AnonVetoScope',
  'UNSPECIFIED_CLASS',
])
const CLASS_NAMES: ReadonlySet<string> = new Set(['oracle', 'vulnClass'])

/** The last name of `a.b.c` or `c`; `null` for any other expression. */
function lastNameOf(wrapped: ts.Expression): string | null {
  const e = unwrapExpression(wrapped)
  if (ts.isIdentifier(e)) return e.text
  return ts.isPropertyAccessExpression(e) ? e.name.text : null
}
const isClass = (e: ts.Expression): boolean => CLASS_NAMES.has(lastNameOf(e) ?? '')

const isAbsent = (e: ts.Expression): boolean =>
  unwrapExpression(e).kind === ts.SyntaxKind.NullKeyword || lastNameOf(e) === 'undefined'

/** Whether `e`, standing in for an absent class, names a default one. */
const isDefaultClass = (e: ts.Expression): boolean =>
  !isAbsent(e) && !isClass(e) && lastNameOf(e) !== 'kind'

/** Whether a condition asks if a class is stated at all: `oracle`, `!oracle`, or a comparison with `null` / `undefined`. */
function testsAbsence(condition: ts.Expression): boolean {
  const test = unwrapExpression(condition)
  if (ts.isPrefixUnaryExpression(test)) return isClass(test.operand)
  if (!ts.isBinaryExpression(test)) return isClass(test)
  const sides = [test.left, test.right]
  return sides.some(isClass) && sides.some(isAbsent)
}

function violationOf(n: ts.Node): string | null {
  if (ts.isIdentifier(n) && RETIRED.has(n.text)) return 'retired-name'
  if (ts.isBinaryExpression(n)) {
    const op = n.operatorToken.kind
    const falls = op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken
    return falls && isClass(n.left) && isDefaultClass(n.right) ? 'raw-class-default' : null
  }
  if (!ts.isConditionalExpression(n)) return null
  const [yes, no] = [n.whenTrue, n.whenFalse]
  // `oracle === null ? <default> : oracle`, or its mirror: one branch is the class whose absence is tested.
  const swaps =
    testsAbsence(n.condition) &&
    ((isClass(no) && isDefaultClass(yes)) || (isClass(yes) && isDefaultClass(no)))
  return swaps ? 'raw-class-default' : null
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of [...ctx.files(SCOPE), ...CONSUMERS]) {
    if (!rel.endsWith('.ts')) continue
    const sf = ctx.sourceFile(rel)
    const visit = (n: ts.Node): void => {
      const shape = violationOf(n)
      if (shape !== null) {
        const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
        out.push(
          `${rel}:${line} ${shape} \`${n.getText(sf)}\`: pass the \`string | null\` class to reviewedQuestionOf and ` +
            'switch on the ReviewQuestion arm (reviewTermsOf)',
        )
      }
      n.forEachChild(visit)
    }
    visit(sf)
  }
  return out
}

const CLEAN = {
  [`${SCOPE}/intake.ts`]:
    'export const termsOf = (p: Post) => reviewTermsOf(reviewedQuestionOf(p.oracle))\n' +
    'export const labelOf = (oracle: string | null) => (oracle === null ? UNSPECIFIED.kind : oracle)\n' +
    "export const shown = (oracle: string) => (oracle === EXPLORE ? 'access_control' : oracle)\n",
  [CONSUMERS[0]]:
    'const anchor = { oracle: oracle ?? lead.oracle }\n' +
    "const reviewed = `${factScopeOf(oracle)}${oracle === null ? ' (no --oracle)' : ''}`\n",
  [CONSUMERS[1]]: 'const refutable = publicServeRefutes(snapshot)\n',
}

export const invariant: RepoInvariant = {
  id: 'no-raw-review-question-fallback',
  description:
    'review modules resolve an absent class through the closed ReviewQuestion union, never a default class string',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [`${SCOPE}/loose.ts`]:
        "const classOf = (p: Post) => p.oracle ?? 'unspecified'\n" +
        "const labelOf = (oracle: string | null) => (oracle === null ? 'bola' : oracle)\n" +
        'const veto = anonVetoScopeOf(snapshot)\n',
    },
  },
}
