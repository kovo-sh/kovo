/**
 * NO-FIRST-MATCH-PROBE-TAG: under `src/server`, no `.find` / `.findIndex` picks an exchange by `roleTag === 'probe'`.
 * A first match silently judges one of several tagged probes; `probeSlotOf` (`prove-probe-tag.ts`) closes the slot as
 * `none | one | ambiguous`, so each consumer says what several tags mean for it. Zero allowlist.
 *
 * Limit (syntactic): the tag must be compared with the string literal inside the callback; a tag held in a variable or
 * constant, or a predicate declared elsewhere, is not resolved.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const SCOPE = 'src/server'
const PICKERS: ReadonlySet<string> = new Set(['find', 'findIndex'])

const isRoleTag = (n: ts.Expression): boolean =>
  (ts.isPropertyAccessExpression(n) && n.name.text === 'roleTag') ||
  (ts.isIdentifier(n) && n.text === 'roleTag')
const isProbe = (n: ts.Expression): boolean => ts.isStringLiteralLike(n) && n.text === 'probe'

/** True when `n` holds a `roleTag === 'probe'` comparison (either operand order, `==` included). */
function comparesProbeTag(n: ts.Node): boolean {
  if (
    ts.isBinaryExpression(n) &&
    (n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
      n.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken) &&
    ((isRoleTag(n.left) && isProbe(n.right)) || (isProbe(n.left) && isRoleTag(n.right)))
  )
    return true
  return ts.forEachChild(n, c => comparesProbeTag(c) || undefined) ?? false
}

function firstMatchLines(sf: ts.SourceFile): number[] {
  const lines: number[] = []
  const visit = (n: ts.Node): void => {
    if (
      ts.isCallExpression(n) &&
      ts.isPropertyAccessExpression(n.expression) &&
      PICKERS.has(n.expression.name.text) &&
      n.arguments[0] !== undefined &&
      comparesProbeTag(n.arguments[0])
    )
      lines.push(sf.getLineAndCharacterOfPosition(n.expression.name.getStart(sf)).line + 1)
    n.forEachChild(visit)
  }
  visit(sf)
  return lines
}

const FIXTURE = `${SCOPE}/verify/coding-prove/settle.ts`

export const invariant: RepoInvariant = {
  id: 'no-first-match-probe-tag',
  description:
    "no .find / .findIndex on roleTag === 'probe' (probeSlotOf closes the slot by arity)",
  check(ctx) {
    const out: string[] = []
    for (const rel of ctx.files(SCOPE)) {
      if (!rel.endsWith('.ts')) continue
      const text = ctx.read(rel)
      if (!text.includes('roleTag') || !text.includes('probe') || !text.includes('.find')) continue
      for (const line of firstMatchLines(ctx.sourceFile(rel)))
        out.push(
          `${rel}:${line} picks the first \`probe\`-tagged exchange: read \`probeSlotOf\` (prove-probe-tag.ts) and ` +
            'handle `none`, `one` and `ambiguous`',
        )
    }
    return out
  },
  fixtures: {
    clean: {
      [FIXTURE]:
        "import { probeSlotOf } from './prove-probe-tag.ts'\n" +
        'const slot = probeSlotOf(xs)\n' +
        "const all = xs.filter(e => e.roleTag === 'probe')\n" +
        "const control = xs.find(e => e.roleTag === 'control')\n" +
        "const other = xs.find(e => e.roleTag !== 'probe')\n",
    },
    violating: {
      [FIXTURE]:
        "const a = xs.find(e => e.roleTag === 'probe')\n" +
        "const b = xs.findIndex(({ roleTag }) => 'probe' === roleTag)\n",
    },
  },
}
