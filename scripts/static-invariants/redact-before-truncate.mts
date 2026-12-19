/**
 * Redact-before-truncate for the GitHub repo sync pipeline, static half of `tests/redact-before-truncate.test.ts`
 * (the cut-position leak sweeps stay runtime tests there): repo sync sources never pass an already-sliced argument
 * (`slice` / `substring` / `subarray` anywhere in the argument, outside a nested function) to `redact` /
 * `redactExactValues`. Slicing before exact-value redaction can split a secret so the matcher no longer recognizes
 * the partial and it leaks.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const FILES = [
  'src/server/remediation/github-repo-sync-git.ts',
  'src/server/remediation/github-repo-sync-clone.ts',
  'src/server/remediation/github-repo-sync-workspace.ts',
  'src/server/remediation/github-repo-sync-walk.ts',
] as const
const REDACTORS: ReadonlySet<string> = new Set(['redact', 'redactExactValues'])
const TRUNCATORS: ReadonlySet<string> = new Set(['slice', 'substring', 'subarray'])

const containsTruncation = (node: ts.Node): boolean =>
  (ts.isCallExpression(node) &&
    ts.isPropertyAccessExpression(node.expression) &&
    TRUNCATORS.has(node.expression.name.text)) ||
  (!ts.isFunctionLike(node) && ts.forEachChild(node, containsTruncation) === true)

const CLEAN =
  'export const out = redactThenTruncate(text, secrets, cap, redact)\nredact(text, secrets).slice(0, cap)\n'

export const invariant: RepoInvariant = {
  id: 'redact-before-truncate',
  description: 'repo sync sources never redact an already-truncated slice',
  check(ctx) {
    const out: string[] = []
    for (const file of FILES) {
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node): void => {
        const arg =
          ts.isCallExpression(node) &&
          ts.isIdentifier(node.expression) &&
          REDACTORS.has(node.expression.text)
            ? node.arguments[0]
            : undefined
        if (arg && containsTruncation(arg))
          out.push(
            `${file}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}: redaction input is an already-truncated slice`,
          )
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: Object.fromEntries(FILES.map(f => [f, CLEAN])),
    violating: {
      ...Object.fromEntries(FILES.map(f => [f, CLEAN])),
      [FILES[1]]: 'const line = redactExactValues(stderr.slice(0, 4096), secrets)\n',
    },
  },
}
