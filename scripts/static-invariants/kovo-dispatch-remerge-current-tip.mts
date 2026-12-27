/**
 * Re-merge follows the CURRENT tip, static half of `tests/kovo-dispatch-remerge-current-tip.test.ts` (the temp-repo
 * train behaviour stays a runtime test there): the merge train's ticket `wait(branch, sha)` is reached only inside
 * `enqueueTip` with the freshly rev-parsed tip, and no dispatcher resumes a pin-keyed `mergeTrain.resume`.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const QUEUE = 'scripts/lib/merge-train-dag-train.mts'
const DISPATCHERS = [
  'scripts/kovo-dispatch.mjs',
  'scripts/lib/kovo-dispatch-auto-repair.mts',
  'scripts/lib/kovo-dispatch-dag.mjs',
  'scripts/lib/kovo-dispatch-dag-cmd.mts',
  'scripts/lib/kovo-dispatch-dag-landing.mts',
  'scripts/lib/kovo-dispatch-dag-red-main.mts',
  'scripts/lib/kovo-dispatch-dag-repair.mts',
  'scripts/lib/kovo-dispatch-execute.mts',
  'scripts/lib/kovo-dispatch-target-landing.mts',
  'scripts/lib/merge-train-land.mts',
] as const
const REV_PARSE =
  /const \{ out: sha \} = gitOut\(repo, \['rev-parse', '--verify', `refs\/heads\/\$\{branch\}\^\{commit\}`\]\)/
const PIN_RESUME = /\.resume\(branch\)|mergeTrain\??\.resume\b/

function enclosingBinding(n: ts.Node): string | null {
  for (let c: ts.Node | undefined = n.parent; c; c = c.parent)
    if (ts.isVariableDeclaration(c) && ts.isIdentifier(c.name)) return c.name.text
  return null
}

const QUEUE_OK = `export function createDagMergeTrain(repo) {
  const enqueueTip = branch => {
    const { out: sha } = gitOut(repo, ['rev-parse', '--verify', \`refs/heads/\${branch}^{commit}\`])
    return wait(branch, sha)
  }
  return { enqueueTip }
}
`
const DISPATCH_OK = 'await mergeTrain.enqueueTip(branch)\n'

export const invariant: RepoInvariant = {
  id: 'kovo-dispatch-remerge-current-tip',
  description:
    'merge-train ticket waits run only in enqueueTip on the rev-parsed tip; no pin-keyed resume',
  check(ctx) {
    const out: string[] = []
    const sf = ctx.sourceFile(QUEUE)
    const calls: string[] = []
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === 'wait')
        calls.push(`${enclosingBinding(n)}(${n.arguments[1]?.getText(sf) ?? ''})`)
      ts.forEachChild(n, visit)
    }
    visit(sf)
    if (calls.length !== 1 || calls[0] !== 'enqueueTip(sha)')
      out.push(`${QUEUE}: wait sites must be exactly [enqueueTip(sha)], got [${calls.join(', ')}]`)
    const body = sf.statements
      .filter(s => ts.isFunctionDeclaration(s) && s.name?.text === 'createDagMergeTrain')
      .map(s => s.getText(sf))
      .join('')
    if (!REV_PARSE.test(body))
      out.push(`${QUEUE}: createDagMergeTrain must rev-parse the branch tip`)
    if (/\bresume:/.test(ctx.read(QUEUE))) out.push(`${QUEUE} exposes a pin-keyed resume`)
    for (const rel of DISPATCHERS)
      if (PIN_RESUME.test(ctx.read(rel))) out.push(`${rel} calls a pin-keyed mergeTrain.resume`)
    return out
  },
  fixtures: {
    clean: { [QUEUE]: QUEUE_OK, ...Object.fromEntries(DISPATCHERS.map(f => [f, DISPATCH_OK])) },
    violating: {
      [QUEUE]: `${QUEUE_OK}const resumePinned = (branch, pinned) => wait(branch, pinned)\nexport const api = { resume: resumePinned }\n`,
      ...Object.fromEntries(DISPATCHERS.map(f => [f, DISPATCH_OK])),
      [DISPATCHERS[0]]: 'await mergeTrain.resume(branch)\n',
    },
  },
}
