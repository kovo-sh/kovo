/**
 * One job validator for a launch and `--append`: the per-job dispatch checks (agent-docs leases, the sync-kernel-review
 * reason + its SYNC_KERNEL_REVIEW_OPT_IN audit lines, the repeat-patch tripwire,
 * the Design-Jam sign-off origin) are called ONLY inside `scripts/lib/kovo-dispatch-job-validate.mts` (`validateDispatchJobs`), which kovo-dispatch.mjs (launch) and
 * planAppend (appender + runner pickup) both run. A direct call anywhere else under `scripts/` is a per-path copy that
 * lets the two paths drift again (three QA cycles shipped a check that ran at launch but not on `--append`).
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const VALIDATOR = 'scripts/lib/kovo-dispatch-job-validate.mts'
const CHECKS: ReadonlySet<string> = new Set([
  'assertAgentDocsDispatchLeases',
  'syncKernelReviewReasonProblem',
  'syncKernelReviewOptInLines',
  'assertJamSignoffOrigin',
  'admitAppendSignoffOrigin',
  'assertRepeatPatchTripwire',
])
const SOURCE = /\.(?:mts|mjs|ts|js)$/

/** The called name of `n` (`f(...)` or `x.f(...)`), or null. */
function calleeName(n: ts.CallExpression): string | null {
  const e = n.expression
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  return null
}

const VALIDATOR_OK = `import { assertJamSignoffOrigin } from './kovo-dispatch-signoff.mts'
export function validateDispatchJobs(jobs, o) {
  assertJamSignoffOrigin(jobs, o)
}
`
const LAUNCH_OK = `import { validateDispatchJobs } from './lib/kovo-dispatch-job-validate.mts'
validateDispatchJobs(opts.jobs, { origin: { kind: 'launch' } })
`

export const invariant: RepoInvariant = {
  id: 'dispatch-job-checks-single-validator',
  description:
    'per-job dispatch checks run only inside validateDispatchJobs (launch and --append share it)',
  check(ctx) {
    const out: string[] = []
    for (const rel of ctx.files('scripts')) {
      if (rel === VALIDATOR || !SOURCE.test(rel) || rel.startsWith('scripts/static-invariants/'))
        continue
      const text = ctx.read(rel)
      if (![...CHECKS].some(name => text.includes(name))) continue
      const sf = ctx.sourceFile(rel)
      const visit = (n: ts.Node): void => {
        const name = ts.isCallExpression(n) ? calleeName(n) : null
        if (name !== null && CHECKS.has(name)) {
          const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
          out.push(`${rel}:${line}: ${name}(...) called outside ${VALIDATOR}`)
        }
        ts.forEachChild(n, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: { [VALIDATOR]: VALIDATOR_OK, 'scripts/kovo-dispatch.mjs': LAUNCH_OK },
    violating: {
      [VALIDATOR]: VALIDATOR_OK,
      'scripts/kovo-dispatch.mjs': LAUNCH_OK,
      'scripts/lib/kovo-dispatch-dag-inbox.mts':
        "import { syncKernelReviewReasonProblem } from './kovo-dispatch-sync-kernel-review.mts'\n" +
        'const problem = syncKernelReviewReasonProblem({ jobs })\n',
    },
  },
}
