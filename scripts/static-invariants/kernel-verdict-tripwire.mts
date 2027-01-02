/**
 * No non-kernel file under `src/` produces a confirmation verdict: the verdict tripwire of
 * `gen-kernel-manifest.ts --check` (`scripts/kernel-verdict-tripwire.ts`: same judge, same allowlist), run on every diff.
 *
 * The full `--check` builds a whole-repo `ts.Program`, so the worker self-check runs it only when a kernel file changed.
 * A tripwire hit is by definition in a file that is NOT kernel: branch after branch first heard of it from
 * `tests/check-contract-change-history.test.ts` on the merge train. This scan only parses, so it can run every time.
 *
 * A file in a kernel directory counts as kernel here even before the manifest is regenerated; a stale manifest stays
 * `--check`'s finding.
 */
import { formatVerdictTripwireViolation, judgeVerdictTripwire } from '../kernel-verdict-tripwire.ts'
import { kernelMembership } from '../kernel-manifest-membership.ts'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const KERNEL_FILE = 'src/server/kernel/oracles/listed.ts'
const MANIFEST = { 'scripts/kernel-manifest.json': `{"version":1,"files":["${KERNEL_FILE}"]}\n` }
const JUDGE = 'export function judge(): GuardVerdict { return read() }\n'

export const invariant: RepoInvariant = {
  id: 'kernel-verdict-tripwire',
  description:
    'only confirmation-kernel files produce verdicts (rename a non-verdict type off `*Verdict`)',
  check(ctx) {
    const { read, sourceFile } = ctx
    const tree = { files: ctx.files('src'), read, sourceFile }
    return judgeVerdictTripwire(tree, kernelMembership(ctx.root)).violations.map(
      formatVerdictTripwireViolation,
    )
  },
  fixtures: {
    violating: { ...MANIFEST, 'src/server/boundary/browser/guard.ts': JUDGE },
    clean: {
      ...MANIFEST,
      [KERNEL_FILE]: JUDGE,
      'src/server/kernel/oracles/not-yet-listed.ts': JUDGE,
      'src/server/boundary/browser/guard.ts':
        'export function guard(): GuardDecision { return read() }\n',
      'src/server/boundary/browser/guard.test.ts': JUDGE,
    },
  },
}
