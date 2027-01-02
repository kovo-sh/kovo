import { GATE_GIT_READ_FAILED_EXIT } from './gate-git.mts'
import { gateExits } from './merge-infra-verdict.mts'

/**
 * `scripts/check-kernel-review.ts`'s exit vocabulary (every mode): 0 ok, 1 violation. 2 (usage, kernel-review-cli.ts) and 3
 * (gate-git.mts: a verdict-bearing git read failed) name no verdict; callers grade the exit through this declaration,
 * never a local 0 / nonzero guess.
 */
export const CHECK_KERNEL_REVIEW_EXITS = gateExits({
  verdicts: { 0: 'pass', 1: 'fail' },
  faults: { usage: 2, gitRead: GATE_GIT_READ_FAILED_EXIT },
})
