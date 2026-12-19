/**
 * Per-commit `Parity-case:` requirement shared by every repair brief whose branch touches the confirmation kernel
 * (merge-bounce, bounded / preflight, kernel-review revision and post-merge P0 briefs).
 *
 * The merge gate (`scripts/check-contract-change.ts`) replays the parity gate on EACH non-merge commit, so a repair,
 * refactor or fixup commit that edits a kernel file without its own trailer bounces the whole branch. The brief only
 * states the rule: it never copies a trailer value from earlier commits, because a trailer must vouch for the kernel
 * change that commit actually exercises.
 */
export const KERNEL_PARITY_CASE_BRIEF_LINES: readonly string[] = Object.freeze([
  '## Per-commit `Parity-case:` trailer (kernel commits)',
  '- The merge gate (`node scripts/check-contract-change.ts --base main`) replays the parity gate on EVERY commit:',
  '  each commit that touches `src/server/kernel/**` (or any `scripts/kernel-manifest.json` member), including',
  '  repair, refactor and fixup commits, must carry its own accurate `Parity-case: <case-id>` trailer naming the',
  '  `tests/parity/corpus/*.json` case(s) whose `covers.files` cover the kernel files THAT commit changes and whose',
  '  probes actually exercise that change.',
  '- Never copy a `Parity-case:` trailer mechanically from an earlier commit or another branch: choose the case(s)',
  "  by reading their `covers.files` and probes against this commit's kernel change.",
  '- Before you exit, `bash scripts/worker-self-check.sh --fix` runs the same per-commit check on your commits.',
])
