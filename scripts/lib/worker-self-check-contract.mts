/**
 * The ONE coding-worker validation contract rendered into every coding prompt surface (dispatch-worker velocity
 * preamble, kovo-dispatch seam preamble, claude-hooks block message, backlog / P0 / fuzzer brief generators).
 *
 * Coding sessions run `scripts/worker-self-check.sh --fix` (~60-90s measured: oxfmt --fix, incremental tsc,
 * changed/impacted tests, kernel purity/manifest on kernel diffs, the pre-enqueue static ratchets) and never the
 * unsharded `worker-gate.sh --preflight`: the sharded pre-enqueue check runs the full repo guards + impacted suites
 * right after the worker exits. `worker-gate.sh` itself stays for CI / manual / repair / merge-train callers.
 */

export const WORKER_SELF_CHECK_SCRIPT = 'scripts/worker-self-check.sh'
export const WORKER_SELF_CHECK_COMMAND = `bash ${WORKER_SELF_CHECK_SCRIPT} --fix`

/** What the self-check covers (one phrase, shared so prompts never drift from the script). */
export const WORKER_SELF_CHECK_SCOPE =
  'oxfmt --fix, incremental tsc, changed/impacted tests, kernel purity/manifest on kernel diffs'

/** Bans the unsharded preflight inside a coding session. */
export const NO_IN_SESSION_PREFLIGHT_RULE =
  'Do NOT run the unsharded `bash scripts/worker-gate.sh --preflight` (or the full gate) inside a coding session: ' +
  'the sharded pre-enqueue check runs every repo guard + impacted suite right after you exit.'

/** Bans wall-time-burning poll loops inside coding turns. */
export const NO_POLL_LOOP_RULE =
  'Never run backgrounded `sleep` > 15s or `until grep` polling loops inside coding turns.'

/** Markdown bullet for brief `## Verification` sections. */
export const WORKER_SELF_CHECK_VERIFICATION_LINE =
  `- \`${WORKER_SELF_CHECK_COMMAND}\` (${WORKER_SELF_CHECK_SCOPE}); never the unsharded ` +
  '`worker-gate.sh --preflight` in the coding session.'

/** Honest measured wall time + how to run it so Bash's 120s default timeout never kills it mid-check. */
export const WORKER_SELF_CHECK_RUNTIME_RULE =
  `\`${WORKER_SELF_CHECK_COMMAND}\` takes ~60-90s: run it with Bash \`timeout: 600000\` or in the background ` +
  '(the 120s default kills it). It already runs the impacted tests + static checks: run it ONCE before exit. A final ' +
  '`INCONCLUSIVE` line (static ratchets exit 75 = no verdict, deferred to the merge gate) is neither a pass nor a ' +
  'failure: commit and hand off; never rerun or sleep-poll it.'

/** The repo's only test runner (workers kept trying a runner this repo does not have). */
export const NODE_TEST_RUNNER_RULE =
  'This repo uses `node --test <file>` (NEVER `npx vitest run`): while iterating, run targeted `node --test` on the ' +
  'test files you edit.'

/** Checks the coordinator / pre-enqueue already run against the true base: never re-run them by hand. */
export const COORDINATOR_OWNED_CHECKS_RULE =
  'Do NOT manually re-run coordinator-owned `--base main` checks (`check-contract-change`, `check-kis-flips`, ' +
  '`check-kernel-review`, `check-verdict-flip`, provenance): pre-enqueue runs them on the true base, ' +
  'and the self-check already runs the TP-twin part of `check-kernel-review`.'

/** Paths whose suites `scripts/sim-gate.sh` runs, and the kernel, transport and prove host those suites drive. */
const SIM_GATE_PATH_PREFIXES: readonly string[] = Object.freeze([
  'tests/sim/',
  'tests/kernel-prop/',
  'tests/chaos/',
  'tests/stateful-sim-',
  'src/server/kernel/',
  'src/server/boundary/transport/',
  'src/server/verify/coding-prove/',
  'scripts/sim-gate.sh',
])

/** The conditional sim-gate validation step. */
export const SIM_GATE_STEP =
  '`bash scripts/sim-gate.sh` ONLY when the diff touches ' +
  `${SIM_GATE_PATH_PREFIXES.map(p => `\`${p}\``).join(', ')} (skip it otherwise)`
