/**
 * The ONE coding-worker validation contract rendered into every coding prompt surface (dispatch-worker velocity
 * preamble, kovo-dispatch seam preamble, claude-hooks block message, backlog / P0 / fuzzer brief generators).
 *
 * Coding sessions run `scripts/worker-self-check.sh --fix` (~15s: oxfmt --fix, incremental tsc, changed/impacted
 * tests, kernel purity/manifest on kernel diffs) and never the unsharded `worker-gate.sh --preflight`: the sharded
 * pre-enqueue check runs the full repo guards + impacted suites right after the worker exits. `worker-gate.sh`
 * itself stays for CI / manual / repair / merge-train callers.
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
