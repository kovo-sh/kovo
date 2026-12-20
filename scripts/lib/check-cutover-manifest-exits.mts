/**
 * `scripts/check-cutover-manifest.mts` exit vocabulary, declared apart from the checker so a caller that grades the
 * checker's exit (host-deliverable-gate.mts) imports only this declaration, never the checker's import graph.
 *
 * 0 every deliverable rule holds, 1 a rule failed (the deliverable's own verdict on the branch), 2 usage / an
 * unreadable brief / the checker itself threw (no verdict on the branch). The fixed fault table (75 host fault, a
 * signal, a timeout) never reaches a verdict either (merge-infra-verdict.mts exitFault).
 */
import { gateExits } from './merge-infra-verdict.mts'

/** The checker's own "no verdict" exit: usage, an unreadable brief, or a throw inside the checker. */
export const CUTOVER_MANIFEST_SETUP_EXIT = 2

/** The checker's exit vocabulary: callers grade its exit through this declaration, never a local guess. */
export const CUTOVER_MANIFEST_EXITS = gateExits({
  verdicts: { 0: 'pass', 1: 'fail' },
  faults: { setup: CUTOVER_MANIFEST_SETUP_EXIT },
})
