/**
 * `scripts/proof-gt-replay.mts` exit vocabulary, declared apart from the replay so a caller that grades the replay's
 * exit imports only this declaration, never the replay's kernel import graph (worker -> cassette -> kernel sources).
 *
 * 0 ok, 1 gate failure (`--fail-on-fp`, or broken pair accounting, which fails with no opt-in flag), 2 the replayed tree's own kernel threw on a
 * well-formed cassette (a verdict on that tree), 64 usage, 75 host fault (no verdict on the tree).
 */
import { gateExits, INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'

/** Exit code the replay returns on a CLI usage error. */
export const PROOF_GT_REPLAY_USAGE_EXIT = 64

/** This replay's exit vocabulary: callers grade its exit through this declaration, never a local guess. */
export const PROOF_GT_REPLAY_EXITS = gateExits({
  verdicts: { 0: 'pass', 1: 'fail', 2: 'kernel_threw' },
  faults: { usage: PROOF_GT_REPLAY_USAGE_EXIT, host: INFRA_FAULT_EXIT },
})
