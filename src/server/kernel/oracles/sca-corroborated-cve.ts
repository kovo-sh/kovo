/**
 * Re-export shim (`scripts/path-moves.d/lkd-w0b-sca-witness-shim.json`): the SCA evaluator is deleted, and the witness brand
 * lives in `support/host-exchange-witness.ts`. The pre-enqueue clean-twin gate runs the BASE commit's fuzzer over a
 * branch's `src`, and that fuzzer still imports this path until the commit deleting the evaluator is itself the base.
 */
export { createHostVerifiedExchangeWitness } from '../support/host-exchange-witness.ts'
