/** The contract both sides of a parser shard check: the worker thread on its own shard, the builder on all of them. */
import { defineContract } from '../../core/contracts/index.ts'

/** Every file handed to a parser settles exactly once, as an extracted file or as a recorded failure. */
export const WORKER_SHARD_CONSERVED = defineContract(
  'discovery.code_graph.worker_shard_conserved',
  'hard_abort',
)
