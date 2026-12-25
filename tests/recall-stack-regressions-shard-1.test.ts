/** Recall stack regressions, shard 1: see `tests/helpers/tp-scenarios/recall-stack-table.ts`. */
import { defineRecallStackShard } from './helpers/tp-scenarios/recall-stack-table.ts'

await defineRecallStackShard(import.meta.url)
