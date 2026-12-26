/** The recall contract cells on the virtual clock, one auto-discovered shard of the seeds (`recall-contracts-shards.ts`). */
import { defineVirtualShard } from './recall-contracts-shards.ts'

defineVirtualShard(import.meta.url)
