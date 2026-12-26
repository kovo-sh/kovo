/** The recall contract cells over real sockets, one auto-discovered shard of the seeds (`recall-contracts-shards.ts`). */
import { defineLoopbackShard } from './recall-contracts-shards.ts'

defineLoopbackShard(import.meta.url)
