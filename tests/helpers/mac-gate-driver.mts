/**
 * One sharded merge gate (mac-gate-rig.ts): the real engine and production deps, but for the selection and its plan, which
 * the rig writes. It reads its environment from `process.env`, as the merge train's own process does.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { LOCAL_SHARD_HOST } from '../../scripts/lib/gate-batch-dispatch.mts'
import { DEFAULT_SHARD_REQUEST } from '../../scripts/lib/merge-batch-shard-request.mts'
import {
  defaultShardedGateDeps,
  type FirstShard,
  runShardedRemoteGate,
  type ShardedGateResult,
  spawnShardProcess,
} from '../../scripts/lib/remote-sharded-gate.mts'

export interface DriverRequest {
  readonly repo: string
  readonly base: string
  readonly tip: string
  readonly logPath: string
  readonly heads: readonly (readonly string[])[]
  readonly batches: readonly (readonly string[])[]
  /** The gate's own planner cuts `heads` and `batches`; what it planned is written to `<logPath>.plan.json`,
   *  with the nodes that were leased then. */
  readonly ownPlan: boolean
  /** Checkout of the coordinator's own shard 1, for a gate that starts without a pool node; null: it has none. */
  readonly local: string | null
}

const local = (cwd: string): FirstShard => ({
  kind: 'local',
  node: { name: 'local', host: LOCAL_SHARD_HOST, leaseId: '', capacity: 1 },
  spawn: (cmd, logPath) =>
    spawnShardProcess(['bash', '-c', cmd], logPath, { cwd, env: { KOVO_POOL_NODE: 'local' } }),
  release: () => {},
})

export async function runMacGate(
  o: DriverRequest,
  spawnShard: typeof spawnShardProcess,
): Promise<ShardedGateResult | null> {
  const files = [...o.heads, ...o.batches].flat()
  const deps = defaultShardedGateDeps()
  return runShardedRemoteGate(
    {
      repo: o.repo,
      baseSha: o.base,
      tipSha: o.tip,
      baseRef: 'main',
      label: 'batch',
      logPath: o.logPath,
      gateCmd: 'bash scripts/worker-gate.sh',
      timingsPath: `${o.logPath}.timings.json`,
      priorityLane: 'landing',
      shardRequest: DEFAULT_SHARD_REQUEST,
      dropped: null,
      placeFirst: async () =>
        o.local === null ? { kind: 'unavailable', host: 'none', rc: 75 } : local(o.local),
    },
    {
      ...deps,
      spawnShard,
      selectFiles: async () => ({
        kind: 'selected',
        lane: 'graph',
        reason: 'graph',
        files,
        total: files.length,
        buildConsumers: [],
      }),
      // A plan the rig wrote is for all of its shards, and they share the queue with the machine.
      shardsBeside: (req, capacities, selection, held) =>
        o.ownPlan
          ? deps.shardsBeside(req, capacities, selection, held)
          : { shards: capacities.length, leaveUntilMs: null },
      planShards: async (req, capacities, selection, held) => {
        if (o.ownPlan) {
          const plan = await deps.planShards(req, capacities, selection, held)
          const ledger = readFileSync(process.env.KOVO_POOL_LEASES_PATH ?? '', 'utf8')
          const { leases } = JSON.parse(ledger) as { leases: { node: string }[] }
          const leased = leases.map(l => l.node).sort()
          writeFileSync(`${o.logPath}.plan.json`, JSON.stringify({ ...plan, leased }))
          return plan
        }
        const k = capacities.length
        return {
          kind: 'planned',
          lane: 'graph',
          reason: 'graph',
          files: files.length,
          total: files.length,
          lists: Object.fromEntries(capacities.map((_, i) => [`${i + 1}/${k}`, o.heads[i] ?? []])),
          batches: [...o.heads.slice(k), ...o.batches],
        }
      },
    },
  )
}
