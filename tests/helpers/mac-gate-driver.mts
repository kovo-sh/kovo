/**
 * One sharded merge gate in a process of its own (mac-gate-rig.ts): the real engine and production deps, but for the
 * selection and its plan, which the rig writes. `node mac-gate-driver.mts <request.json>` prints the gate's result.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { LOCAL_SHARD_HOST } from '../../scripts/lib/gate-batch-dispatch.mts'
import { kernelClearOf } from '../../scripts/lib/gate-kernel-clear.mts'
import { DEFAULT_SHARD_REQUEST } from '../../scripts/lib/merge-batch-shard-request.mts'
import {
  defaultShardedGateDeps,
  type FirstShard,
  runShardedRemoteGate,
  spawnShardProcess,
} from '../../scripts/lib/remote-sharded-gate.mts'

export interface DriverRequest {
  readonly repo: string
  readonly base: string
  readonly tip: string
  readonly logPath: string
  readonly heads: readonly (readonly string[])[]
  readonly batches: readonly (readonly string[])[]
  /** The gate's own planner cuts `heads` and `batches`; what it planned is written to `<logPath>.plan.json`. */
  readonly ownPlan: boolean
  /** `read`: the real selection says which tests are clear of the kernel; `missing`: the plan has no such answer. */
  readonly kernelReach: 'read' | 'missing'
  /** Checkout of the coordinator's own shard 1, for a gate that starts without a pool node; null: it has none. */
  readonly local: string | null
}

const o = JSON.parse(readFileSync(process.argv[2] ?? '', 'utf8')) as DriverRequest
const files = [...o.heads, ...o.batches].flat()
const local = (cwd: string): FirstShard => ({
  kind: 'local',
  node: { name: 'local', host: LOCAL_SHARD_HOST, leaseId: '', capacity: 1 },
  spawn: (cmd, logPath) =>
    spawnShardProcess(['bash', '-c', cmd], logPath, { cwd, env: { KOVO_POOL_NODE: 'local' } }),
  release: () => {},
})
const deps = defaultShardedGateDeps()
const result = await runShardedRemoteGate(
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
    selectFiles: async () => ({
      kind: 'selected',
      lane: 'graph',
      reason: 'graph',
      files,
      total: files.length,
      buildConsumers: [],
      // The rig's checkout is the tip.
      ...(o.kernelReach === 'missing'
        ? {}
        : { kernelClear: await kernelClearOf(o.repo, o.base, files) }),
    }),
    planShards: async (req, capacities, selection, free) => {
      if (o.ownPlan) {
        const plan = await deps.planShards(req, capacities, selection, free)
        writeFileSync(`${o.logPath}.plan.json`, JSON.stringify(plan))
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
process.stdout.write(`${JSON.stringify(result)}\n`)
