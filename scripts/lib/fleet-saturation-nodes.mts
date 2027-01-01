/**
 * fleet-saturation-check's view of the remote machines, probed in this process with the drainer's own probe and admission
 * rule. It used to run `pool-scheduler.mjs status` under a kill timer: one machine that does not answer takes that child
 * its whole ssh budget, so the timer killed the answers of all the others whenever node itself was slow to start.
 * Here each machine has its own limit (`sshExec`), and a silent one is only offline itself.
 */
import {
  admitByHeadroom,
  canHost,
  liveInflight,
  probeFleetNodes,
  REMOTE_DEMAND,
} from './coord-backlog-drainer-capacity.mts'
import type { ProbedNode } from './coord-backlog-drainer-capacity.mts'
import { STANDARD_ADMISSION_RATIO } from './pool-headroom-limits.mts'
import { loadPoolConfig } from './pool-registry.mts'
import { readLeaseSnapshot } from './pool-leases.mjs'

const headroom = (await import(new URL('./pool-headroom.mjs', import.meta.url).href)) as {
  computeHeadroom(
    node: ProbedNode,
    inflight?: object,
  ): { effectiveFreeRatio: number; freeCpuRatio: number }
}

export type RemoteWorker =
  | {
      name: string
      online: true
      headroomPct: number
      cpuOccupancyPct: number
      /** Above the admission floor, and a coding job would be placed here now. */
      admissible: boolean
    }
  | { name: string; online: false; offlineReason: string }

export const pct = (ratio: number) => Math.round(ratio * 1000) / 10
/** The scheduler's coding-worker admission floor. */
export const ADMISSION_FLOOR_PCT = pct(STANDARD_ADMISSION_RATIO)

/** Throws when machines are registered and none answers: that is no reading, not a fleet without room. */
export async function readRemoteWorkers(
  env: NodeJS.ProcessEnv,
  sshTimeoutMs: number,
): Promise<RemoteWorker[]> {
  const remote = loadPoolConfig({ env }).filter(node => !node.local)
  const nodes = await probeFleetNodes(env, { nodes: remote, sshTimeoutMs })
  const now = Date.now()
  const live = { nodes, snapshot: readLeaseSnapshot({ env, now }), reserved: [], now }
  const inflight = liveInflight(live)
  const workers = nodes.map((node): RemoteWorker => {
    const { name } = node
    if (!node.online)
      return { name, online: false, offlineReason: String(node.offlineReason ?? 'unknown') }
    const { effectiveFreeRatio, freeCpuRatio } = headroom.computeHeadroom(node, inflight[name])
    const { placed } = admitByHeadroom([REMOTE_DEMAND], { ...live, nodes: [node], room: 1 })
    return {
      name,
      online: true,
      headroomPct: pct(effectiveFreeRatio),
      // Descriptive only: measured CPU occupancy never decides the verdict.
      cpuOccupancyPct: pct(1 - freeCpuRatio),
      admissible:
        effectiveFreeRatio >= STANDARD_ADMISSION_RATIO &&
        canHost(node, REMOTE_DEMAND) &&
        placed.size > 0,
    }
  })
  if (workers.length && workers.every(w => !w.online))
    throw new Error(
      `no machine answered: ${workers.map(w => (w.online ? '' : `${w.name} ${w.offlineReason}`)).join(', ')}`,
    )
  return workers
}
