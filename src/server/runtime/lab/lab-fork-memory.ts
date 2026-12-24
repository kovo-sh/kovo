/**
 * Memory estimate of one lab fork's container set (`layer: runtime`, pure): it bounds how many idle standby forks a run
 * keeps (`resolveLabForkStandbyDepth`). The fork primary counts at its own `--memory` limit. A cloned DB server runs with
 * no cgroup limit, so it is estimated at the lab's sidecar default, not bounded by it.
 */
import { MAX_LAB_CONTAINER_MEMORY_BYTES } from '../../run-safety-budgets.ts'
import type { PgForkRunServers } from './lab-fork-pg-route.ts'
import { parseDockerMemoryLimitMb } from './lab-proxy-compose.ts'
import { DEFAULT_LAB_MEMORY_LIMIT } from './lab-runner-boot.ts'

const MIB = 1024 ** 2

/** An unreadable limit counts as the whole ceiling, which keeps the run at its default standby depth. */
const limitBytes = (limit: string): number => {
  const mb = parseDockerMemoryLimitMb(limit)
  return mb === null ? MAX_LAB_CONTAINER_MEMORY_BYTES : mb * MIB
}

export function labForkMemoryBytes(primaryLimit: string, pg: PgForkRunServers): number {
  const servers = pg.kind === 'frozen' ? pg.servers.length : 0
  return limitBytes(primaryLimit) + servers * limitBytes(DEFAULT_LAB_MEMORY_LIMIT)
}
