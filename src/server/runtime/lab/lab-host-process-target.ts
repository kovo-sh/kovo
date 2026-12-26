/**
 * The launcher's declaration that a loopback `--local-lab --origin` target is a plain process of this host, in no
 * container (`layer: runtime`): `KOVO_LAB_HOST_PROCESS_ORIGIN=<origin>`. Such a run has no lab to fork, a fact fixed
 * before it opens, so its fork port is the standing `run_has_no_lab` one and no engine is ever asked.
 *
 * Only the launcher can say so: a listener no container claims may be a forwarder or another engine's proxy
 * (`lab-attach-unresolved.ts`), so undeclared origins keep every fail-closed reading. The declaration names one exact
 * origin, so an inherited or stale entry never speaks for another target.
 */
import type { DbPlantExecutor } from './db-plant.ts'
import { canonicalOrigin } from './lab-s0-forkability.ts'
import { isAttachableOrigin, originPublishers } from './target-log-reader.ts'

export const LAB_HOST_PROCESS_ORIGIN_ENV = 'KOVO_LAB_HOST_PROCESS_ORIGIN'

/** Whether the launcher declared `origin` a host process; a declaration that names no loopback origin throws. */
export function isHostProcessOrigin(env: NodeJS.ProcessEnv, origin: string): boolean {
  const declared = env[LAB_HOST_PROCESS_ORIGIN_ENV]?.trim()
  if (!declared) return false
  if (!isAttachableOrigin(declared))
    throw new Error(`${LAB_HOST_PROCESS_ORIGIN_ENV} must be a loopback origin URL.`)
  return canonicalOrigin(declared) === canonicalOrigin(origin)
}

/**
 * Refuse a declaration the container engine contradicts: a running container publishes the declared origin's port. An
 * undeclared origin asks nothing; an engine fault rejects, and the caller decides (a host may have no engine at all).
 */
export async function assertNoContainerPublishes(
  exec: DbPlantExecutor,
  env: NodeJS.ProcessEnv,
  origin: string,
  signal: AbortSignal,
): Promise<'undeclared' | 'uncontradicted'> {
  if (!isHostProcessOrigin(env, origin)) return 'undeclared'
  const publishers = await originPublishers(exec, origin, signal)
  if (publishers.length > 0)
    throw new HostProcessOriginContradicted(
      origin,
      publishers.map(p => p.id),
    )
  return 'uncontradicted'
}

export class HostProcessOriginContradicted extends Error {
  constructor(origin: string, containers: readonly string[]) {
    super(
      `${LAB_HOST_PROCESS_ORIGIN_ENV} declares ${origin} a host process, but container ` +
        `${containers.join(', ')} publishes it: unset it to scan that stack through isolated forks.`,
    )
    this.name = 'HostProcessOriginContradicted'
  }
}
