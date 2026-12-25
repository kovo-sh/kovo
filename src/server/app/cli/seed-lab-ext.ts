/**
 * `kovo seed --compose-network`: the lab's `kovo-ext` container on an operator's running stack, from the one definition
 * every lab uses (`packages/cli/src/lab-ext.mjs`). The seeding process holds the records and serves the sockets (its ext
 * host's `foreign_uid_peer` dir), so the container runs only the network front with that dir mounted read-only.
 *
 * It carries the supervisor's lab and owner labels: `recoverAll()` spares it while this process lives and reaps it after a
 * crash. Removing it only detaches it from the operator's network, which is never removed.
 */
import { createHash, randomUUID } from 'node:crypto'
import { dirname } from 'node:path'
import { labExtRunArgs } from '../../../../packages/cli/src/lab-ext.mjs'
import { DEFAULT_UNPRIVILEGED_LAB_USER, LAB_PROXY_IMAGE_DEFAULT } from '../../lab-proxy.ts'
import type { LabExternalEndpoints } from '../../runtime/lab/lab-external-host.ts'
import { validateLabRunId } from '../../runtime/lab/lab-proxy-relay.ts'
import { LAB_LABELS, LAB_RELAY_ROLES } from '../../runtime/lab/lab-proxy-spec.ts'
import type { WorkerPortabilityPlan } from '../../runtime/sandbox/container-runtime-profile.ts'
import type { ContainerSupervisor } from '../../runtime/sandbox/container-supervisor.ts'
import { relayHostArgs } from '../../runtime/sandbox/worker-backend-portability.ts'

/** The container-supervisor surface the container needs: argv runner, owner labels, removal. */
export type SeedLabExtSupervisor = Pick<
  ContainerSupervisor,
  'docker' | 'ownerExtraLabels' | 'removeContainerOutcome'
>

// @syntactic-regex: wire-grammar OCI engine CLI object name in argv — Docker / Podman
const DOCKER_OBJECT_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/

/** Start it on `network`; returns its teardown. A failed start leaves no container. */
export async function startSeedLabExt(
  supervisor: SeedLabExtSupervisor,
  input: {
    network: string
    ext: LabExternalEndpoints
    runId: string
    portability: WorkerPortabilityPlan
    signal: AbortSignal
  },
): Promise<() => Promise<void>> {
  validateLabRunId(input.runId)
  if (!DOCKER_OBJECT_NAME.test(input.network))
    throw new Error(`seed lab: network "${input.network}" rejected.`)
  const dir = dirname(input.ext.oidc.socketPath)
  if ([input.ext.smtp, input.ext.http].some(e => dirname(e.socketPath) !== dir))
    throw new Error('seed lab: the ext host sockets must share one socket dir')
  // `--mount` fields are comma-separated.
  if (dir.includes(',')) throw new Error(`seed lab: socket dir ${dir} must not contain a comma`)
  const unique = createHash('sha256').update(`${input.runId}:${randomUUID()}`).digest('hex')
  const name = `kovo-lab-ext-${unique.slice(0, 12)}`
  const remove = async (): Promise<void> => {
    if ((await supervisor.removeContainerOutcome(undefined, input.runId, name)) === 'retained')
      throw new Error(`seed lab: Docker did not remove the container ${name}`)
  }
  const args = labExtRunArgs({
    image: LAB_PROXY_IMAGE_DEFAULT,
    name,
    network: input.network,
    dir,
    hostArgs: bind =>
      relayHostArgs(input.portability, {
        user: DEFAULT_UNPRIVILEGED_LAB_USER,
        bind,
        access: 'foreign_uid_peer',
      }),
    labels: {
      [LAB_LABELS.lab]: '1',
      [LAB_LABELS.run]: input.runId,
      [LAB_LABELS.role]: LAB_RELAY_ROLES.extSidecar,
      ...supervisor.ownerExtraLabels(),
    },
  })
  try {
    await supervisor.docker(args, input.signal, 'relay')
  } catch (err) {
    try {
      await remove()
    } catch (removeErr) {
      throw new AggregateError([err, removeErr], `seed lab: ${name} did not start`)
    }
    throw err
  }
  return remove
}
