/**
 * One fork's own clones of the siblings frozen in its run's `S_0` (`layer: runtime`): what `lab-fork-opaque-sibling.ts`
 * froze, started on the fork's bridge, by a cold fork and by the pod a VM template is captured from alike.
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import type { ForkIo, ForkLedger } from './lab-fork-cloned-server.ts'
import { requireOpaqueReady } from './lab-fork-opaque-readiness.ts'
import type { OpaqueSiblingS0 } from './lab-fork-opaque-sibling.ts'
import { endingItsHelper } from './lab-fork-opaque-volumes.ts'
import {
  LAB_MOUNT_CLONE_SUBPATH,
  copyMountIntoLabVolumeClone,
  createLabVolumeClone,
  labVolumeCloneLabels,
  mountCloneValue,
  settleForkSteps,
} from './lab-fork-volume-clone.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import { mirrorContainerQuotas } from './lab-runner-boot.ts'
import { LOGGED } from './sandbox-rule-log-driver.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** One message per sibling clone that serves its fork: `{ by, runId, sibling, readiness }`. */
const siblingReady = channel('lab.fork.opaque_sibling_ready')

/** One clone that serves. */
export interface OpaqueSiblingClone {
  readonly live: OpaqueSiblingS0['live']
  readonly container: string
}

/** The hardened `docker run` argv of one clone, only on the fork's bridge, answering every live name. */
function cloneRunArgs(input: {
  readonly name: string
  readonly network: string
  readonly sibling: OpaqueSiblingS0
  readonly volumeOf: (s0Volume: string) => string
  readonly labels: readonly string[]
  readonly env: NodeJS.ProcessEnv
}): string[] {
  const { sibling, volumeOf } = input
  const { launch, user, image, hostIdentity } = sibling
  const { hostname, domainname } = hostIdentity
  const limits = mirrorContainerQuotas(launch.quotas, input.env)
  const { entrypoint } = launch
  const [head, args] =
    entrypoint.kind === 'argv' ? [entrypoint.head, entrypoint.args] : (['', []] as const)
  return [
    ...['run', '--detach', '--pull=never', '--name', input.name, '--network', input.network],
    ...sibling.aliases.flatMap(alias => ['--network-alias', alias]),
    ...['--hostname', hostname, ...(domainname === '' ? [] : ['--domainname', domainname])],
    ...['--user', user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...LOGGED,
    ...['--memory', limits.memoryLimit, '--memory-swap', limits.memoryLimit],
    ...['--cpus', limits.cpus, '--pids-limit', String(limits.pidsLimit), ...input.labels],
    ...sibling.mounts.flatMap(({ volume, target, readOnly }) => {
      const value = mountCloneValue(volumeOf(volume), target)
      return ['--mount', readOnly ? `${value},readonly` : value]
    }),
    ...launch.tmpfs.flatMap(({ target, options }) => ['--tmpfs', `${target}:${options.join(',')}`]),
    ...Object.entries(launch.env).flatMap(([key, value]) => ['--env', `${key}=${value}`]),
    ...(launch.workdir === '' ? [] : ['--workdir', launch.workdir]),
    ...['--entrypoint', head, '--', image, ...args, ...launch.cmd],
  ]
}

/**
 * Start one fork's own clones of `siblings` on its bridge `network`: each `S_0` volume is copied once for this fork, so
 * clones that shared a live volume share its copy and no fork writes `S_0`. Those that serve a port or report their health
 * start first and are waited for; the rest (a worker, a consumer) only dial them, and start after. Every resource lands
 * in `ledger`, claimed before it is made: the caller reaps it with `stopForkIsolation`, whatever fails.
 */
export async function startOpaqueSiblingClones(
  io: Pick<ForkIo, 'pod' | 'supervisor'>,
  input: {
    readonly siblings: readonly OpaqueSiblingS0[]
    readonly network: string
    readonly helperImage: string
    /** Operator env holding the `KOVO_LAB_MAX_*` ceilings a clone's limits clamp to. */
    readonly env: NodeJS.ProcessEnv
    readonly readyTimeoutMs: number
    readonly signal: AbortSignal
  },
  ledger: ForkLedger,
): Promise<OpaqueSiblingClone[]> {
  const { siblings, network, helperImage: imageName, env, signal } = input
  const { docker } = io.pod
  const { runId } = ledger
  const labels = labVolumeCloneLabels(runId, {
    [LAB_LABELS.role]: 'fork',
    ...io.supervisor.ownerExtraLabels(),
  })
  const users = new Map(siblings.flatMap(s => s.mounts.map(m => [m.volume, s.user] as const)))
  const copyFor = async ([s0Volume, user]: readonly [string, string]) => {
    const volumeName = labDataVolumeName(runId, 'fork', randomBytes(4).toString('hex'))
    io.supervisor.claimArtifact(runId, { kind: 'volume', name: volumeName, scope: 'fork' })
    ledger.created.push({ kind: 'volume', name: volumeName })
    await createLabVolumeClone(docker, { volumeName, labels }, signal)
    const source = `type=volume,source=${s0Volume},volume-subpath=${LAB_MOUNT_CLONE_SUBPATH}`
    const copy = { volumeName, user, source, imageName, labels, context: 'lab fork opaque clone' }
    await copyMountIntoLabVolumeClone(endingItsHelper(docker), copy, signal)
    return [s0Volume, volumeName] as const
  }
  const context = 'lab fork opaque sibling clones'
  const own = new Map(await settleForkSteps([...users].map(copyFor), context, signal))
  const volumeOf = (s0Volume: string): string => {
    const volume = own.get(s0Volume)
    if (volume === undefined) throw new Error(`lab fork: S_0 volume ${s0Volume} was never cloned`)
    return volume
  }
  const start = async (sibling: OpaqueSiblingS0): Promise<OpaqueSiblingClone> => {
    const name = `kovo-lab-opaque-${randomBytes(6).toString('hex')}`
    const argv = cloneRunArgs({ name, network, sibling, volumeOf, labels, env })
    io.supervisor.claimArtifact(runId, { kind: 'container', name, scope: 'fork' })
    ledger.created.push({ kind: 'container', name })
    assertSandboxRuleArgv(argv, 'lab')
    await docker(argv, signal)
    const wait = { containerName: name, network, probeImage: imageName, labels, signal }
    await requireOpaqueReady(io.pod, sibling.readiness, {
      ...wait,
      timeoutMs: input.readyTimeoutMs,
    })
    siblingReady.publish({
      by: 1,
      runId,
      sibling: sibling.live.name,
      readiness: sibling.readiness.kind,
    })
    return { live: sibling.live, container: name }
  }
  const onlyDials = ({ readiness }: OpaqueSiblingS0): boolean => readiness.kind === 'process_up'
  const clones: OpaqueSiblingClone[] = []
  for (const wave of [siblings.filter(s => !onlyDials(s)), siblings.filter(onlyDials)])
    clones.push(...(await settleForkSteps(wave.map(start), context, signal)))
  return clones
}
