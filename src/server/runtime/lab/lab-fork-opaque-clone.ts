/**
 * One fork's own clones of the siblings frozen in its run's `S_0` (`layer: runtime`): what `lab-fork-opaque-sibling.ts`
 * froze, started on the fork's bridge, by a cold fork and by the pod a VM template is captured from alike. The clone of a
 * sibling that runs in another container's network namespace joins the clone of that container, once it runs: a
 * sibling's as part of {@link startOpaqueSiblingClones}, the primary's when the fork's app does.
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../../shared/run-status.ts'
import type { ForkIo } from './lab-fork-cloned-server-contracts.ts'
import type { ForkLedger } from './lab-fork-cloned-server-isolation.ts'
import { requireOpaqueReady } from './lab-fork-opaque-readiness.ts'
import type { OpaqueSiblingS0 } from './lab-fork-opaque-sibling.ts'
import { endingItsHelper } from './lab-fork-opaque-volumes.ts'
import {
  LAB_MOUNT_CLONE_SUBPATH,
  atVolumeSubpath,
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

/** The clones on the fork's bridge, and how those of the primary's network namespace start. */
export interface StartedSiblingClones {
  readonly clones: readonly OpaqueSiblingClone[]
  /** Start every clone that joins the network namespace of the running fork app `container`, and wait until it serves. */
  readonly joinPrimary: (container: string) => Promise<readonly OpaqueSiblingClone[]>
}

type OwnNetns = Extract<OpaqueSiblingS0['netnsOwner'], { readonly kind: 'own' }>

/** The argv that puts a clone on `network` alone, answering every live name. */
const bridgeArgs = (network: string, { aliases, hostIdentity }: OwnNetns): string[] => [
  ...['--network', network, ...aliases.flatMap(alias => ['--network-alias', alias])],
  ...['--hostname', hostIdentity.hostname],
  ...(hostIdentity.domainname === '' ? [] : ['--domainname', hostIdentity.domainname]),
]

/** The argv that runs a clone in the namespace of `container`, whose names it shares: the engine refuses it any of its own. */
const joinArgs = (container: string): string[] => ['--network', `container:${container}`]

/** Siblings that run in one network namespace: the one it belongs to, and those that joined it. */
interface NetnsGroup {
  readonly owner: OpaqueSiblingS0
  readonly own: OwnNetns
  readonly joined: readonly OpaqueSiblingS0[]
}

/** The groups on the bridge, and the siblings in the primary's namespace; one whose owner is not frozen throws. */
function byNetns(siblings: readonly OpaqueSiblingS0[]): {
  readonly groups: readonly NetnsGroup[]
  readonly ofPrimary: readonly OpaqueSiblingS0[]
} {
  const groups = new Map<string, NetnsGroup & { readonly joined: OpaqueSiblingS0[] }>()
  for (const owner of siblings)
    if (owner.netnsOwner.kind === 'own')
      groups.set(owner.live.name, { owner, own: owner.netnsOwner, joined: [] })
  const ofPrimary: OpaqueSiblingS0[] = []
  for (const sibling of siblings) {
    const { netnsOwner, live } = sibling
    switch (netnsOwner.kind) {
      case 'own':
        break
      case 'primary':
        ofPrimary.push(sibling)
        break
      case 'sibling': {
        const group = groups.get(netnsOwner.name)
        if (group === undefined)
          throw new Error(
            `lab fork: ${live.name} runs in the network of ${netnsOwner.name}, which S_0 does not hold`,
          )
        group.joined.push(sibling)
        break
      }
      default:
        assertNever(netnsOwner)
    }
  }
  return { groups: [...groups.values()], ofPrimary }
}

/** The hardened `docker run` argv of one clone in the network `netns` names. */
function cloneRunArgs(input: {
  readonly name: string
  readonly netns: readonly string[]
  readonly sibling: OpaqueSiblingS0
  readonly volumeOf: (s0Volume: string) => string
  readonly labels: readonly string[]
  readonly env: NodeJS.ProcessEnv
}): string[] {
  const { sibling, volumeOf } = input
  const { launch, user, image } = sibling
  const limits = mirrorContainerQuotas(launch.quotas, input.env)
  const { entrypoint } = launch
  const [head, args] =
    entrypoint.kind === 'argv' ? [entrypoint.head, entrypoint.args] : (['', []] as const)
  return [
    ...['run', '--detach', '--pull=never', '--name', input.name, ...input.netns],
    ...['--user', user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...LOGGED,
    ...['--memory', limits.memoryLimit, '--memory-swap', limits.memoryLimit],
    ...['--cpus', limits.cpus, '--pids-limit', String(limits.pidsLimit), ...input.labels],
    ...sibling.mounts.flatMap(({ volume, subpath, target, readOnly }) => {
      const value = atVolumeSubpath(mountCloneValue(volumeOf(volume), target), subpath)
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
 * start first and are waited for; the rest (a worker, a consumer) only dial them, and start after. Clones that share a
 * network namespace start with its owner, right after it runs and before anything waits for it: a port the owner
 * declares may be served by one of them. Every resource lands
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
): Promise<StartedSiblingClones> {
  const { siblings, network, helperImage: imageName, env, signal } = input
  const { groups, ofPrimary } = byNetns(siblings)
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
  /** Run one clone; it may not serve yet. */
  const launch = async (sibling: OpaqueSiblingS0, netns: readonly string[]): Promise<string> => {
    const name = `kovo-lab-opaque-${randomBytes(6).toString('hex')}`
    const argv = cloneRunArgs({ name, netns, sibling, volumeOf, labels, env })
    io.supervisor.claimArtifact(runId, { kind: 'container', name, scope: 'fork' })
    ledger.created.push({ kind: 'container', name })
    assertSandboxRuleArgv(argv, 'lab')
    await docker(argv, signal)
    return name
  }
  /** Wait until the clone `name` serves at the address of `netnsContainer`. */
  const served = async (
    sibling: OpaqueSiblingS0,
    name: string,
    netnsContainer: string,
  ): Promise<OpaqueSiblingClone> => {
    const wait = {
      containerName: name,
      netnsContainer,
      network,
      probeImage: imageName,
      labels,
      signal,
    }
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
  const join = async (sibling: OpaqueSiblingS0, owner: string): Promise<OpaqueSiblingClone> =>
    served(sibling, await launch(sibling, joinArgs(owner)), owner)
  const startGroup = async ({ owner, own, joined }: NetnsGroup): Promise<OpaqueSiblingClone[]> => {
    const name = await launch(owner, bridgeArgs(network, own))
    const all = [served(owner, name, name), ...joined.map(sibling => join(sibling, name))]
    return settleForkSteps(all, context, signal)
  }
  const onlyDials = ({ readiness }: OpaqueSiblingS0): boolean => readiness.kind === 'process_up'
  /** Start those that serve something, then the rest. */
  const inWaves = async <T>(
    all: readonly T[],
    dials: (one: T) => boolean,
    start: (one: T) => Promise<readonly OpaqueSiblingClone[]>,
  ): Promise<readonly OpaqueSiblingClone[]> => {
    const clones: OpaqueSiblingClone[] = []
    for (const wave of [all.filter(one => !dials(one)), all.filter(dials)])
      clones.push(...(await settleForkSteps(wave.map(start), context, signal)).flat())
    return clones
  }
  const groupDials = ({ owner, joined }: NetnsGroup) => [owner, ...joined].every(onlyDials)
  return {
    clones: await inWaves(groups, groupDials, startGroup),
    joinPrimary: container =>
      inWaves(ofPrimary, onlyDials, async sibling => [await join(sibling, container)]),
  }
}
