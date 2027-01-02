/**
 * The forks of one run that wake from its one VM template (`layer: runtime`, `lab-fork-coordinator.ts`): the healthy
 * `S_0` stack is captured once in a guest VM, and each clone resumes it.
 *
 *   - Eligibility ({@link ForkSnapshots}): the host needs KVM and the pinned QEMU bundle, and the target a pod that a
 *     guest's engine can start. `cold_docker_only` from any of them, a failed capture, or a template that is no longer
 *     what was sealed makes the whole run cold: no VM starts any more, and each launch boots its own containers instead.
 *   - Capture: on the first clone asked for, bound to the run's lifetime and not to that caller. Its databases,
 *     if it has any, are read on the guest's engine right before the machine stops.
 *   - Clone: restored paused, resumed, gated (`vm-clone-gates.ts`) and only then dialed. Its lifetime owns the VM. One
 *     that fails on the way is ended and reported, and costs its own launch alone: the next one clones again.
 *   - {@link RunForkTemplate.close}: ends the capture and removes the template once every clone of it is gone.
 */
import type { LabForkId } from '../../../shared/brands.ts'
import { labForkIds } from '../../core/ids/lab-ids.ts'
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../../shared/run-status.ts'
import type { ForkStatementJournalSpec } from '../../core/ports/guest-witness-ports.ts'
import { bindForkDbSnapshotPort } from './lab-db-snapshot-binding.ts'
import type {
  ForkTarget,
  LabForkCoordinatorDeps,
  LaunchedForkUniverse,
} from './lab-fork-coordinator.ts'
import { bindForkStatementJournals } from './lab-fork-journal-binding.ts'
import { boundSqlOf } from './lab-fork-launch-pipeline.ts'
import type { RunS0 } from './lab-fork-run-s0.ts'
import type { ForkIo } from './lab-fork-cloned-server.ts'
import { openForkLifetime, readForkVitality } from './lab-fork-lifetime.ts'
import { measureVmClonePrivateBytes } from './lab-fork-memory.ts'
import type { ForkEntropyGrade, LabForkRssLedger } from './lab-fork-memory.ts'
import { forkOriginAt } from './lab-fork-origin.ts'
import type { ForkTemplateKey, PoolLaunchOutcome } from './lab-fork-pool-types.ts'
import type { ForkBridgePeer } from './lab-fork-pg-bridge.ts'
import type { ForkFsSentinel } from './lab-fork-shared-mounts.ts'
import type { LabFsSentinelMount } from './lab-runner-types.ts'
import type {
  ForkSqlState,
  FrozenStateDigest,
  LabForkBackend,
  NonEmptySqlMembers,
} from './lab-s0-universe.ts'
import { untilAborted } from './until-aborted.ts'
import { openCloneIngress, restoreClone } from './vm/vm-clone-materializer.ts'
import type { CloneFailed, ServingClone } from './vm/vm-clone-materializer.ts'
import { openCloneRelays, openSealedVm } from './vm/vm-clone-relays.ts'
import { createGuestDbExecutor, errorText } from './vm/vm-guest-engine.ts'
import type {
  ColdDockerFallback,
  VmGuestContract,
  VmGuestEngine,
  VmHostPorts,
  VmRelayOpener,
} from './vm/vm-guest-engine.ts'
import { openVmGuestWitness } from './vm/vm-guest-witness.ts'
import type { GuestImages } from './vm/vm-image-stage.ts'
import { captureTemplate } from './vm/vm-template-builder.ts'
import type { CapturedTemplate } from './vm/vm-template-builder.ts'

/** One message per run that stops cloning (or never could), and why: `{ by, runId, detail }`. */
const coldDockerOnly = channel('lab.fork.snapshot_cold_docker_only')
/** One message per clone that failed while its run keeps cloning: `{ by, runId, forkId, templateId, reason }`. */
const cloneFailed = channel('lab.fork.vm_clone_failed')

/** Whether the app of a pod has the guest's witness directory, or a mount of its own there. */
export type PodWitness =
  | {
      readonly kind: 'mounted'
      /** A process of the guest in the network of each container of the stack. */
      readonly netnsPids: readonly number[]
    }
  | { readonly kind: 'occupied' }

/** A started stack: every clone of its guest wakes with exactly these. */
export interface RunningPod {
  /** The app's container first, then every other one a fork needs. */
  readonly containers: readonly [string, ...string[]]
  /** Its databases, index-aligned with the live ones they stand for. */
  readonly sql: ForkSqlState
  /** The statement journal of each of its cloned servers. */
  readonly journals: readonly ForkStatementJournalSpec[]
  readonly witness: PodWitness
}

/** The run's stack as a guest's engine runs it. */
export interface SnapshotPod {
  readonly guest: VmGuestContract
  /** How its clones were forked. */
  readonly backend: LabForkBackend
  /** Images of the stack, present in the host's engine. */
  readonly images: readonly string[]
  /** Images the stack may need, staged where the host's engine has them. */
  readonly cachedImages: readonly string[]
  /**
   * Start it from the run's `S_0`, each of {@link images} by its ref in `guestImages`, and resolve once it is healthy;
   * nothing may write to its databases afterwards.
   */
  start(engine: VmGuestEngine, signal: AbortSignal, guestImages: GuestImages): Promise<RunningPod>
}

/** What every guest VM of the run reaches on the host: its own relays to the run's services, or nothing at all. */
export type RelayedServices =
  | { readonly kind: 'none' }
  | ({ readonly kind: 'run_services' } & Omit<
      Parameters<typeof openCloneRelays>[0],
      keyof Parameters<VmRelayOpener>[0] | 'runId'
    >)

/** What a run is captured and cloned with. */
export interface SnapshotPlan extends Pick<
  VmHostPorts,
  'host' | 'scratchBaseDir' | 'socketBaseDir' | 'env'
> {
  readonly kind: 'kvm_snapshot'
  readonly relayed: RelayedServices
  readonly pod: SnapshotPod
}

/** The VM operations a run goes through. */
export interface SnapshotEngine {
  readonly capture: typeof captureTemplate
  readonly restore: typeof restoreClone
}

export const VM_SNAPSHOT_ENGINE: SnapshotEngine = {
  capture: captureTemplate,
  restore: restoreClone,
}

/** A run with a frozen `S_0`: everything a snapshot of its stack would be made of. */
export interface SnapshotCandidate {
  readonly runId: string
  readonly key: ForkTemplateKey
  readonly target: ForkTarget
  readonly s0: RunS0
  /** The live peers a cold fork's bridge carries, as they were when `S_0` was frozen: a clone needs a relay to each. */
  readonly peers: readonly ForkBridgePeer[]
  /** The host's engine and the run's ledger, as a cold fork launches through them. */
  readonly io: ForkIo
  readonly env: NodeJS.ProcessEnv
  /** The image of every copy helper. */
  readonly relayImage: string
  /** What the stack may use at most: every container of it at its own limit. */
  readonly memoryBytes: number
  /** The primary's own CPU quota. */
  readonly cpus: number
  /** The run's armed filesystem sentinel: a guest carries neither of its host binds, nor what they hold. */
  readonly sentinelSpec: LabFsSentinelMount | undefined
  readonly signal: AbortSignal
}

/** Whether (and with what) this host clones the target of a run. */
export interface ForkSnapshots {
  readonly engine: SnapshotEngine
  eligibilityOf(run: SnapshotCandidate): Promise<EligibleRun | ColdDockerFallback>
}

/** A target this host clones, on the one template key its `S_0` was frozen for. */
export interface EligibleRun {
  readonly kind: 'eligible'
  readonly key: ForkTemplateKey
  readonly plan: SnapshotPlan
}

interface RunForkTemplateInput {
  readonly runId: string
  readonly engine: SnapshotEngine
  readonly custody: LabForkCoordinatorDeps['supervisor']
  readonly rss: LabForkRssLedger
  /** The epoch of the `S_0` attested for the run's current target. */
  readonly s0EpochOf: () => string | undefined
  /** The digest that `S_0` was frozen under. */
  readonly s0State: FrozenStateDigest
  readonly eligibility: EligibleRun | ColdDockerFallback
}

type CapturedPod = CapturedTemplate & { readonly running: RunningPod }

const COLD_AFTER_CLOSE = { kind: 'cold_docker_only', detail: 'the run is over' } as const

/** The one VM template of a run and every clone of it. */
export class RunForkTemplate {
  readonly #input: RunForkTemplateInput
  readonly #closing = new AbortController()
  readonly #clones = new Set<LabForkId>()
  #standing: EligibleRun | ColdDockerFallback
  #capture: Promise<CapturedPod | ColdDockerFallback> | null = null

  constructor(input: RunForkTemplateInput) {
    this.#input = input
    this.#standing = input.eligibility
    if (input.eligibility.kind === 'cold_docker_only') this.#report(input.eligibility)
  }

  /** The grade a fork that needs fresh state alone is launched at on `key`'s template. */
  freshGradeOf(key: ForkTemplateKey): ForkEntropyGrade {
    const standing = this.#standing
    return standing.kind === 'eligible' && standing.key.id === key.id
      ? 'template_clone'
      : 'independent_boot'
  }

  /**
   * One clone of the run's `S_0`; `clone_failed` when this one did not come up (nothing of it is left), `cold_docker_only`
   * when no clone will. Rejects when `signal` aborted or a teardown failed.
   */
  async clone(
    target: ForkTarget,
    signal: AbortSignal,
  ): Promise<
    | Extract<PoolLaunchOutcome<LaunchedForkUniverse>, { readonly kind: 'launched' }>
    | CloneFailed
    | ColdDockerFallback
  > {
    const standing = this.#standing
    if (standing.kind === 'cold_docker_only') return standing
    const { plan } = standing
    const captured = await untilAborted(this.#captured(plan, target), signal)
    if (captured.kind === 'cold_docker_only') return captured
    const { template, running } = captured
    const { templateId } = template.identity
    this.#input.rss.chargeTemplateRam(this.#input.runId, templateId, template.ramBytes)
    const forkId = labForkIds.fresh('kovo-vmfork')
    const s0Epoch = this.#input.s0EpochOf()
    if (s0Epoch === undefined) return this.#goCold('the run has no attested S_0 any more')
    const restored = await this.#input.engine.restore({
      ...{ ports: this.#portsOf(plan), template, forkId, signal },
      binding: { s0Epoch, s0State: this.#input.s0State },
      target: { healthTimeoutMs: target.healthTimeoutMs },
    })
    const failed = (reason: string): CloneFailed => {
      cloneFailed.publish({ by: 1, runId: this.#input.runId, forkId, templateId, reason })
      return { kind: 'clone_failed', reason }
    }
    switch (restored.kind) {
      case 'restored':
        break
      case 'clone_failed':
        return failed(restored.reason)
      case 'template_unusable':
        return this.#goCold(restored.reason)
      default:
        return assertNever(restored)
    }
    this.#clones.add(forkId)
    const { dispose } = restored.clone
    const remove = async (): Promise<void> => {
      await dispose()
      this.#clones.delete(forkId)
    }
    let serving: ServingClone
    try {
      serving = await openCloneIngress(await restored.clone.gate(signal), signal)
    } catch (error) {
      await remove()
      signal.throwIfAborted()
      return failed(`VM clone gate: ${errorText(error)}`)
    }
    return {
      kind: 'launched',
      lease: this.#leaseOf(running, target, plan.pod.backend, serving, remove),
    }
  }

  /** End the capture and remove the template; rejects while a clone of it is left, and the next call tries again. */
  async close(): Promise<void> {
    this.#standing = COLD_AFTER_CLOSE
    this.#closing.abort(new Error(`run ${this.#input.runId} is being disposed`))
    const captured = await this.#capture?.catch((error: unknown) => {
      // The abort above rejects it; anything else is a capture that could not remove its own leftovers.
      if (error !== this.#closing.signal.reason) throw error
      return null
    })
    if (captured?.kind !== 'captured') return
    if (this.#clones.size > 0)
      throw new Error(`VM template still has clones: ${[...this.#clones].join(', ')}`)
    await captured.dispose()
  }

  #leaseOf(
    { containers, sql, journals, witness }: RunningPod,
    target: ForkTarget,
    backend: LabForkBackend,
    clone: ServingClone,
    remove: () => Promise<void>,
  ): Extract<PoolLaunchOutcome<LaunchedForkUniverse>, { readonly kind: 'launched' }>['lease'] {
    const { forkId, engine, entropy, heap } = clone
    const lifetime = openForkLifetime(forkId, async () => {
      await remove()
      return { kind: 'gone', faults: [] }
    })
    this.#input.rss.sampleWithin(this.#input.runId, 'template_clone', lifetime, signal =>
      measureVmClonePrivateBytes(clone.process, signal),
    )
    const executor = createGuestDbExecutor(engine)
    const fsSentinel = sentinelSiteOf(witness, clone)
    const universe: LaunchedForkUniverse = {
      ...{ forkId, backend, entropy, heap },
      coldRestart: async () => Object.freeze({ kind: 'unsupported', reason: 'template_clone' }),
      sql: boundSqlOf(sql, () => executor),
      origin: forkOriginAt(target.originBase, Number(new URL(clone.appOrigin).port)),
      containerName: containers[0],
      // A run with an active canary relay never clones (`lab-fork-snapshot-host.ts`).
      oobPeers: { kind: 'unattributed', reason: 'no_egress_sink' },
      fsSentinel,
      statementJournal: bindForkStatementJournals(journals, executor, lifetime),
      witness:
        fsSentinel.kind === 'guest_witness'
          ? fsSentinel.witness
          : { kind: 'unavailable', reason: 'witness_mount_occupied' },
    }
    return {
      ...{ universe, lifetime },
      // It shares no network, volume or peer with the live stack: nothing there can take its isolation back.
      readmit: () => Promise.resolve({ kind: 'admitted' }),
      vitality: signal => readForkVitality(engine.docker, containers, signal),
    }
  }

  #captured(plan: SnapshotPlan, target: ForkTarget): Promise<CapturedPod | ColdDockerFallback> {
    if (this.#capture !== null) return this.#capture
    const capture = this.#captureOnce(plan, target)
    capture.catch(() => undefined) // each clone reads it, and `close` does
    this.#capture = capture
    return capture
  }

  async #captureOnce(
    plan: SnapshotPlan,
    target: ForkTarget,
  ): Promise<CapturedPod | ColdDockerFallback> {
    const s0Epoch = this.#input.s0EpochOf()
    if (s0Epoch === undefined) return this.#goCold('the run has no attested S_0')
    if (target.originBase.bind !== '127.0.0.1')
      return this.#goCold(`a guest's app answers on 127.0.0.1, not ${target.originBase.bind}`)
    const { pod } = plan
    let running: RunningPod | null = null
    const captured = await this.#input.engine.capture({
      ...{ ports: this.#portsOf(plan), guest: pod.guest },
      binding: { s0Epoch, s0State: this.#input.s0State },
      ...{ images: pod.images, cachedImages: pod.cachedImages },
      target: { healthTimeoutMs: target.healthTimeoutMs },
      bringUpS0: async (engine, signal, guestImages) => {
        running = await pod.start(engine, signal, guestImages)
        const { sql } = running
        if (sql.kind === 'sql') await frozenDbDigestOf(engine, sql.connections, signal)
      },
      signal: this.#closing.signal,
    })
    if (captured.kind === 'cold_docker_only') return this.#goCold(captured.detail)
    if (running === null) throw new Error('a VM template was captured without its stack')
    return { ...captured, running }
  }

  #portsOf({ host, scratchBaseDir, socketBaseDir, env, relayed }: SnapshotPlan): VmHostPorts {
    const { runId, custody } = this.#input
    return {
      ...{ runId, custody, host, scratchBaseDir, socketBaseDir, env },
      openRelays: vm => openRelays(relayed, vm, runId),
    }
  }

  /** Clone nothing more in this run: a later launch would only fail the same way, after the same wait. */
  #goCold(detail: string): ColdDockerFallback {
    if (this.#standing.kind === 'cold_docker_only') return this.#standing
    const cold: ColdDockerFallback = { kind: 'cold_docker_only', detail }
    this.#standing = cold
    this.#report(cold)
    return cold
  }

  #report({ detail }: ColdDockerFallback): void {
    coldDockerOnly.publish({ by: 1, runId: this.#input.runId, detail })
  }
}

/** Where the FS sentinels of `clone` are: in its own guest, which knows it by the generation id its gates read. */
function sentinelSiteOf(witness: PodWitness, clone: ServingClone): ForkFsSentinel {
  switch (witness.kind) {
    case 'mounted': {
      const { agent, engine, entropy } = clone
      const { netnsPids } = witness
      const at = { agent, generationId: entropy.vmgenidUuid, lifetime: engine.lifetime }
      return { kind: 'guest_witness', ...openVmGuestWitness({ ...at, netnsPids }) }
    }
    case 'occupied':
      return { kind: 'not_carried', why: 'target_occupied' }
    default:
      return assertNever(witness)
  }
}

function openRelays(
  relayed: RelayedServices,
  vm: Parameters<VmRelayOpener>[0],
  runId: string,
): ReturnType<VmRelayOpener> {
  switch (relayed.kind) {
    case 'none':
      return openSealedVm(vm)
    case 'run_services': {
      const { kind: _, ...services } = relayed
      return openCloneRelays({ ...services, ...vm, runId })
    }
    default:
      return assertNever(relayed)
  }
}

/**
 * The digest of every database of the pod: a template is captured only once they all answer it, and its read sessions end
 * before the machine stops. It binds nothing: what a template is bound to was minted by the freeze. No gap: it asks for
 * the pod's own databases only, whatever the fork left out.
 */
async function frozenDbDigestOf(
  engine: VmGuestEngine,
  conns: NonEmptySqlMembers,
  signal: AbortSignal,
): Promise<string> {
  const port = bindForkDbSnapshotPort({ exec: createGuestDbExecutor(engine), conns, gaps: [] })
  if (port.kind !== 'bound') throw new Error(`S_0 digest: ${port.reason}`)
  try {
    const read = await port.digestScope(signal)
    if (read.kind === 'attested') return read.digest
    throw new Error(`S_0 digest: ${read.reason} ${read.detail}`)
  } finally {
    await port.drainSessions('all')
  }
}
