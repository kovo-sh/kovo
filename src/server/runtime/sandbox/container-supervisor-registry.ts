/**
 * Bottom layer of the `ContainerSupervisor` class chain: owner identity labels, the state of each
 * lab, the run artifact ledger, crash-record persistence, and best-effort `LabContainerStore` row sync.
 * No Docker calls happen in this layer.
 *
 * Run artifact ledger: `claimArtifact` names a resource in memory and in the run's crash record before it is created,
 * `releaseArtifact` drops it once the engine confirms it gone. Every record write here goes through one writer that
 * unions the ledger's claims, so no rewrite (patch swap, residual, settle) can lose a live fork's resources.
 */
import { randomUUID } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import type { LabRunId } from '../../../shared/brands.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, isOk } from '../../core/fx/result.ts'
import { textOf } from '../../core/ids/lab-ids.ts'
import { removeLabTempDirs, validateLabRunId } from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import { keep } from '../../interlock/memory.ts'
import { Lab, lab, isBootingIn, isStoppingIn, On, servingIn, stackIn } from '../lab/lab-machine.ts'
import type { LabTools } from '../lab/lab-machine.ts'
import {
  emptyResources,
  isDisowned,
  isSameArtifact,
  ledgerClaim,
  resourcesEmpty,
  resourcesOf,
  stateNames,
  withArtifact,
  withoutArtifact,
} from './container-supervisor-artifact-helpers.ts'
import type { LabRunResources } from './container-supervisor-artifact-helpers.ts'
import {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_SESSION_LABEL,
  LAB_OWNER_START_TIME_LABEL,
} from './container-supervisor-contract.ts'
import type {
  DockerRemovalOutcome,
  LabArtifactCleanup,
  LabContainerStatus,
  LabContainerStore,
  LabResidualCounts,
  LabRunRecord,
  LabRunResidual,
  LedgerClaim,
  RunArtifact,
  SupervisedTargetState,
  VmProcessTable,
} from './container-supervisor-contract.ts'
import {
  readLabRunRecord,
  removeLabRunRecord,
  writeLabRunRecord,
} from './container-supervisor-records.ts'

const SUPERVISOR_SESSION_ID = randomUUID()

const vmCloneClaimed = channel('lab.supervisor.vm_clone_claimed')
const pausedContainerClaim = channel('lab.supervisor.paused_container_claim')

/** Resources a `cleanupDockerArtifacts` pass left behind (its `cleanup_pending` body). */
type LabArtifactResidual = Omit<LabArtifactCleanup, 'status'>

/** Resolved construction inputs; `ContainerSupervisor` resolves them from its options. */
export interface ContainerSupervisorRegistryInit {
  docker: DockerRunner
  stateDir: string
  env: NodeJS.ProcessEnv
  ownerPid: number
  ownerPidNs: string | null
  ownerStartTime: string | null
  vmProcesses: VmProcessTable
}

export abstract class ContainerSupervisorRegistry {
  readonly docker: DockerRunner
  readonly stateDir: string
  readonly env: NodeJS.ProcessEnv
  readonly ownerPid: number
  readonly ownerPidNs: string | null
  readonly ownerStartTime: string | null
  protected readonly vmProcesses: VmProcessTable
  /** The one state of each run's lab. */
  readonly labs = keep(lab, {
    born: Lab.NotRunning(),
    together: (runId, from, to) => {
      if (to.kind === 'Booting' && from.kind !== 'Booting') this.writeAheadBoot(runId)
    },
    tools: {
      settleBoot: runId => {
        this.settleBoot(runId)
      },
      removeContainers: (runId, left) =>
        this.removeContainers(runId, left.kind === 'lab' ? left.stack : undefined),
    } satisfies LabTools,
    crashed: (runId, error) => {
      console.error(`[lab] run ${runId}: a bug in the work of its lab: ${errorText(error)}`)
    },
  })
  /** Claimed artifacts per run (no entry = none); a run's entry goes with its last release. */
  private readonly ledger = new Map<string, readonly LedgerClaim[]>()

  constructor(init: ContainerSupervisorRegistryInit) {
    this.docker = init.docker
    this.env = init.env
    this.stateDir = init.stateDir
    this.ownerPid = init.ownerPid
    this.ownerPidNs = init.ownerPidNs
    this.ownerStartTime = init.ownerStartTime
    this.vmProcesses = init.vmProcesses
  }

  ownerExtraLabels(): Record<string, string> {
    return {
      [LAB_OWNER_PID_LABEL]: String(this.ownerPid),
      ...(this.ownerPidNs ? { [LAB_OWNER_PID_NS_LABEL]: this.ownerPidNs } : {}),
      ...(this.ownerStartTime ? { [LAB_OWNER_START_TIME_LABEL]: this.ownerStartTime } : {}),
      [LAB_OWNER_SESSION_LABEL]: SUPERVISOR_SESSION_ID,
    }
  }

  /** Removes what the run still has in Docker and on disk: a whole lab, or only a record that names nothing. */
  protected abstract removeContainers(
    runId: string,
    stack: SupervisedTargetState | undefined,
  ): Promise<void>

  /** Called after every claim; the reaper layer arms the process-exit reaper (an attach-only run registers no lab). */
  protected abstract onArtifactClaimed(): void

  /**
   * Name `artifact` in the run's ledger and crash record BEFORE creating it (idempotent). Refuses (claiming nothing) a
   * record that is unreadable or owned by another process, and a second live proxy dir. A disowned (pid 0) residual is
   * adopted: its resources are carried forward under this owner, and disowned again with the run's last release.
   * An artifact recovery could not later identify, delete or resume (malformed VM token or dir, unknown pid namespace,
   * short container id) is refused.
   */
  claimArtifact(runId: string, artifact: RunArtifact): void {
    const claim = ledgerClaim(artifact, this.ownerPidNs)
    const prior = this.readClaimableRecord(runId)
    if (prior && !isDisowned(prior) && !this.isOwnRecord(prior))
      throw new Error(`run ${runId} write-ahead record is owned by pid ${prior.pid}`)
    const held = this.ownedArtifacts(runId)
    const claims = [...held.filter(h => !isSameArtifact(h, artifact)), claim]
    const base = prior ? resourcesOf(prior) : emptyResources()
    if (artifact.kind === 'proxy_dir') {
      const live = [
        stackIn(this.labs.read(runId))?.proxyDir,
        ...held.map(h => (h.kind === 'proxy_dir' ? h.path : undefined)),
      ]
      if (live.some(path => path && path !== artifact.path))
        throw new Error(`run ${runId} already owns a proxy dir`)
      // The record's single slot may still name a crashed owner's dir (carried forward): nothing dials it any more.
      if (base.proxyDir !== artifact.path)
        base.leftDirs = [...(base.leftDirs ?? []), ...removeLabTempDirs([base.proxyDir]).left]
    }
    this.setClaims(runId, claims)
    try {
      this.writeOwnedRecord(runId, base)
    } catch (err) {
      this.setClaims(runId, held)
      throw err
    }
    this.onArtifactClaimed()
    if (held.some(h => isSameArtifact(h, claim))) return
    if (claim.kind === 'vm_clone') vmCloneClaimed.publish({ runId, scope: claim.scope })
    if (claim.kind === 'paused_container')
      pausedContainerClaim.publish({ runId, scope: claim.scope })
  }

  /**
   * Drop `artifact` from the ledger and crash record once it is gone; `retained` keeps it named for a retry, the exit
   * reaper and recovery. A record left naming nothing is removed unless the run is booting or active; one still naming a
   * residual once this process no longer holds the run is disowned, so any process may recover or adopt it.
   */
  releaseArtifact(runId: string, artifact: RunArtifact, outcome: DockerRemovalOutcome): void {
    if (outcome === 'retained') return
    this.dropClaims(runId, [artifact])
    const record = this.readOwnRecord(runId)
    if (!record) return
    const rest = withoutArtifact(resourcesOf(record), artifact)
    if (resourcesEmpty(rest) && !this.ownsRun(runId)) removeLabRunRecord(this.stateDir, runId)
    else this.writeSettledRecord(runId, rest, this.ownsRun(runId))
  }

  /** Whether the run's ledger holds a claim (an attach-only run is live exactly while it does). */
  hasOwnedArtifacts(runId: string): boolean {
    return this.ledger.has(runId)
  }

  protected ownedArtifacts(runId: string): readonly LedgerClaim[] {
    return this.ledger.get(runId) ?? []
  }

  protected ledgeredRunIds(): string[] {
    return [...this.ledger.keys()]
  }

  /** Drop claims without touching the record (their custody moved to the live state, a residual, or is gone). */
  protected dropClaims(runId: string, artifacts: readonly RunArtifact[]): void {
    this.setClaims(
      runId,
      this.ownedArtifacts(runId).filter(h => !artifacts.some(a => isSameArtifact(h, a))),
    )
  }

  private setClaims(runId: string, claims: readonly LedgerClaim[]): void {
    if (claims.length === 0) this.ledger.delete(runId)
    else this.ledger.set(runId, claims)
  }

  /** Whether this process still holds the run, so its record must carry this owner's identity. */
  protected ownsRun(runId: string): boolean {
    return this.keepsRun(runId) || isStoppingIn(this.labs.read(runId))
  }
  /** Whether it still will once the stop that is under way has ended. */
  private keepsRun(runId: string): boolean {
    const { kind } = this.labs.read(runId)
    return this.ledger.has(runId) || kind === 'Booting' || kind === 'Running'
  }

  /** Same pid in the same pid namespace (a record without a namespace is matched on pid alone). */
  private isOwnRecord(record: LabRunRecord): boolean {
    if (record.pid !== this.ownerPid) return false
    return !record.pidNs || !this.ownerPidNs || record.pidNs === this.ownerPidNs
  }

  /** The run's record, or `null` when none exists; one that exists but cannot be loaded is never overwritten. */
  private readClaimableRecord(runId: string): LabRunRecord | null {
    validateLabRunId(runId)
    const prior = readLabRunRecord(this.stateDir, runId)
    if (isOk(prior)) return prior.value
    switch (prior.error) {
      case 'missing':
        return null
      case 'refused':
        throw new Error(
          `Lab run ${runId} has an unreadable or untrusted recovery record; refusing to overwrite it.`,
        )
      default:
        return assertNever(prior.error)
    }
  }

  /** The run's record if this process may settle it, else `null`; an unreadable one is reported and left as it is. */
  private readOwnRecord(runId: string): LabRunRecord | null {
    const record = readLabRunRecord(this.stateDir, runId)
    if (isOk(record)) return this.isOwnRecord(record.value) ? record.value : null
    switch (record.error) {
      case 'missing':
        return null
      case 'refused':
        console.warn(
          `[container-supervisor] lab run ${runId}: unreadable recovery record kept as-is`,
        )
        return null
      default:
        return assertNever(record.error)
    }
  }

  hasActiveRun(runId: LabRunId): boolean {
    return this.getActiveRun(runId) !== undefined
  }

  /**
   * Write ahead the crash-recovery record of a boot BEFORE any staging, network, or image build side effect, so a crash
   * mid-boot always leaves a record naming the run (recovery then reaps the union of that record, SQLite rows, and
   * `dev.kovo.run` labels). A prior record's resources are carried forward (folded into the live state by
   * `absorbBootRecord`); an existing but unreadable record refuses the boot rather than being clobbered.
   */
  private writeAheadBoot(runId: string): void {
    const prior = this.readClaimableRecord(runId)
    this.writeOwnedRecord(runId, prior ? resourcesOf(prior) : emptyResources())
  }

  /**
   * Let go of a boot that is over. Its still-empty write-ahead record is dropped; one still naming resources
   * (carried-forward or a cleanup residual) is disowned (pid 0) so `recoverAll()` reclaims it instead of skipping it
   * as live-owned.
   */
  private settleBoot(runId: string): void {
    this.dropClaims(
      runId,
      this.ownedArtifacts(runId).filter(a => a.scope === 'base'),
    )
    const record = this.readOwnRecord(runId)
    if (!record) return
    if (resourcesEmpty(record)) removeLabRunRecord(this.stateDir, runId)
    else this.writeSettledRecord(runId, resourcesOf(record), this.keepsRun(runId))
  }

  /**
   * Retain what an artifact cleanup could not remove, so no caller can drop it. An active run tracks
   * the residual in its state (run teardown reaps it); otherwise it is merged into the run's crash
   * record: under this owner while it still holds the run, else disowned (pid 0) so `recoverAll()` reclaims it.
   */
  retainArtifactResidual(runId: string, residual: LabArtifactResidual): void {
    const { volumes, images, networkName } = residual
    if (volumes.length === 0 && images.length === 0 && networkName === '') return
    const state = stackIn(this.labs.read(runId))
    if (state) {
      state.volumes = [...new Set([...state.volumes, ...volumes])]
      state.builtImages = [...new Set([...state.builtImages, ...images])]
      this.persistStack(runId, state)
      return
    }
    const prior = readLabRunRecord(this.stateDir, runId)
    if (!isOk(prior) && prior.error === 'refused') {
      console.warn(
        `[container-supervisor] lab run ${runId}: unreadable recovery record kept as-is; residual ` +
          `${volumes.length} volume(s), ${images.length} image(s) not merged into it`,
      )
      return
    }
    const base = isOk(prior) ? resourcesOf(prior.value) : emptyResources()
    const merged: LabRunResources = {
      // One network slot: a prior record's network wins; the residual's is `dev.kovo.run`-labelled for recovery.
      ...base,
      networkName: base.networkName || networkName,
      volumes: [...new Set([...base.volumes, ...volumes])],
      images: [...new Set([...(base.images ?? []), ...images])],
    }
    try {
      this.writeSettledRecord(runId, merged, this.ownsRun(runId))
    } catch (err) {
      console.warn(
        `[container-supervisor] could not persist artifact residual for lab run ${runId}: ${errorText(err)}`,
      )
    }
  }

  isBooting(runId: string): boolean {
    return isBootingIn(this.labs.read(runId))
  }

  getActiveRun(runId: LabRunId): SupervisedTargetState | undefined {
    return servingIn(this.labs.read(textOf(runId)))
  }

  listActiveRuns(): SupervisedTargetState[] {
    return this.labs.known().flatMap(runId => servingIn(this.labs.read(runId)) ?? [])
  }

  /** The booted lab answers: from here on it is listed, and only a stop ends it. */
  registerActiveRun(runId: string, state: SupervisedTargetState): void {
    this.absorbBootRecord(runId, state)
    const up = this.labs.send(runId, On.Up({ stack: state }))
    if (isErr(up)) throw new Error(`Lab run ${runId} ${up.error}`)
    this.persistState(runId)
  }

  /**
   * Fold the run's write-ahead record into the state about to go live, BEFORE `persistState` rewrites
   * that record from the state alone. A relaunch's stop of the previous stack (or a prior record
   * carried by `writeAheadBoot`) may have left residual images/volumes there; once folded into the state,
   * every later path (record, `stopRun`, exit reap) keeps draining them. Images carry no
   * `dev.kovo.run` label, so the record is their only recovery handle. Fork bridges, paused containers and VM
   * custody stay claimed, so the exit reaper sees them (the state has no slot for them; the last two carry no run label). Containers and the run network are not folded: they stay label-discoverable, and
   * `containerNames`/`containerIds` are index-paired. An unreadable record throws: going live would overwrite it.
   */
  private absorbBootRecord(runId: string, state: SupervisedTargetState): void {
    const record = this.readClaimableRecord(runId)
    if (!record) return
    // A volume or image a fork claimed stays the fork's: only unclaimed residuals move into the state.
    const claims = this.ownedArtifacts(runId)
    const unclaimedImages = (record.images ?? []).filter(
      image => !claims.some(a => a.kind === 'image' && a.name === image),
    )
    state.builtImages = [...new Set([...state.builtImages, ...unclaimedImages])]
    const unclaimed = record.volumes.filter(
      v => !claims.some(a => a.kind === 'volume' && a.name === v),
    )
    state.volumes = [...new Set([...state.volumes, ...unclaimed])]
    const bridges = (record.forkNetworks ?? []).map(
      name => ({ kind: 'fork_network', name, scope: 'base' }) as const,
    )
    const templates = (record.vmTemplates ?? []).map(
      vm => ({ kind: 'vm_template', ...vm, scope: 'base' }) as const,
    )
    const clones = (record.vmClones ?? []).map(
      vm => ({ kind: 'vm_clone', ...vm, scope: 'base' }) as const,
    )
    const paused = (record.pausedContainers ?? []).map(
      containerId => ({ kind: 'paused_container', containerId, scope: 'base' }) as const,
    )
    const dirs = (record.leftDirs ?? []).map(
      path => ({ kind: 'left_dir', path, scope: 'base' }) as const,
    )
    const residual = [...bridges, ...paused, ...templates, ...clones, ...dirs].filter(
      b => !claims.some(h => isSameArtifact(h, b)),
    )
    this.setClaims(runId, [...claims, ...residual])
  }

  private resourcesOfState(state: SupervisedTargetState): LabRunResources {
    return {
      networkName: state.handle.networkName,
      containerNames: [...state.containerNames],
      containerIds: [...state.containerIds],
      proxyContainerName: state.proxyContainerName,
      volumes: [...state.volumes],
      images: [...state.builtImages],
      sanitizedRepoDir: state.handle.sanitizedRepoDir,
      proxyDir: state.proxyDir,
      startedAt: state.handle.startedAt,
    }
  }

  /**
   * Persist crash-recovery state for an active run, whether or not a SQLite `LabContainerStore` is
   * attached: recovery reaps the union of these records, `lab_containers` rows, and Docker labels
   * (rows never name networks, volumes, images, or scratch dirs). A claim the state now names is the state's.
   */
  persistState(runId: string): void {
    const state = servingIn(this.labs.read(runId))
    if (state) this.persistStack(runId, state)
  }

  private persistStack(runId: string, state: SupervisedTargetState): void {
    this.dropClaims(
      runId,
      this.ownedArtifacts(runId).filter(a => stateNames(state, a)),
    )
    try {
      this.writeOwnedRecord(runId, this.resourcesOfState(state))
    } catch (err) {
      // Label/row reaping still covers containers; surface why scratch dirs/images may need it.
      console.warn(
        `[container-supervisor] could not persist recovery record for lab run ${runId}: ${errorText(err)}`,
      )
    }
  }

  /** Write a record of `resources` plus every ledger claim, stamped with THIS owner's identity (throws on failure). */
  private writeOwnedRecord(runId: string, resources: LabRunResources): void {
    writeLabRunRecord(this.stateDir, {
      ...this.ownedArtifacts(runId).reduce(withArtifact, resources),
      version: 1,
      runId,
      updatedAt: Date.now(),
      pid: this.ownerPid,
      pidNs: this.ownerPidNs,
      pidStartTime: this.ownerStartTime,
      sessionId: SUPERVISOR_SESSION_ID,
    })
  }

  /** `writeOwnedRecord` while this process holds the run, else a disowned (pid 0) record `recoverAll()` reclaims. */
  private writeSettledRecord(runId: string, resources: LabRunResources, owned: boolean): void {
    if (owned) return this.writeOwnedRecord(runId, resources)
    const writer = { pid: this.ownerPid, pidNs: this.ownerPidNs, pidStartTime: this.ownerStartTime }
    writeLabRunRecord(
      this.stateDir,
      {
        ...resources,
        version: 1,
        runId,
        updatedAt: Date.now(),
        pid: 0,
        pidNs: null,
        pidStartTime: null,
      },
      writer,
    )
  }

  recordContainerRow(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
    imageName: string,
    status: LabContainerStatus,
  ): void {
    if (!storage) return
    try {
      storage.recordLabContainer({ runId, containerName, imageName, status })
    } catch {
      // Registry persistence is advisory: label-based reaping still covers a missing row.
    }
  }

  markContainerOrphaned(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
  ): void {
    if (!storage) return
    try {
      storage.markLabContainerOrphaned(runId, containerName)
    } catch {
      // Best-effort: the durable label/recovery record remains the source of truth.
    }
  }

  protected collectStoreOrphanRunIds(storage: LabContainerStore | undefined): string[] {
    if (!storage) return []
    const runIds = new Set<string>()
    try {
      for (const row of storage.listOrphanedLabContainers()) {
        if (
          typeof row.runId === 'string' &&
          /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(row.runId)
        ) {
          runIds.add(row.runId)
        }
      }
    } catch (err) {
      console.warn(`[container-supervisor] lab registry orphan scan failed: ${errorText(err)}`)
    }
    return [...runIds]
  }

  /**
   * Settle a run's crash-recovery record after a cleanup pass: removed only once every owned
   * resource is gone; otherwise rewritten with exactly the residual so a later sweep resumes. The
   * residual record carries no live owner identity (pid 0), so `recoverAll()` always reclaims it.
   * While the run is booting (a relaunch stopping its previous stack) or a fork still holds a claim,
   * the write-ahead record is kept, holding the residual and the claims under this owner's identity.
   */
  settleRunRecord(
    runId: string,
    residual: LabRunResidual,
    startedAt: number,
  ): LabResidualCounts | null {
    const containers = [...new Set(residual.containerNames)]
    const volumes = [...new Set(residual.volumes)]
    const images = [...new Set(residual.images)]
    const forkNetworks = [...new Set(residual.forkNetworks)]
    const { vmTemplates, vmClones, leftDirs } = residual
    const pausedContainers = [...new Set(residual.pausedContainers)]
    const networks = (residual.networkName ? 1 : 0) + forkNetworks.length
    const resources: LabRunResources = {
      networkName: residual.networkName,
      ...(forkNetworks.length > 0 ? { forkNetworks } : {}),
      containerNames: containers,
      containerIds: [],
      volumes,
      images,
      ...(pausedContainers.length > 0 ? { pausedContainers } : {}),
      ...(vmTemplates.length > 0 ? { vmTemplates } : {}),
      ...(vmClones.length > 0 ? { vmClones } : {}),
      ...(leftDirs.length > 0 ? { leftDirs } : {}),
      startedAt,
    }
    const complete =
      containers.length === 0 &&
      volumes.length === 0 &&
      images.length === 0 &&
      networks === 0 &&
      pausedContainers.length === 0 &&
      vmTemplates.length === 0 &&
      vmClones.length === 0 &&
      leftDirs.length === 0 &&
      !residual.listingIncomplete
    const kept = this.keepsRun(runId)
    if (complete && !kept) {
      removeLabRunRecord(this.stateDir, runId)
      return null
    }
    try {
      this.writeSettledRecord(runId, complete ? emptyResources() : resources, kept)
    } catch (err) {
      console.warn(
        `[container-supervisor] could not persist residual record for lab run ${runId}: ${errorText(err)}`,
      )
    }
    if (complete) return null
    const counts: LabResidualCounts = {
      status: 'cleanup_pending',
      containers: containers.length,
      networks,
      volumes: volumes.length,
      images: images.length,
      ...(pausedContainers.length > 0 ? { pausedContainers: pausedContainers.length } : {}),
      ...(vmTemplates.length > 0 ? { vmTemplates: vmTemplates.length } : {}),
      ...(vmClones.length > 0 ? { vmClones: vmClones.length } : {}),
      ...(leftDirs.length > 0 ? { leftDirs: leftDirs.length } : {}),
    }
    console.warn(
      `[container-supervisor] lab run ${runId} cleanup incomplete; retaining recovery record with ` +
        `${counts.containers} container(s), ${counts.networks} network(s), ${counts.volumes} volume(s), ` +
        `${counts.images} image(s) (cleanup_pending)` +
        (vmTemplates.length + vmClones.length > 0
          ? ` (${vmClones.length} VM clone(s), ${vmTemplates.length} VM template(s))`
          : '') +
        (pausedContainers.length > 0
          ? ` (${pausedContainers.length} live container(s) still paused)`
          : '') +
        (leftDirs.length > 0 ? ` (${leftDirs.length} scratch folder(s))` : '') +
        (residual.listingIncomplete ? ' (label listing incomplete)' : ''),
    )
    return counts
  }
}

export function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}
