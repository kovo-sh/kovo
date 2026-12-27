/**
 * Bottom layer of the `ContainerSupervisor` class chain: owner identity labels, active/booting
 * run bookkeeping, the run artifact ledger, crash-record persistence, and best-effort `LabContainerStore` row sync.
 * No Docker calls happen in this layer.
 *
 * Run artifact ledger: `claimArtifact` names a resource in memory and in the run's crash record before it is created,
 * `releaseArtifact` drops it once the engine confirms it gone. Every record write here goes through one writer that
 * unions the ledger's claims, so no rewrite (patch swap, residual, settle) can lose a live fork's resources.
 */
import { randomUUID } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { existsSync } from 'node:fs'
import { basename, isAbsolute } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { LAB_PATHS, safeRemoveLabTempDir, validateLabRunId } from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_SESSION_LABEL,
  LAB_OWNER_START_TIME_LABEL,
  LAB_VM_DIR_PREFIX,
  LAB_VM_TOKEN_RE,
} from './container-supervisor-contract.ts'
import type {
  DockerRemovalOutcome,
  LabArtifactCleanup,
  LabContainerStatus,
  LabContainerStore,
  LabResidualCounts,
  LabRunRecord,
  LabRunResidual,
  LabVmCloneRecord,
  LabVmTemplateRecord,
  LedgerClaim,
  RunArtifact,
  SupervisedTargetState,
  VmProcessTable,
} from './container-supervisor-contract.ts'
import {
  labRunRecordPath,
  readTrustedLabRunRecordText,
  removeLabRunRecord,
  writeLabRunRecord,
} from './container-supervisor-records.ts'

const SUPERVISOR_SESSION_ID = randomUUID()

const vmCloneClaimed = channel('lab.supervisor.vm_clone_claimed')

/** Owned-resource body of a crash-recovery record (owner identity is stamped by the writer). */
type LabRunResources = Omit<
  LabRunRecord,
  'version' | 'runId' | 'updatedAt' | 'pid' | 'pidNs' | 'pidStartTime' | 'sessionId'
>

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
  protected readonly active = new Map<string, SupervisedTargetState>()
  protected readonly inFlightBootIds = new Set<string>()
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

  /** Called after every claim; the reaper layer arms the process-exit reaper (an attach-only run registers no lab). */
  protected abstract onArtifactClaimed(): void

  /**
   * Name `artifact` in the run's ledger and crash record BEFORE creating it (idempotent). Refuses (claiming nothing) a
   * record that is unreadable or owned by another process, and a second live proxy dir. A disowned (pid 0) residual is
   * adopted: its resources are carried forward under this owner, and disowned again with the run's last release.
   * A VM artifact recovery could not later identify or delete (malformed token or dir, unknown pid namespace) is refused.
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
        this.active.get(runId)?.proxyDir,
        ...held.map(h => (h.kind === 'proxy_dir' ? h.path : undefined)),
      ]
      if (live.some(path => path && path !== artifact.path))
        throw new Error(`run ${runId} already owns a proxy dir`)
      // The record's single slot may still name a crashed owner's dir (carried forward): nothing dials it any more.
      if (base.proxyDir !== artifact.path)
        safeRemoveLabTempDir(base.proxyDir, [LAB_PATHS.proxyPrefix])
    }
    this.setClaims(runId, claims)
    try {
      this.writeOwnedRecord(runId, base)
    } catch (err) {
      this.setClaims(runId, held)
      throw err
    }
    this.onArtifactClaimed()
    if (claim.kind === 'vm_clone' && !held.some(h => isSameArtifact(h, claim)))
      vmCloneClaimed.publish({ runId, scope: claim.scope })
  }

  /**
   * Drop `artifact` from the ledger and crash record once it is gone; `retained` keeps it named for a retry, the exit
   * reaper and recovery. A record left naming nothing is removed unless the run is booting or active; one still naming a
   * residual once this process no longer holds the run is disowned, so any process may recover or adopt it.
   */
  releaseArtifact(runId: string, artifact: RunArtifact, outcome: DockerRemovalOutcome): void {
    if (outcome === 'retained') return
    this.dropClaims(runId, [artifact])
    const record = readLabRunRecord(this.stateDir, runId)
    if (!record || !this.isOwnRecord(record)) return
    const rest = withoutArtifact(resourcesOf(record), artifact)
    if (resourcesEmpty(rest) && !this.ownsRun(runId)) removeLabRunRecord(this.stateDir, runId)
    else this.writeSettledRecord(runId, rest)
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
  private ownsRun(runId: string): boolean {
    return this.active.has(runId) || this.inFlightBootIds.has(runId) || this.ledger.has(runId)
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
    if (!prior && existsSync(labRunRecordPath(this.stateDir, runId))) {
      throw new Error(
        `Lab run ${runId} has an unreadable or untrusted recovery record; refusing to overwrite it.`,
      )
    }
    return prior
  }

  hasActiveRun(runId: string): boolean {
    return this.active.has(runId)
  }

  /**
   * Claim a boot AND write ahead its crash-recovery record BEFORE any staging, network, or image
   * build side effect, so a crash mid-boot always leaves a record naming the run (recovery then reaps
   * the union of that record, SQLite rows, and `dev.kovo.run` labels). A prior record's resources are
   * carried forward (folded into the live state by `absorbBootRecord`); an existing but unreadable
   * record refuses the boot rather than being clobbered.
   */
  markBooting(runId: string): void {
    const prior = this.readClaimableRecord(runId)
    this.writeOwnedRecord(runId, prior ? resourcesOf(prior) : emptyResources())
    this.inFlightBootIds.add(runId)
  }

  /**
   * Release the boot claim. A failed boot's still-empty write-ahead record is dropped; one still
   * naming resources (carried-forward or a cleanup residual) is disowned (pid 0) so `recoverAll()`
   * reclaims it instead of skipping it as live-owned.
   */
  clearBooting(runId: string): void {
    this.inFlightBootIds.delete(runId)
    if (this.active.has(runId)) return
    this.dropClaims(
      runId,
      this.ownedArtifacts(runId).filter(a => a.scope === 'base'),
    )
    const record = readLabRunRecord(this.stateDir, runId)
    if (!record || !this.isOwnRecord(record)) return
    if (resourcesEmpty(record)) removeLabRunRecord(this.stateDir, runId)
    else this.writeSettledRecord(runId, resourcesOf(record))
  }

  /**
   * Retain what an artifact cleanup could not remove, so no caller can drop it. An active run tracks
   * the residual in its state (run teardown reaps it); otherwise it is merged into the run's crash
   * record: under this owner while it still holds the run, else disowned (pid 0) so `recoverAll()` reclaims it.
   */
  retainArtifactResidual(runId: string, residual: LabArtifactResidual): void {
    const { volumes, images, networkName } = residual
    if (volumes.length === 0 && images.length === 0 && networkName === '') return
    const state = this.active.get(runId)
    if (state) {
      state.volumes = [...new Set([...state.volumes, ...volumes])]
      state.builtImages = [...new Set([...state.builtImages, ...images])]
      this.persistState(runId)
      return
    }
    const prior = readLabRunRecord(this.stateDir, runId)
    if (!prior && existsSync(labRunRecordPath(this.stateDir, runId))) {
      console.warn(
        `[container-supervisor] lab run ${runId}: unreadable recovery record kept as-is; residual ` +
          `${volumes.length} volume(s), ${images.length} image(s) not merged into it`,
      )
      return
    }
    const base = prior ? resourcesOf(prior) : emptyResources()
    const merged: LabRunResources = {
      // One network slot: a prior record's network wins; the residual's is `dev.kovo.run`-labelled for recovery.
      ...base,
      networkName: base.networkName || networkName,
      volumes: [...new Set([...base.volumes, ...volumes])],
      images: [...new Set([...(base.images ?? []), ...images])],
    }
    try {
      this.writeSettledRecord(runId, merged)
    } catch (err) {
      console.warn(
        `[container-supervisor] could not persist artifact residual for lab run ${runId}: ${errorText(err)}`,
      )
    }
  }

  isBooting(runId: string): boolean {
    return this.inFlightBootIds.has(runId)
  }

  getActiveRun(runId: string): SupervisedTargetState | undefined {
    return this.active.get(runId)
  }

  listActiveRuns(): SupervisedTargetState[] {
    return [...this.active.values()]
  }

  deleteActiveRun(runId: string): SupervisedTargetState | undefined {
    const state = this.active.get(runId)
    this.active.delete(runId)
    return state
  }

  /**
   * Fold the run's write-ahead record into the state about to go live, BEFORE `persistState` rewrites
   * that record from the state alone. A relaunch's stop of the previous stack (or a prior record
   * carried by `markBooting`) may have left residual images/volumes there; once folded into the state,
   * every later path (record, `stopRun`, exit reap) keeps draining them. Images carry no
   * `dev.kovo.run` label, so the record is their only recovery handle. Fork bridges and VM custody stay
   * claimed, so the exit reaper sees them (the state has no slot for either, and VMs carry no engine label). Containers and the run network are not folded: they stay label-discoverable, and
   * `containerNames`/`containerIds` are index-paired.
   */
  protected absorbBootRecord(runId: string, state: SupervisedTargetState): void {
    const record = readLabRunRecord(this.stateDir, runId)
    if (!record) return
    state.builtImages = [...new Set([...state.builtImages, ...(record.images ?? [])])]
    // A volume a fork claimed stays the fork's: only unclaimed residuals move into the state.
    const claims = this.ownedArtifacts(runId)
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
    const residual = [...bridges, ...templates, ...clones].filter(b => !claims.some(h => isSameArtifact(h, b)))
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
    const state = this.active.get(runId)
    if (!state) return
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
  private writeSettledRecord(runId: string, resources: LabRunResources): void {
    if (this.ownsRun(runId)) return this.writeOwnedRecord(runId, resources)
    writeLabRunRecord(this.stateDir, {
      ...resources,
      version: 1,
      runId,
      updatedAt: Date.now(),
      pid: 0,
      pidNs: null,
      pidStartTime: null,
    })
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
    base: Pick<LabRunRecord, 'sanitizedRepoDir' | 'proxyDir' | 'startedAt'> | null,
  ): LabResidualCounts | null {
    const containers = [...new Set(residual.containerNames)]
    const volumes = [...new Set(residual.volumes)]
    const images = [...new Set(residual.images)]
    const forkNetworks = [...new Set(residual.forkNetworks)]
    const { vmTemplates, vmClones } = residual
    const networks = (residual.networkName ? 1 : 0) + forkNetworks.length
    const resources: LabRunResources = {
      networkName: residual.networkName,
      ...(forkNetworks.length > 0 ? { forkNetworks } : {}),
      containerNames: containers,
      containerIds: [],
      volumes,
      images,
      ...(vmTemplates.length > 0 ? { vmTemplates } : {}),
      ...(vmClones.length > 0 ? { vmClones } : {}),
      ...(base?.sanitizedRepoDir ? { sanitizedRepoDir: base.sanitizedRepoDir } : {}),
      ...(base?.proxyDir ? { proxyDir: base.proxyDir } : {}),
      startedAt: base?.startedAt ?? Date.now(),
    }
    const complete =
      containers.length === 0 &&
      volumes.length === 0 &&
      images.length === 0 &&
      networks === 0 &&
      vmTemplates.length === 0 &&
      vmClones.length === 0 &&
      !residual.listingIncomplete
    if (complete && !this.ownsRun(runId)) {
      removeLabRunRecord(this.stateDir, runId)
      return null
    }
    try {
      this.writeSettledRecord(runId, complete ? emptyResources() : resources)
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
      ...(vmTemplates.length > 0 ? { vmTemplates: vmTemplates.length } : {}),
      ...(vmClones.length > 0 ? { vmClones: vmClones.length } : {}),
    }
    console.warn(
      `[container-supervisor] lab run ${runId} cleanup incomplete; retaining recovery record with ` +
        `${counts.containers} container(s), ${counts.networks} network(s), ${counts.volumes} volume(s), ` +
        `${counts.images} image(s) (cleanup_pending)` +
        (vmTemplates.length + vmClones.length > 0
          ? ` (${vmClones.length} VM clone(s), ${vmTemplates.length} VM template(s))`
          : '') +
        (residual.listingIncomplete ? ' (label listing incomplete)' : ''),
    )
    return counts
  }
}

function emptyResources(): LabRunResources {
  return {
    networkName: '',
    containerNames: [],
    containerIds: [],
    volumes: [],
    images: [],
    startedAt: Date.now(),
  }
}

/** A record's owned resources without its owner identity. */
function resourcesOf(record: LabRunRecord): LabRunResources {
  const {
    version: _version,
    runId: _runId,
    updatedAt: _updatedAt,
    pid: _pid,
    pidNs: _pidNs,
    pidStartTime: _pidStartTime,
    sessionId: _sessionId,
    ...resources
  } = record
  return resources
}

/** Whether no process owns the record (pid 0, as `writeSettledRecord` stamps a residual); `recoverAll()` agrees. */
function isDisowned(record: LabRunRecord): boolean {
  return record.pid <= 0
}

function isSameArtifact(a: RunArtifact, b: RunArtifact): boolean {
  switch (a.kind) {
    case 'container':
    case 'volume':
    case 'fork_network':
      return b.kind === a.kind && a.name === b.name
    case 'proxy_dir':
      return b.kind === a.kind && a.path === b.path
    case 'vm_template':
      return b.kind === a.kind && a.templateDir === b.templateDir
    case 'vm_clone':
      return b.kind === a.kind && isSameClone(a, b)
    default:
      return assertNever(a)
  }
}

type VmCloneNames = Omit<LabVmCloneRecord, 'pidNs'>

/** Dirs count too: one token claimed with other dirs is a second entry, so neither pair is forgotten. */
function isSameClone(a: VmCloneNames, b: VmCloneNames): boolean {
  return a.vmToken === b.vmToken && a.overlayDir === b.overlayDir && a.socketDir === b.socketDir
}

function isVmDir(path: unknown): path is string {
  return (
    typeof path === 'string' && isAbsolute(path) && basename(path).startsWith(LAB_VM_DIR_PREFIX)
  )
}

/** `artifact` as the ledger holds it; throws on a VM artifact that recovery could not identify or delete. */
function ledgerClaim(artifact: RunArtifact, ownerPidNs: string | null): LedgerClaim {
  const claimedVm = <T extends RunArtifact>(vm: T, dirs: readonly string[]) => {
    if (ownerPidNs === null) throw new Error(`${vm.kind} claim needs a readable pid namespace`)
    if (!dirs.every(isVmDir))
      throw new Error(`${vm.kind} dirs must be absolute and named ${LAB_VM_DIR_PREFIX}*`)
    return { ...vm, pidNs: ownerPidNs }
  }
  switch (artifact.kind) {
    case 'container':
    case 'volume':
    case 'fork_network':
    case 'proxy_dir':
      return artifact
    case 'vm_template':
      return claimedVm(artifact, [artifact.templateDir])
    case 'vm_clone':
      if (!LAB_VM_TOKEN_RE.test(artifact.vmToken))
        throw new Error('vm_clone token must be 32 lowercase hex characters')
      return claimedVm(artifact, [artifact.overlayDir, artifact.socketDir])
    default:
      return assertNever(artifact)
  }
}

/** Whether the live stack state itself names `artifact` (its teardown then owns it). */
function stateNames(state: SupervisedTargetState, artifact: RunArtifact): boolean {
  switch (artifact.kind) {
    case 'container':
      return [state.proxyContainerName, ...state.containerNames].includes(artifact.name)
    case 'volume':
      return state.volumes.includes(artifact.name)
    case 'fork_network':
      return state.handle.networkName === artifact.name
    case 'proxy_dir':
      return state.proxyDir === artifact.path
    case 'vm_template':
    case 'vm_clone':
      return false // the live state has no VM slot: a VM stays the ledger's
    default:
      return assertNever(artifact)
  }
}

function withArtifact(resources: LabRunResources, artifact: LedgerClaim): LabRunResources {
  const adding = (names: readonly string[], name: string) => [...new Set([...names, name])]
  switch (artifact.kind) {
    case 'container':
      return { ...resources, containerNames: adding(resources.containerNames, artifact.name) }
    case 'volume':
      return { ...resources, volumes: adding(resources.volumes, artifact.name) }
    case 'fork_network':
      return { ...resources, forkNetworks: adding(resources.forkNetworks ?? [], artifact.name) }
    case 'proxy_dir':
      return { ...resources, proxyDir: artifact.path }
    case 'vm_template': {
      const { templateDir, pidNs } = artifact
      const others = (resources.vmTemplates ?? []).filter(vm => vm.templateDir !== templateDir)
      return { ...resources, vmTemplates: [...others, { templateDir, pidNs }] }
    }
    case 'vm_clone': {
      const { vmToken, overlayDir, socketDir, pidNs } = artifact
      const others = (resources.vmClones ?? []).filter(vm => !isSameClone(vm, artifact))
      return { ...resources, vmClones: [...others, { vmToken, overlayDir, socketDir, pidNs }] }
    }
    default:
      return assertNever(artifact)
  }
}

function withoutArtifact(resources: LabRunResources, artifact: RunArtifact): LabRunResources {
  const { proxyDir, forkNetworks = [], ...rest } = resources
  const without = (names: readonly string[], name: string) => names.filter(n => n !== name)
  switch (artifact.kind) {
    case 'container':
      return { ...resources, containerNames: without(resources.containerNames, artifact.name) }
    case 'volume':
      return { ...resources, volumes: without(resources.volumes, artifact.name) }
    case 'fork_network':
      return { ...resources, forkNetworks: without(forkNetworks, artifact.name) }
    case 'proxy_dir':
      return proxyDir === artifact.path ? { ...rest, forkNetworks } : resources
    case 'vm_template':
      return {
        ...resources,
        vmTemplates: (resources.vmTemplates ?? []).filter(
          vm => vm.templateDir !== artifact.templateDir,
        ),
      }
    case 'vm_clone':
      return {
        ...resources,
        vmClones: (resources.vmClones ?? []).filter(vm => !isSameClone(vm, artifact)),
      }
    default:
      return assertNever(artifact)
  }
}

/** True when a record names no Docker object, VM or scratch dir (a pure write-ahead claim). */
function resourcesEmpty(record: LabRunResources): boolean {
  return (
    record.networkName === '' &&
    (record.forkNetworks ?? []).length === 0 &&
    record.containerNames.length === 0 &&
    record.containerIds.length === 0 &&
    !record.proxyContainerName &&
    record.volumes.length === 0 &&
    (record.images ?? []).length === 0 &&
    (record.vmTemplates ?? []).length === 0 &&
    (record.vmClones ?? []).length === 0 &&
    !record.sanitizedRepoDir &&
    !record.proxyDir
  )
}

function isVmTemplateRecord(raw: unknown): raw is LabVmTemplateRecord {
  const vm = raw as Partial<LabVmTemplateRecord> | null
  return isVmDir(vm?.templateDir) && typeof vm?.pidNs === 'string'
}

function isVmCloneRecord(raw: unknown): raw is LabVmCloneRecord {
  const vm = raw as Partial<LabVmCloneRecord> | null
  return (
    typeof vm?.vmToken === 'string' &&
    LAB_VM_TOKEN_RE.test(vm.vmToken) &&
    isVmDir(vm.overlayDir) &&
    isVmDir(vm.socketDir) &&
    typeof vm.pidNs === 'string'
  )
}

/**
 * Parse a crash-recovery record WITHOUT truncating its owned-resource arrays: the only ceiling is the
 * physical record-byte guard in `-records`, which refuses oversize files fail-closed (`null`). The owner identity
 * (`pid`, `pidNs`, `pidStartTime`, `sessionId`) round-trips as written. A malformed VM entry refuses the whole record,
 * which is then kept on disk: nothing else names that VM, so dropping the entry would orphan it.
 */
export function readLabRunRecord(stateDir: string, runId: string): LabRunRecord | null {
  const read = readTrustedLabRunRecordText(labRunRecordPath(stateDir, runId))
  if (!read.ok) return null
  let parsed: Partial<LabRunRecord>
  try {
    parsed = JSON.parse(read.text) as Partial<LabRunRecord>
  } catch {
    return null
  }
  if (!parsed || parsed.version !== 1 || parsed.runId !== runId) return null
  if (!Array.isArray(parsed.containerNames) || !Array.isArray(parsed.containerIds)) return null
  const { vmTemplates = [], vmClones = [] } = parsed
  if (!Array.isArray(vmTemplates) || !vmTemplates.every(isVmTemplateRecord)) return null
  if (!Array.isArray(vmClones) || !vmClones.every(isVmCloneRecord)) return null
  const strings = (raw: unknown): string[] =>
    Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : []
  const images = strings(parsed.images)
  const forkNetworks = strings(parsed.forkNetworks)
  const isTextOrNull = (v: unknown): v is string | null => typeof v === 'string' || v === null
  return {
    version: 1,
    runId,
    networkName: typeof parsed.networkName === 'string' ? parsed.networkName : '',
    ...(forkNetworks.length > 0 ? { forkNetworks } : {}),
    containerNames: strings(parsed.containerNames),
    containerIds: strings(parsed.containerIds),
    ...(typeof parsed.proxyContainerName === 'string'
      ? { proxyContainerName: parsed.proxyContainerName }
      : {}),
    volumes: strings(parsed.volumes),
    ...(images.length > 0 ? { images } : {}),
    ...(vmTemplates.length > 0 ? { vmTemplates } : {}),
    ...(vmClones.length > 0 ? { vmClones } : {}),
    ...(typeof parsed.sanitizedRepoDir === 'string'
      ? { sanitizedRepoDir: parsed.sanitizedRepoDir }
      : {}),
    ...(typeof parsed.proxyDir === 'string' ? { proxyDir: parsed.proxyDir } : {}),
    startedAt: typeof parsed.startedAt === 'number' ? parsed.startedAt : Date.now(),
    updatedAt: typeof parsed.updatedAt === 'number' ? parsed.updatedAt : Date.now(),
    pid: typeof parsed.pid === 'number' ? parsed.pid : 0,
    ...(isTextOrNull(parsed.pidNs) ? { pidNs: parsed.pidNs } : {}),
    ...(isTextOrNull(parsed.pidStartTime) ? { pidStartTime: parsed.pidStartTime } : {}),
    ...(typeof parsed.sessionId === 'string' ? { sessionId: parsed.sessionId } : {}),
  }
}

export function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}
