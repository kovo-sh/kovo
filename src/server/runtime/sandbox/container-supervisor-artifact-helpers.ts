/**
 * What each {@link RunArtifact} kind is to the supervisor (`layer: runtime`): how two are the same, how one enters and
 * leaves a run's crash record, and which ones the live state names. Pure switches, each closed by `assertNever`, split
 * from `container-supervisor-registry.ts`; plus {@link resumeContainer}, the one way a paused container is released.
 */
import { basename, isAbsolute } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { assertNever } from '../../../shared/run-status.ts'
import {
  LAB_CONTAINER_RM_BUSY_RETRY_BACKOFF_MS,
  LAB_S0_UNPAUSE_TIMEOUT_MS,
} from '../../run-safety-budgets.ts'
import {
  LAB_VM_DIR_PREFIX,
  isFullContainerId,
  isLabVmToken,
} from './container-supervisor-contract.ts'
import type {
  DockerRemovalOutcome,
  LabRunRecord,
  LabVmCloneRecord,
  LabVmTemplateRecord,
  LedgerClaim,
  RunArtifact,
  SupervisedTargetState,
} from './container-supervisor-contract.ts'
import {
  isDockerProxyDeniedError,
  isMissingDockerObjectError,
} from './container-supervisor-proxy-denial.ts'

/** Owned-resource body of a crash-recovery record (owner identity is stamped by the writer). */
export type LabRunResources = Omit<
  LabRunRecord,
  'version' | 'runId' | 'updatedAt' | 'pid' | 'pidNs' | 'pidStartTime' | 'sessionId'
>

export function emptyResources(): LabRunResources {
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
export function resourcesOf(record: LabRunRecord): LabRunResources {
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
export function isDisowned(record: LabRunRecord): boolean {
  return record.pid <= 0
}

export function isSameArtifact(a: RunArtifact, b: RunArtifact): boolean {
  switch (a.kind) {
    case 'container':
    case 'volume':
    case 'fork_network':
    case 'image':
      return b.kind === a.kind && a.name === b.name
    case 'paused_container':
      return b.kind === a.kind && a.containerId === b.containerId
    case 'proxy_dir':
    case 'left_dir':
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

/** `artifact` as the ledger holds it; throws on one that recovery could not identify, delete or resume. */
export function ledgerClaim(artifact: RunArtifact, ownerPidNs: string | null): LedgerClaim {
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
    case 'left_dir':
    case 'image':
      return artifact
    case 'paused_container':
      if (!isFullContainerId(artifact.containerId))
        throw new Error('paused_container must be a full 64-hex container id')
      return artifact
    case 'vm_template':
      return claimedVm(artifact, [artifact.templateDir])
    case 'vm_clone':
      if (!isLabVmToken(artifact.vmToken))
        throw new Error('vm_clone token must be 32 lowercase hex characters')
      return claimedVm(artifact, [artifact.overlayDir, artifact.socketDir])
    default:
      return assertNever(artifact)
  }
}

/** Whether the live stack state itself names `artifact` (its teardown then owns it). */
export function stateNames(state: SupervisedTargetState, artifact: RunArtifact): boolean {
  switch (artifact.kind) {
    case 'container':
      return [state.proxyContainerName, ...state.containerNames].includes(artifact.name)
    case 'volume':
      return state.volumes.includes(artifact.name)
    case 'fork_network':
      return state.handle.networkName === artifact.name
    case 'proxy_dir':
      return state.proxyDir === artifact.path
    case 'image':
      return state.builtImages.includes(artifact.name)
    case 'left_dir':
      return state.handle.sanitizedRepoDir === artifact.path
    case 'paused_container':
    case 'vm_template':
    case 'vm_clone':
      return false // the live state has no slot for these: they stay the ledger's
    default:
      return assertNever(artifact)
  }
}

export function withArtifact(resources: LabRunResources, artifact: LedgerClaim): LabRunResources {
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
    case 'left_dir':
      return { ...resources, leftDirs: adding(resources.leftDirs ?? [], artifact.path) }
    case 'image':
      return { ...resources, images: adding(resources.images ?? [], artifact.name) }
    case 'paused_container': {
      const { containerId } = artifact
      return {
        ...resources,
        pausedContainers: adding(resources.pausedContainers ?? [], containerId),
      }
    }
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

export function withoutArtifact(
  resources: LabRunResources,
  artifact: RunArtifact,
): LabRunResources {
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
    case 'left_dir':
      return { ...resources, leftDirs: without(resources.leftDirs ?? [], artifact.path) }
    case 'image':
      return { ...resources, images: without(resources.images ?? [], artifact.name) }
    case 'paused_container':
      return {
        ...resources,
        pausedContainers: without(resources.pausedContainers ?? [], artifact.containerId),
      }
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

/** True when a record names no Docker object, paused container, VM or scratch dir (a pure write-ahead claim). */
export function resourcesEmpty(record: LabRunResources): boolean {
  return (
    record.networkName === '' &&
    (record.forkNetworks ?? []).length === 0 &&
    record.containerNames.length === 0 &&
    record.containerIds.length === 0 &&
    !record.proxyContainerName &&
    record.volumes.length === 0 &&
    (record.images ?? []).length === 0 &&
    (record.pausedContainers ?? []).length === 0 &&
    (record.vmTemplates ?? []).length === 0 &&
    (record.vmClones ?? []).length === 0 &&
    !record.sanitizedRepoDir &&
    !record.proxyDir &&
    (record.leftDirs ?? []).length === 0
  )
}

export function isVmTemplateRecord(raw: unknown): raw is LabVmTemplateRecord {
  const vm = raw as Partial<LabVmTemplateRecord> | null
  return isVmDir(vm?.templateDir) && typeof vm?.pidNs === 'string'
}

export function isVmCloneRecord(raw: unknown): raw is LabVmCloneRecord {
  const vm = raw as Partial<LabVmCloneRecord> | null
  return (
    typeof vm?.vmToken === 'string' &&
    isLabVmToken(vm.vmToken) &&
    isVmDir(vm.overlayDir) &&
    isVmDir(vm.socketDir) &&
    typeof vm.pidNs === 'string'
  )
}

/**
 * Resume live container `id`, retrying until `LAB_S0_UNPAUSE_TIMEOUT_MS`. It takes no signal: a caller's abort must never
 * leave a live service frozen. `absent`: the engine says it is not paused, or gone. `retained`: it may still be paused.
 */
export async function resumeContainer(
  engine: (argv: string[], signal: AbortSignal) => Promise<string>,
  id: string,
): Promise<DockerRemovalOutcome> {
  const bound = AbortSignal.timeout(LAB_S0_UNPAUSE_TIMEOUT_MS)
  const isPaused = ['inspect', '--type', 'container', '--format', '{{.State.Paused}}', id]
  for (;;) {
    let failure: unknown
    try {
      await engine(['unpause', id], bound)
      return 'removed'
    } catch (err) {
      failure = err
    }
    try {
      if ((await engine(isPaused, bound)).trim() === 'false') return 'absent'
    } catch (err) {
      if (isMissingDockerObjectError(err)) return 'absent'
    }
    if (bound.aborted || isDockerProxyDeniedError(failure)) {
      const why = failure instanceof Error ? failure.message : String(failure)
      console.warn(`[container-supervisor] live container ${id} may still be paused: ${why}`)
      return 'retained'
    }
    await delay(LAB_CONTAINER_RM_BUSY_RETRY_BACKOFF_MS)
  }
}
