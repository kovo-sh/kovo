/**
 * Middle layer of the `ContainerSupervisor` class chain: Docker container/artifact removal with
 * registry-row reconciliation, signal-hook arming, synchronous crash reaping, and graceful stop.
 * Label scans and orphan recovery live in the `ContainerSupervisor` facade class.
 */
import { channel } from 'node:diagnostics_channel'
import { existsSync, readdirSync, readFileSync, readlinkSync } from 'node:fs'
import { setTimeout as delay } from 'node:timers/promises'
import type { Server as TcpServer, Socket } from 'node:net'
import { assertNever } from '../../../shared/run-status.ts'
import {
  LAB_CONTAINER_RM_BUSY_RETRY_BACKOFF_MS,
  LAB_CONTAINER_RM_TIMEOUT_MS,
} from '../../run-safety-budgets.ts'
import { LAB_LABELS, LAB_PATHS, safeRemoveLabTempDir, spawnDockerSync } from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import { releaseLabNetworkSubnet } from '../lab/lab-proxy-container-args.ts'
import { LAB_DOCKER_ARGV_BATCH_SIZE, LAB_VM_DIR_PREFIX } from './container-supervisor-contract.ts'
import type {
  DockerRemovalOutcome,
  LabArtifactCleanup,
  LabContainerStore,
  LabRecoveryResult,
  LabVmCloneRecord,
  LabVmTemplateRecord,
  LedgerClaim,
  PersistedLabContainerRef,
  SupervisedTargetState,
  VmProcessTable,
} from './container-supervisor-contract.ts'
import {
  detachRunNetworkEndpoints,
  isDockerProxyDeniedError,
  removeDockerArtifact,
} from './container-supervisor-proxy-denial.ts'
import { removeLabRunRecord } from './container-supervisor-records.ts'
import {
  ContainerSupervisorRegistry,
  errorText,
  readLabRunRecord,
} from './container-supervisor-registry.ts'
import { readProcStartTicks } from './worker-backend-owner.ts'
import {
  dockerArgvBatches,
  exitReapDeadline,
  labContainerRmArgs,
  registerExitReaper,
  removeContainersSync,
} from './sandbox-exit-hooks.ts'

export { labContainerRmArgs } from './sandbox-exit-hooks.ts'

/**
 * Docker refused a `container rm` only because the container is momentarily busy: another removal of it is already in
 * progress, or its mounts are still releasing. Anything else (a hard failure) is never retried.
 */
function isTransientRemovalBusy(failure: string): boolean {
  const msg = failure.toLowerCase()
  return msg.includes('is already in progress') || msg.includes('device or resource busy')
}

export function isMissingContainerError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err)
  return /no such container|no such object|not found/i.test(msg)
}

/** Image references a run may own: tags (`name:tag`, registry paths), digests, or image ids. */
const LAB_IMAGE_REF_RE = /^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,255}$/

function isMissingImageError(err: unknown): boolean {
  return /no such image|no such object|not found/i.test(errorText(err))
}

/** Label kinds a run's resources are discoverable by (`dev.kovo.run=<runId>`). */
export type LabLabelKind = 'container' | 'network' | 'volume' | 'image'

/** Full label listing: an `unlisted` one names no ids, so it can never be read as "nothing owned". */
export type LabLabelListing =
  | { readonly kind: 'listed'; readonly ids: readonly string[] }
  | { readonly kind: 'unlisted'; readonly failure: 'denied' | 'error' }

/** Run-labelled container sweep: `retained` ids are still held by the engine; `unproven` could not list them. */
export type OrphanSweep =
  | { readonly kind: 'swept'; readonly retained: readonly string[] }
  | { readonly kind: 'unproven'; readonly failure: 'denied' | 'error' }

/**
 * Full label listing for one run: callers drain every owned object in argv-bounded batches (never
 * truncated here).
 */
async function listRunLabel(
  docker: DockerRunner,
  kind: LabLabelKind,
  runId: string,
): Promise<LabLabelListing> {
  const filter = `label=${LAB_LABELS.run}=${runId}`
  const args =
    kind === 'container'
      ? ['ps', '-aq', '--filter', filter]
      : [kind, 'ls', '-q', '--filter', filter]
  try {
    const out = await docker(args, AbortSignal.timeout(10_000))
    return { kind: 'listed', ids: out.trim().split(/\s+/).filter(Boolean) }
  } catch (err) {
    if (isDockerProxyDeniedError(err)) return { kind: 'unlisted', failure: 'denied' }
    console.warn(`[container-supervisor] ${kind} ls for lab run ${runId} failed: ${errorText(err)}`)
    return { kind: 'unlisted', failure: 'error' }
  }
}

/**
 * Grace window for in-flight forwarder traffic during teardown. `server.close()` alone waits for
 * every client socket, so a lingering keep-alive / SSE / WebSocket client would stall teardown
 * before `docker rm --force`; after the grace the tracked sockets are destroyed, and after a second
 * grace teardown proceeds regardless (removing the proxy container severs any untracked relay).
 */
// kovo-cap: physical:LAB_TEARDOWN_LIVENESS_GUARD — bounded forwarder close before docker rm --force.
export const FORWARDER_CLOSE_GRACE_MS = 1_000

/** Live client sockets per forwarder; weakly keyed so a dropped server never pins its sockets. */
const FORWARDER_SOCKETS = new WeakMap<TcpServer, Set<Socket>>()

export function trackForwarderSockets(server: TcpServer): void {
  if (FORWARDER_SOCKETS.has(server)) return
  const sockets = new Set<Socket>()
  FORWARDER_SOCKETS.set(server, sockets)
  server.on('connection', (socket: Socket) => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
  })
}

export type ForwarderCloseOutcome = 'closed' | 'forced' | 'abandoned'

/**
 * Close a run's loopback forwarder within a bounded time: graceful close first, then destroy the
 * tracked client sockets, then give up waiting. Never hangs teardown on a client-held socket.
 */
export async function closeForwarderBounded(
  server: TcpServer,
  graceMs: number = FORWARDER_CLOSE_GRACE_MS,
): Promise<ForwarderCloseOutcome> {
  // The close callback also fires with ERR_SERVER_NOT_RUNNING for an already-closed server.
  const closed = new Promise<true>(res => server.close(() => res(true)))
  const waitGrace = async (): Promise<boolean> => {
    let timer: NodeJS.Timeout | undefined
    const expired = new Promise<false>(res => {
      timer = setTimeout(() => res(false), graceMs)
      timer.unref()
    })
    try {
      return await Promise.race([closed, expired])
    } finally {
      clearTimeout(timer)
    }
  }
  if (await waitGrace()) return 'closed'
  for (const socket of FORWARDER_SOCKETS.get(server) ?? []) socket.destroy()
  return (await waitGrace()) ? 'forced' : 'abandoned'
}

/** Claims by what removes them. */
function claimedNames(claims: readonly LedgerClaim[]) {
  const containers: string[] = []
  const volumes: string[] = []
  const forkNetworks: string[] = []
  const proxyDirs: string[] = []
  const vmTemplates: LabVmTemplateRecord[] = []
  const vmClones: LabVmCloneRecord[] = []
  for (const claim of claims) {
    switch (claim.kind) {
      case 'container':
        containers.push(claim.name)
        break
      case 'volume':
        volumes.push(claim.name)
        break
      case 'fork_network':
        forkNetworks.push(claim.name)
        break
      case 'proxy_dir':
        proxyDirs.push(claim.path)
        break
      case 'vm_template':
        vmTemplates.push({ templateDir: claim.templateDir, pidNs: claim.pidNs })
        break
      case 'vm_clone': {
        const { vmToken, overlayDir, socketDir, pidNs } = claim
        vmClones.push({ vmToken, overlayDir, socketDir, pidNs })
        break
      }
      default:
        assertNever(claim)
    }
  }
  return { containers, volumes, forkNetworks, proxyDirs, vmTemplates, vmClones }
}

/** `read()`, or `fallback` when the process is gone or another user's (never one of our VMs). */
function procRead<T>(read: () => T, fallback: T): T {
  try {
    return read()
  } catch (err) {
    switch ((err as NodeJS.ErrnoException).code) {
      case 'ENOENT':
      case 'ESRCH':
      case 'EACCES':
      case 'EPERM':
        return fallback
      default:
        throw err
    }
  }
}

/** The host's `/proc`. */
export const PROC_VM_PROCESSES: VmProcessTable = {
  pids: () => readdirSync('/proc').map(Number).filter(Number.isSafeInteger),
  cmdline: pid => procRead(() => readFileSync(`/proc/${pid}/cmdline`, 'utf8'), ''),
  identity: pid => {
    const pidNs = procRead(() => readlinkSync(`/proc/${pid}/ns/pid`), null)
    const stat = procRead(() => readFileSync(`/proc/${pid}/stat`, 'utf8'), '')
    // `pid (comm) state ppid pgrp ...`: comm may itself hold spaces and parentheses.
    const [state = '', , pgrp = ''] = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
    if (pgrp === '') return null
    const exited = state === 'Z' || state === 'X'
    return { pidNs, startTicks: readProcStartTicks(pid), pgid: Number(pgrp), exited }
  },
  killGroup: pgid => {
    try {
      process.kill(-pgid, 'SIGKILL')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err
    }
  },
}

const vmCloneReaped = channel('lab.supervisor.vm_clone_reaped')

/** Pause between two looks at a killed VM that has not exited yet. */
export const VM_EXIT_POLL_MS = 10

type VmCustody = {
  readonly vmTemplates: readonly LabVmTemplateRecord[]
  readonly vmClones: readonly LabVmCloneRecord[]
}
/** `vmTemplates` / `vmClones`: what is left. */
type VmReap = VmCustody & { readonly dirsRemoved: number }

/**
 * SIGKILL the process group of `pid` if, read twice, it is still the same process of this pid namespace and still carries
 * `token`. Returns the signalled group, `null` for a pid that exited or was recycled (spared; the next scan decides), and
 * throws when a live carrier of the token may not be signalled.
 */
export function killVmGroup(
  table: VmProcessTable,
  pid: number,
  token: string,
  pidNs: string,
): number | null {
  const first = table.identity(pid)
  if (!first || !table.cmdline(pid).includes(token)) return null
  const now = table.identity(pid)
  if (!now || now.exited || now.startTicks !== first.startTicks || now.pidNs !== first.pidNs)
    return null
  if (now.pidNs !== pidNs || now.startTicks === null)
    throw new Error(`pid ${pid} carries its token but has another or unreadable identity`)
  if (now.pgid <= 1 || now.pgid === table.identity(process.pid)?.pgid)
    throw new Error(`pid ${pid} shares process group ${now.pgid} with this process or init`)
  table.killGroup(now.pgid)
  return now.pgid
}

/**
 * Kill `vms`' processes and, only once a scan proves them gone, remove their dirs. Yields whenever it needs a pause, so
 * recovery awaits it and the exit pass blocks on it. Whatever stays unproven at `deadlineAtMs` is returned as left.
 */
function* reapVms(
  runId: string,
  vms: VmCustody,
  table: VmProcessTable,
  ownPidNs: string | null,
  deadlineAtMs: number,
): Generator<void, VmReap> {
  let dirsRemoved = 0
  const removeDir = (dir: string): boolean => {
    if (safeRemoveLabTempDir(dir, [LAB_VM_DIR_PREFIX])) dirsRemoved += 1
    return !existsSync(dir)
  }
  const keep = (what: string, why: string): void =>
    console.warn(`[container-supervisor] lab run ${runId}: ${what} retained: ${why}`)
  const groups = new Map<string, Set<number>>()
  /** Whether any process of the clone is left, after signalling all that are; throws when it cannot be reaped. */
  const isLive = ({ vmToken, pidNs }: LabVmCloneRecord): boolean => {
    if (pidNs !== ownPidNs) throw new Error(`claimed in pid namespace ${pidNs}`)
    const signalled = groups.get(vmToken) ?? new Set<number>()
    groups.set(vmToken, signalled)
    let live = false
    for (const pid of table.pids()) {
      if (table.cmdline(pid).includes(vmToken)) {
        live = true
        const pgid = killVmGroup(table, pid, vmToken, pidNs)
        if (pgid !== null) signalled.add(pgid)
      } else if (signalled.size > 0) {
        const member = table.identity(pid)
        if (member && !member.exited && signalled.has(member.pgid)) live = true
      }
    }
    return live
  }
  const vmClones: LabVmCloneRecord[] = []
  let waiting = vms.vmClones
  while (waiting.length > 0) {
    const live: LabVmCloneRecord[] = []
    for (const clone of waiting) {
      try {
        if (isLive(clone)) live.push(clone)
        else if (removeDir(clone.overlayDir) && removeDir(clone.socketDir))
          vmCloneReaped.publish({ runId })
        else throw new Error('its dirs could not be removed')
      } catch (err) {
        vmClones.push(clone)
        keep(`VM clone ${clone.vmToken}`, errorText(err))
      }
    }
    waiting = live
    if (waiting.length === 0) break
    if (Date.now() >= deadlineAtMs) {
      for (const clone of waiting) keep(`VM clone ${clone.vmToken}`, 'still running after SIGKILL')
      vmClones.push(...waiting)
      break
    }
    yield
  }
  const vmTemplates = vms.vmTemplates.filter(({ templateDir, pidNs }) => {
    try {
      if (vmClones.length > 0) throw new Error('a clone of the run is left')
      if (pidNs !== ownPidNs) throw new Error(`claimed in pid namespace ${pidNs}`)
      const user = table.pids().find(pid => table.cmdline(pid).includes(templateDir))
      if (user !== undefined) throw new Error(`pid ${user} still names it`)
      if (!removeDir(templateDir)) throw new Error('it could not be removed')
      return false
    } catch (err) {
      keep(`VM template ${templateDir}`, errorText(err))
      return true
    }
  })
  return { vmTemplates, vmClones, dirsRemoved }
}

export abstract class ContainerSupervisorReaper extends ContainerSupervisorRegistry {
  private startupRecoveryInFlight: Promise<LabRecoveryResult[]> | null = null

  labelListing(kind: LabLabelKind, runId: string): Promise<LabLabelListing> {
    return listRunLabel(this.docker, kind, runId)
  }

  abstract deleteContainerRow(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
  ): void

  abstract recoverAll(
    storage?: LabContainerStore,
    options?: {
      includeLiveOwners?: boolean
      persistedContainers?: ReadonlyArray<PersistedLabContainerRef>
    },
  ): Promise<LabRecoveryResult[]>

  /** {@link reapVms} for the async paths, under the same bound as one container removal. */
  protected async drainVms(runId: string, vms: VmCustody): Promise<VmReap> {
    const deadlineAtMs = Date.now() + LAB_CONTAINER_RM_TIMEOUT_MS
    const pass = reapVms(runId, vms, this.vmProcesses, this.ownerPidNs, deadlineAtMs)
    let step = pass.next()
    while (!step.done) {
      await delay(VM_EXIT_POLL_MS)
      step = pass.next()
    }
    return step.value
  }

  private drainVmsSync(runId: string, vms: VmCustody, deadlineAtMs: number): VmReap {
    const pass = reapVms(runId, vms, this.vmProcesses, this.ownerPidNs, deadlineAtMs)
    const pause = new Int32Array(new SharedArrayBuffer(4))
    let step = pass.next()
    while (!step.done) {
      Atomics.wait(pause, 0, 0, VM_EXIT_POLL_MS)
      step = pass.next()
    }
    return step.value
  }

  protected override onArtifactClaimed(): void {
    registerExitReaper(this)
  }

  registerActiveRun(runId: string, state: SupervisedTargetState): void {
    registerExitReaper(this)
    trackForwarderSockets(state.forwarder)
    this.inFlightBootIds.delete(runId)
    this.absorbBootRecord(runId, state)
    this.active.set(runId, state)
    this.persistState(runId)
  }

  async tryDocker(args: string[], signal?: AbortSignal): Promise<boolean> {
    return (await this.dockerFailure(args, signal ?? AbortSignal.timeout(10_000))) === null
  }

  /** Run one Docker argv: `null` on a clean exit, else the failure's text (Docker's stderr / timeout reason). */
  async dockerFailure(args: string[], signal: AbortSignal): Promise<string | null> {
    try {
      await this.docker(args, signal)
      return null
    } catch (err) {
      return errorText(err)
    }
  }

  /**
   * Remove a Docker container and delete its SQLite registry row ONLY when removal actually
   * succeeded (or `inspect` explicitly reports the container no longer exists). If removal fails
   * and Docker cannot confirm absence, keep the row marked `'orphaned'` for `recoverAll()`.
   */
  async removeContainerAndRow(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
  ): Promise<boolean> {
    return (await this.removeContainerOutcome(storage, runId, containerName)) === 'removed'
  }

  /** `removeContainerAndRow` with the tri-state outcome recovery needs to decide record retention. */
  async removeContainerOutcome(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
  ): Promise<DockerRemovalOutcome> {
    // `rm --force` alone waits the runtime's default stop grace (Podman: 10s SIGTERM before SIGKILL); an explicit
    // zero-grace stop kills at once on Docker and Podman. Best-effort: a missing or already-stopped container (or any
    // other stop failure) never blocks the `rm` below, which alone decides the outcome; its text rides the warning.
    const stopFailure = await this.dockerFailure(
      ['container', 'stop', '--time', '0', containerName],
      AbortSignal.timeout(LAB_CONTAINER_RM_TIMEOUT_MS),
    )
    const rm = labContainerRmArgs(containerName)
    let rmFailure = await this.dockerFailure(rm, AbortSignal.timeout(LAB_CONTAINER_RM_TIMEOUT_MS))
    if (rmFailure !== null && isTransientRemovalBusy(rmFailure)) {
      // A competing removal (or a still-unmounting volume) holds the container: re-issue once after a short backoff.
      await delay(LAB_CONTAINER_RM_BUSY_RETRY_BACKOFF_MS)
      rmFailure = await this.dockerFailure(rm, AbortSignal.timeout(LAB_CONTAINER_RM_TIMEOUT_MS))
    }
    if (rmFailure === null) {
      this.deleteContainerRow(storage, runId, containerName)
      return 'removed'
    }
    let retainedBy: string
    try {
      await this.docker(['inspect', '-f', '{{.Id}}', containerName], AbortSignal.timeout(5_000))
      // Container still exists in Docker: keep row marked orphaned so recoverAll() can reap it later.
      retainedBy = 'container still present'
    } catch (err) {
      if (isMissingContainerError(err)) {
        this.deleteContainerRow(storage, runId, containerName)
        return 'absent'
      }
      // Docker daemon unreachable or transient error: never drop the tracked row silently.
      retainedBy = `inspect failed: ${errorText(err)}`
    }
    this.markContainerOrphaned(storage, runId, containerName)
    console.warn(
      `[container-supervisor] lab run ${runId}: container ${containerName} retained for orphan reaping ` +
        `(${retainedBy}); docker container rm failed: ${rmFailure}` +
        (stopFailure === null ? '' : `; docker container stop --time 0 failed: ${stopFailure}`),
    )
    return 'retained'
  }

  /**
   * Drain EVERY given volume in argv-bounded batches. A failed batch falls back to per-volume
   * removal so exactly the volumes Docker still holds are returned as `remaining`; a proxy 403
   * stops further calls (the verb is refused wholesale) and leaves the rest `remaining`.
   */
  async drainVolumes(
    runId: string,
    volumes: readonly string[],
    denied: Set<string>,
  ): Promise<{ removed: number; remaining: string[] }> {
    const remaining: string[] = []
    let removed = 0
    const batches = dockerArgvBatches([...new Set(volumes)])
    for (const batch of batches) {
      if (denied.has('volume rm')) {
        remaining.push(...batch)
        continue
      }
      // Only a clean batch exit proves every volume gone; any failure is resolved per volume.
      if (
        (await removeDockerArtifact(this.docker, ['volume', 'rm', '--force', ...batch], denied)) ===
        'removed'
      ) {
        removed += batch.length
        continue
      }
      for (const volume of batch) {
        const outcome = denied.has('volume rm')
          ? 'retained'
          : await removeDockerArtifact(this.docker, ['volume', 'rm', '--force', volume], denied)
        if (outcome === 'retained') remaining.push(volume)
        else removed += 1
      }
    }
    if (batches.length > 1 || remaining.length > 0) {
      console.warn(
        `[container-supervisor] lab run ${runId}: drained ${removed}/${removed + remaining.length} volume(s) ` +
          `in ${batches.length} batch(es) of <=${LAB_DOCKER_ARGV_BATCH_SIZE}; ${remaining.length} remaining`,
      )
    }
    return { removed, remaining }
  }

  /**
   * Drain a run's ephemeral images (explicit names plus `dev.kovo.run` label listings). Engine failures
   * are surfaced and returned as the remaining images so callers report `cleanup_pending`.
   */
  async drainImages(
    runId: string,
    images: readonly string[],
    denied: Set<string>,
  ): Promise<string[]> {
    const remaining: string[] = []
    for (const image of new Set(images)) {
      if (!LAB_IMAGE_REF_RE.test(image)) {
        console.warn(`[container-supervisor] lab run ${runId}: refusing malformed image ref`)
        continue
      }
      if (denied.has('image rm')) {
        remaining.push(image)
        continue
      }
      try {
        await this.docker(['image', 'rm', '--force', image], AbortSignal.timeout(10_000))
      } catch (err) {
        if (isMissingImageError(err)) continue
        if (isDockerProxyDeniedError(err)) denied.add('image rm')
        console.warn(
          `[container-supervisor] lab run ${runId}: image ${image} not removed: ${errorText(err)}`,
        )
        remaining.push(image)
      }
    }
    return remaining
  }

  /**
   * Remove run-owned networks, detaching first whatever foreign endpoint still pins one. Only a gone network returns
   * its subnet slot to the allocator pool; the ones the engine still holds are returned as `remaining`.
   */
  async drainNetworks(
    networks: Iterable<string>,
    denied: Set<string>,
  ): Promise<{ removed: number; remaining: string[] }> {
    const remaining: string[] = []
    let removed = 0
    for (const network of new Set(networks)) {
      await detachRunNetworkEndpoints(this.docker, network, denied)
      const outcome = await removeDockerArtifact(this.docker, ['network', 'rm', network], denied)
      if (outcome === 'removed') removed += 1
      if (outcome === 'retained') remaining.push(network)
      else releaseLabNetworkSubnet(network)
    }
    return { removed, remaining }
  }

  /**
   * Artifact cleanup; `cleanup_pending` names exactly what Docker still holds, and that residual is
   * already retained for the run (`retainArtifactResidual`) so no caller can leak it by dropping the result.
   */
  async cleanupDockerArtifacts(params: {
    runId: string
    volumes?: readonly string[]
    images?: readonly string[]
    networkName?: string
  }): Promise<LabArtifactCleanup> {
    const { runId } = params
    const denied = new Set<string>()
    const drained = await this.drainVolumes(runId, params.volumes ?? [], denied)
    const images = await this.drainImages(runId, params.images ?? [], denied)
    let networkName = ''
    if (params.networkName) {
      if (
        (await removeDockerArtifact(this.docker, ['network', 'rm', params.networkName], denied)) ===
        'retained'
      ) {
        networkName = params.networkName
      } else {
        // Removing a run's bridge network also returns its `/28` subnet slot to the allocator pool.
        releaseLabNetworkSubnet(params.networkName)
      }
    }
    if (drained.remaining.length === 0 && images.length === 0 && networkName === '') {
      return { status: 'complete', volumes: [], images: [], networkName: '' }
    }
    const residual = { volumes: drained.remaining, images, networkName }
    this.retainArtifactResidual(runId, residual)
    return { status: 'cleanup_pending', ...residual }
  }

  /** Remove every run-labelled container; a failed batch is resolved per container, so `retained` is exact. */
  async sweepOrphanContainersForRun(runId: string): Promise<OrphanSweep> {
    const listing = await this.labelListing('container', runId)
    if (listing.kind === 'unlisted') return { kind: 'unproven', failure: listing.failure }
    const retained: string[] = []
    for (const batch of dockerArgvBatches(listing.ids)) {
      if (await this.tryDocker(labContainerRmArgs(...batch), AbortSignal.timeout(10_000))) continue
      // The listing yields ids, not registry names: no SQLite row is keyed by them.
      const outcomes = await Promise.all(
        batch.map(id => this.removeContainerOutcome(undefined, runId, id)),
      )
      retained.push(...batch.filter((_, i) => outcomes[i] === 'retained'))
    }
    return { kind: 'swept', retained }
  }

  /**
   * Sweep a failed boot's containers. What the engine still holds is claimed into the write-ahead record, which
   * `clearBooting` disowns for `recoverAll`. Never throws: the caller is already reporting the boot failure.
   */
  async sweepFailedBoot(runId: string): Promise<void> {
    const sweep = await this.sweepOrphanContainersForRun(runId)
    switch (sweep.kind) {
      case 'swept':
        try {
          for (const name of sweep.retained)
            this.claimArtifact(runId, { kind: 'container', name, scope: 'base' })
        } catch (err) {
          console.warn(
            `[container-supervisor] lab run ${runId}: ${sweep.retained.length} retained container(s) ` +
              `not recorded: ${errorText(err)}`,
          )
        }
        return
      case 'unproven':
        console.warn(
          `[container-supervisor] lab run ${runId}: failed-boot container sweep unproven ` +
            `(listing ${sweep.failure}); only containers named in its record are retained`,
        )
        return
      default:
        return assertNever(sweep)
    }
  }

  /**
   * Idempotent startup recovery hook for server initialization. Coalesces concurrent boot calls
   * so Docker + SQLite orphan reaping runs cleanly without racing itself or mid-boot runs.
   */
  ensureStartupRecovery(
    storage?: LabContainerStore,
    options: {
      includeLiveOwners?: boolean
      persistedContainers?: ReadonlyArray<PersistedLabContainerRef>
    } = {},
  ): Promise<LabRecoveryResult[]> {
    if (!this.startupRecoveryInFlight) {
      this.startupRecoveryInFlight = this.recoverAll(storage, options).finally(() => {
        this.startupRecoveryInFlight = null
      })
    }
    return this.startupRecoveryInFlight
  }

  /**
   * Synchronous best-effort reaping used from SIGINT/SIGTERM/SIGHUP/exit handlers where async cleanup
   * cannot run: the containers of every active run and every ledgered claim (attach-only runs, forks) go first in
   * shared batches, then each run's artifacts. VM clones are signalled even past the deadline (no engine call).
   * No engine command starts past `deadlineAtMs`. `spawnDockerSync` yields `''` on any failure, so a
   * network/volume counts as removed only when Docker echoes its name back; otherwise the crash record is
   * kept so the next `recoverAll` reaps it (and its `/28` subnet) instead of leaking it unrecorded.
   */
  reapSyncAll(deadlineAtMs: number = exitReapDeadline()): void {
    const engine = (args: string[], timeoutMs = 5_000): string => {
      const remainingMs = deadlineAtMs - Date.now()
      return remainingMs > 0 ? spawnDockerSync(args, Math.min(timeoutMs, remainingMs)) : ''
    }
    const removedSync = (args: string[], name: string): boolean =>
      name !== '' && engine(args).trim().split(/\s+/).includes(name)
    const containers: string[] = []
    const runs = new Map(
      [...new Set([...this.active.keys(), ...this.ledgeredRunIds()])].map(runId => [
        runId,
        { state: this.active.get(runId), claims: this.ownedArtifacts(runId) },
      ]),
    )
    for (const [runId, { state, claims }] of runs) {
      const listed = engine(['ps', '-aq', '--filter', `label=${LAB_LABELS.run}=${runId}`])
      containers.push(
        ...[
          ...(state ? [state.proxyContainerName, ...state.containerNames] : []),
          ...claimedNames(claims).containers,
        ].filter(name => /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(name)),
        ...(state?.containerIds ?? []).filter(id => /^[a-f0-9]{12,64}$/.test(id)),
        ...listed.trim().split(/\s+/).filter(Boolean),
      )
    }
    const containersGone = new Set<string>()
    removeContainersSync(containers, (args, timeoutMs) => {
      const out = engine(args, timeoutMs)
      if (args[1] === 'rm') for (const name of out.trim().split(/\s+/)) containersGone.add(name)
      return out
    })
    const claimGone = (claim: LedgerClaim, vmsLeft: VmCustody): boolean => {
      switch (claim.kind) {
        case 'container':
          return containersGone.has(claim.name)
        case 'volume':
          return removedSync(['volume', 'rm', '--force', claim.name], claim.name)
        case 'fork_network': {
          const gone = removedSync(['network', 'rm', claim.name], claim.name)
          if (gone) releaseLabNetworkSubnet(claim.name)
          return gone
        }
        case 'proxy_dir':
          safeRemoveLabTempDir(claim.path, [LAB_PATHS.proxyPrefix])
          return !existsSync(claim.path)
        case 'vm_template':
          return !vmsLeft.vmTemplates.some(vm => vm.templateDir === claim.templateDir)
        case 'vm_clone':
          return !vmsLeft.vmClones.some(vm => vm.vmToken === claim.vmToken)
        default:
          return assertNever(claim)
      }
    }
    for (const [runId, { state, claims }] of runs) {
      const vmsLeft = this.drainVmsSync(runId, claimedNames(claims), deadlineAtMs)
      const claimsGone = claims.filter(claim => claimGone(claim, vmsLeft))
      const claimsLeft = claims.length - claimsGone.length
      if (!state) {
        for (const claim of claimsGone) this.releaseArtifact(runId, claim, 'removed')
        this.dropClaims(runId, claims)
        if (claimsLeft > 0)
          console.warn(
            `[container-supervisor] lab run ${runId}: exit reap left ${claimsLeft} artifact(s) for recoverAll`,
          )
        continue
      }
      const { networkName } = state.handle
      const networkGone = removedSync(['network', 'rm', networkName], networkName)
      if (networkGone) releaseLabNetworkSubnet(networkName)
      const volumesLeft = state.volumes.filter(v => !removedSync(['volume', 'rm', '--force', v], v))
      const imagesLeft = state.builtImages.filter(
        image =>
          LAB_IMAGE_REF_RE.test(image) && !removedSync(['image', 'rm', '--force', image], image),
      )
      safeRemoveLabTempDir(state.handle.sanitizedRepoDir, [LAB_PATHS.repoPrefix])
      safeRemoveLabTempDir(state.proxyDir, [LAB_PATHS.proxyPrefix])
      this.dropClaims(runId, claims)
      if (networkGone && volumesLeft.length + imagesLeft.length + claimsLeft === 0) {
        if (!this.inFlightBootIds.has(runId)) removeLabRunRecord(this.stateDir, runId)
      } else
        console.warn(
          `[container-supervisor] lab run ${runId}: exit reap left network/volumes for recoverAll ` +
            `(${imagesLeft.length} image(s), ${claimsLeft} claimed artifact(s) pending)`,
        )
    }
    this.active.clear()
  }

  async stopRun(runId: string): Promise<void> {
    const state = this.active.get(runId)
    if (!state) {
      // A booting run's write-ahead record is owned by the boot, and one naming live claims by the forks that hold
      // them: neither is dropped by a stray stop. Nor is one naming VMs, which no engine label would find again.
      if (this.inFlightBootIds.has(runId) || this.hasOwnedArtifacts(runId)) return
      const record = readLabRunRecord(this.stateDir, runId)
      if (!record?.vmClones && !record?.vmTemplates) removeLabRunRecord(this.stateDir, runId)
      return
    }
    this.active.delete(runId)

    const forwarderClose = await closeForwarderBounded(state.forwarder)
    if (forwarderClose === 'abandoned') {
      console.warn(
        `[lab] run ${runId}: forwarder still held open after ${2 * FORWARDER_CLOSE_GRACE_MS}ms; ` +
          'proceeding to docker rm --force',
      )
    }
    // Forks are disposed before their run stops: a claim still held is one their teardown could not remove.
    const claims = this.ownedArtifacts(runId)
    const claimed = claimedNames(claims)
    const containerTargets = [
      ...new Set([state.proxyContainerName, ...state.containerNames, ...claimed.containers]),
    ]
    const outcomes = await Promise.all(
      containerTargets.map(cname => this.removeContainerOutcome(state.storage, runId, cname)),
    )
    const sweep = await this.sweepOrphanContainersForRun(runId)
    const labelledImages = await this.labelListing('image', runId)
    const vms = await this.drainVms(runId, claimed)
    const bridges = await this.drainNetworks(claimed.forkNetworks, new Set())
    const leftover = await this.cleanupDockerArtifacts({
      runId,
      volumes: [...state.volumes, ...claimed.volumes],
      images: [
        ...state.builtImages,
        ...(labelledImages.kind === 'listed' ? labelledImages.ids : []),
      ],
      networkName: state.handle.networkName,
    })
    safeRemoveLabTempDir(state.handle.sanitizedRepoDir, [LAB_PATHS.repoPrefix])
    for (const dir of [state.proxyDir, ...claimed.proxyDirs])
      safeRemoveLabTempDir(dir, [LAB_PATHS.proxyPrefix])
    this.dropClaims(runId, claims) // whatever the engine still holds is in the residual below
    this.settleRunRecord(
      runId,
      {
        containerNames: [
          ...containerTargets.filter((name, i) => name !== '' && outcomes[i] === 'retained'),
          ...(sweep.kind === 'swept' ? sweep.retained : []),
        ],
        networkName: leftover.networkName,
        forkNetworks: bridges.remaining,
        volumes: leftover.volumes,
        images: leftover.images,
        vmTemplates: vms.vmTemplates,
        vmClones: vms.vmClones,
        listingIncomplete: labelledImages.kind === 'unlisted' || sweep.kind === 'unproven',
      },
      {
        sanitizedRepoDir: state.handle.sanitizedRepoDir,
        proxyDir: state.proxyDir,
        startedAt: state.handle.startedAt,
      },
    )
  }

  async stopAll(): Promise<void> {
    const ids = [...this.active.keys()]
    await Promise.all(ids.map(id => this.stopRun(id)))
  }
}
