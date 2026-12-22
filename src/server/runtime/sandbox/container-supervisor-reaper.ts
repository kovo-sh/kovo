/**
 * Middle layer of the `ContainerSupervisor` class chain: Docker container/artifact removal with
 * registry-row reconciliation, signal-hook arming, synchronous crash reaping, and graceful stop.
 * Label scans and orphan recovery live in the `ContainerSupervisor` facade class.
 */
import { existsSync } from 'node:fs'
import { setTimeout as delay } from 'node:timers/promises'
import type { Server as TcpServer, Socket } from 'node:net'
import {
  LAB_CONTAINER_RM_BUSY_RETRY_BACKOFF_MS,
  LAB_CONTAINER_RM_TIMEOUT_MS,
} from '../../run-safety-budgets.ts'
import { LAB_LABELS, LAB_PATHS, safeRemoveLabTempDir, spawnDockerSync } from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import {
  labExternalSidecarDetachArgs,
  removeLabExternalSocketDir,
  startLabExternalSidecar,
} from '../lab/lab-external-sidecar.ts'
import type {
  LabExternalSidecarRecord,
  StartLabExternalSidecarInput,
} from '../lab/lab-external-sidecar.ts'
import { releaseLabNetworkSubnet } from '../lab/lab-proxy-container-args.ts'
import { LAB_CACHE_LABEL, LAB_DOCKER_ARGV_BATCH_SIZE } from './container-supervisor-contract.ts'
import type {
  DockerRemovalOutcome,
  LabArtifactCleanup,
  LabContainerStore,
  LabRecoveryResult,
  PersistedLabContainerRef,
  SupervisedTargetState,
} from './container-supervisor-contract.ts'
import {
  isDockerProxyDeniedError,
  removeDockerArtifact,
} from './container-supervisor-proxy-denial.ts'
import { removeLabRunRecord } from './container-supervisor-records.ts'
import { ContainerSupervisorRegistry, errorText } from './container-supervisor-registry.ts'
import { ACTIVE_SUPERVISORS, installSupervisorSignalHooks } from './container-supervisor-signals.ts'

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

/**
 * The single `container rm` argv for every lab removal site: `--volumes` also drops the container's
 * anonymous volumes (a `VOLUME`-declaring DB image otherwise leaks one per run).
 */
export function labContainerRmArgs(...targets: string[]): string[] {
  return ['container', 'rm', '--force', '--volumes', ...targets]
}

/** Image references a run may own: tags (`name:tag`, registry paths), digests, or image ids. */
const LAB_IMAGE_REF_RE = /^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,255}$/

const IMAGE_CACHE_LABEL_FORMAT = `{{index .Config.Labels "${LAB_CACHE_LABEL}"}}`

function isMissingImageError(err: unknown): boolean {
  return /no such image|no such object|not found/i.test(errorText(err))
}

/** Label kinds a run's resources are discoverable by (`dev.kovo.run=<runId>`). */
export type LabLabelKind = 'container' | 'network' | 'volume' | 'image'

/** Full label listing; `failure` makes an unknown listing distinct from an empty one. */
export interface LabLabelListing {
  ids: string[]
  failure: 'denied' | 'error' | null
}

/**
 * Full label listing for one run: callers drain every owned object in argv-bounded batches (never
 * truncated here). `failure` makes an unknown listing distinct from an empty one.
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
    return { ids: out.trim().split(/\s+/).filter(Boolean), failure: null }
  } catch (err) {
    if (isDockerProxyDeniedError(err)) return { ids: [], failure: 'denied' }
    console.warn(`[container-supervisor] ${kind} ls for lab run ${runId} failed: ${errorText(err)}`)
    return { ids: [], failure: 'error' }
  }
}

/** Split a full listing into argv-bounded batches; callers process EVERY batch (no truncation). */
export function dockerArgvBatches<T>(items: readonly T[]): T[][] {
  const batches: T[][] = []
  for (let i = 0; i < items.length; i += LAB_DOCKER_ARGV_BATCH_SIZE) {
    batches.push(items.slice(i, i + LAB_DOCKER_ARGV_BATCH_SIZE))
  }
  return batches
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

export abstract class ContainerSupervisorReaper extends ContainerSupervisorRegistry {
  private startupRecoveryInFlight: Promise<LabRecoveryResult[]> | null = null

  abstract listByLabel(kind: LabLabelKind, runId: string): Promise<string[]>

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

  registerActiveRun(runId: string, state: SupervisedTargetState): void {
    installSupervisorSignalHooks()
    ACTIVE_SUPERVISORS.add(this)
    trackForwarderSockets(state.forwarder)
    this.inFlightBootIds.delete(runId)
    this.absorbBootRecord(runId, state)
    this.active.set(runId, state)
    this.persistState(runId)
  }

  /**
   * Start the run's c57 `kovo-ext` stateless-pipe sidecar and track it for teardown / crash recovery.
   * `owned: true` must name the run's own lab network (removed with the run); an operator network
   * (`owned: false`) must not be it (it is only detached from, never removed).
   */
  async startExternalSidecar(
    runId: string,
    input: Omit<StartLabExternalSidecarInput, 'runId' | 'ownerLabels'>,
  ): Promise<LabExternalSidecarRecord> {
    const state = this.active.get(runId)
    if (!state) throw new Error(`kovo-ext sidecar: lab run ${runId} is not active.`)
    if (this.externalSidecars.has(runId))
      throw new Error(`kovo-ext sidecar: lab run ${runId} already has a sidecar.`)
    if (input.network.owned !== (input.network.name === state.handle.networkName)) {
      throw new Error(
        `kovo-ext sidecar: network ${input.network.name} (owned=${input.network.owned}) must be ` +
          `${input.network.owned ? '' : 'distinct from '}the run's own lab network ${state.handle.networkName}.`,
      )
    }
    const sidecar = await startLabExternalSidecar(this.docker, {
      ...input,
      runId,
      ownerLabels: this.ownerExtraLabels(),
    })
    if (this.active.get(runId) !== state) {
      // The run stopped while the sidecar booted: reap it now instead of leaking an untracked container.
      await this.teardownExternalSidecar(runId, sidecar, state.storage)
      throw new Error(`kovo-ext sidecar: lab run ${runId} stopped during sidecar start.`)
    }
    this.externalSidecars.set(runId, sidecar)
    this.recordContainerRow(state.storage, runId, sidecar.containerName, input.image, 'running')
    this.persistState(runId)
    return sidecar
  }

  /**
   * Tear one sidecar down: detach it from an operator network (never `network rm`), remove the
   * container (registry row reconciled), then remove its socket dir. `socketDirLeft` reports a dir
   * that could not be removed so callers can keep the sidecar in the crash record.
   */
  async teardownExternalSidecar(
    runId: string,
    sidecar: LabExternalSidecarRecord,
    storage: LabContainerStore | undefined,
  ): Promise<{
    container: DockerRemovalOutcome
    socketDirRemoved: boolean
    socketDirLeft: boolean
  }> {
    const detach = labExternalSidecarDetachArgs(sidecar)
    // A failed detach is settled by `rm --force`, which drops every endpoint of the container.
    if (detach) await this.tryDocker(detach, AbortSignal.timeout(10_000))
    const container = await this.removeContainerOutcome(storage, runId, sidecar.containerName)
    const socketDirRemoved = removeLabExternalSocketDir(sidecar)
    const socketDirLeft = !socketDirRemoved && existsSync(sidecar.socketDir)
    if (socketDirLeft)
      console.warn(
        `[container-supervisor] lab run ${runId}: kovo-ext socket dir ${sidecar.socketDir} not removed`,
      )
    return { container, socketDirRemoved, socketDirLeft }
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
   * Drain a run's ephemeral images (explicit names plus `dev.kovo.run` label listings). Each image's
   * `dev.kovo.cache` label is read first: `=1` images are spared (GC'd under `LAB_CACHE_MAX_BYTES`),
   * and an image whose label cannot be read is retained, never removed blind. Engine failures are
   * surfaced and returned as `remaining` so callers report `cleanup_pending`.
   */
  async drainImages(
    runId: string,
    images: readonly string[],
    denied: Set<string>,
  ): Promise<{ spared: number; remaining: string[] }> {
    const remaining: string[] = []
    let spared = 0
    for (const image of new Set(images)) {
      if (!LAB_IMAGE_REF_RE.test(image)) {
        console.warn(`[container-supervisor] lab run ${runId}: refusing malformed image ref`)
        continue
      }
      if (denied.has('image inspect') || denied.has('image rm')) {
        remaining.push(image)
        continue
      }
      let cacheLabel: string
      try {
        cacheLabel = (
          await this.docker(
            ['image', 'inspect', '-f', IMAGE_CACHE_LABEL_FORMAT, image],
            AbortSignal.timeout(5_000),
          )
        ).trim()
      } catch (err) {
        if (isMissingImageError(err)) continue
        if (isDockerProxyDeniedError(err)) denied.add('image inspect')
        console.warn(
          `[container-supervisor] lab run ${runId}: image ${image} inspect failed: ${errorText(err)}`,
        )
        remaining.push(image)
        continue
      }
      if (cacheLabel === '1') {
        spared += 1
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
    return { spared, remaining }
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
    if (drained.remaining.length === 0 && images.remaining.length === 0 && networkName === '') {
      return { status: 'complete', volumes: [], images: [], networkName: '' }
    }
    const residual = { volumes: drained.remaining, images: images.remaining, networkName }
    this.retainArtifactResidual(runId, residual)
    return { status: 'cleanup_pending', ...residual }
  }

  async sweepOrphanContainersForRun(runId: string): Promise<void> {
    const ids = await this.listByLabel('container', runId)
    for (const batch of dockerArgvBatches(ids)) {
      const batchRemoved = await this.tryDocker(
        labContainerRmArgs(...batch),
        AbortSignal.timeout(10_000),
      )
      if (!batchRemoved && batch.length > 1) {
        await Promise.all(
          batch.map(id => this.tryDocker(labContainerRmArgs(id), AbortSignal.timeout(5_000))),
        )
      }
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
   * Synchronous best-effort reaping used from SIGINT/SIGTERM/exit handlers where async cleanup
   * cannot run. `spawnDockerSync` yields `''` on any failure, so a network/volume counts as removed
   * only when Docker echoes its name back; otherwise the crash record is kept so the next
   * `recoverAll` reaps it (and its `/28` subnet) instead of the resource leaking unrecorded.
   */
  reapSyncAll(): void {
    const removedSync = (args: string[], name: string): boolean =>
      name !== '' && spawnDockerSync(args).trim().split(/\s+/).includes(name)
    for (const [runId, state] of this.active.entries()) {
      for (const name of [state.proxyContainerName, ...state.containerNames]) {
        if (/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(name))
          spawnDockerSync(labContainerRmArgs(name))
      }
      for (const id of state.containerIds) {
        if (/^[a-f0-9]{12,64}$/.test(id)) spawnDockerSync(labContainerRmArgs(id))
      }
      const sidecar = this.externalSidecars.get(runId)
      if (sidecar) {
        const detach = labExternalSidecarDetachArgs(sidecar)
        if (detach) spawnDockerSync(detach)
        spawnDockerSync(labContainerRmArgs(sidecar.containerName))
        removeLabExternalSocketDir(sidecar)
      }
      for (const listed of spawnDockerSync([
        'ps',
        '-aq',
        '--filter',
        `label=${LAB_LABELS.run}=${runId}`,
      ])
        .trim()
        .split(/\s+/)
        .filter(Boolean)) {
        spawnDockerSync(labContainerRmArgs(listed))
      }
      const { networkName } = state.handle
      const networkGone = removedSync(['network', 'rm', networkName], networkName)
      if (networkGone) releaseLabNetworkSubnet(networkName)
      const volumesLeft = state.volumes.filter(v => !removedSync(['volume', 'rm', '--force', v], v))
      // `spawnDockerSync` yields '' on failure: an unreadable cache label keeps the image (never removed blind).
      const imagesLeft = state.builtImages.filter(image => {
        if (!LAB_IMAGE_REF_RE.test(image)) return false
        const cacheLabel = spawnDockerSync([
          'image',
          'inspect',
          '-f',
          IMAGE_CACHE_LABEL_FORMAT,
          image,
        ])
        if (cacheLabel.trim() === '1') return false
        return cacheLabel === '' || !removedSync(['image', 'rm', '--force', image], image)
      })
      safeRemoveLabTempDir(state.handle.sanitizedRepoDir, [LAB_PATHS.repoPrefix])
      safeRemoveLabTempDir(state.proxyDir, [LAB_PATHS.proxyPrefix])
      if (networkGone && volumesLeft.length === 0 && imagesLeft.length === 0) {
        if (!this.inFlightBootIds.has(runId)) removeLabRunRecord(this.stateDir, runId)
      } else
        console.warn(
          `[container-supervisor] lab run ${runId}: exit reap left network/volumes for recoverAll ` +
            `(${imagesLeft.length} image(s) pending)`,
        )
    }
    this.active.clear()
    this.externalSidecars.clear()
  }

  async stopRun(runId: string): Promise<void> {
    const state = this.active.get(runId)
    if (!state) {
      // A booting run's write-ahead record is owned by the boot, never dropped by a stray stop.
      if (!this.inFlightBootIds.has(runId)) removeLabRunRecord(this.stateDir, runId)
      return
    }
    this.active.delete(runId)
    const sidecar = this.externalSidecars.get(runId)
    this.externalSidecars.delete(runId)

    const forwarderClose = await closeForwarderBounded(state.forwarder)
    if (forwarderClose === 'abandoned') {
      console.warn(
        `[lab] run ${runId}: forwarder still held open after ${2 * FORWARDER_CLOSE_GRACE_MS}ms; ` +
          'proceeding to docker rm --force',
      )
    }
    const containerTargets = [state.proxyContainerName, ...state.containerNames]
    // The sidecar goes first: the run's own network cannot be removed while it is still attached.
    const sidecarTeardown = sidecar
      ? await this.teardownExternalSidecar(runId, sidecar, state.storage)
      : null
    const outcomes = await Promise.all(
      containerTargets.map(cname => this.removeContainerOutcome(state.storage, runId, cname)),
    )
    await this.sweepOrphanContainersForRun(runId)
    const labelledImages = await this.labelListing('image', runId)
    const leftover = await this.cleanupDockerArtifacts({
      runId,
      volumes: state.volumes,
      images: [...state.builtImages, ...labelledImages.ids],
      networkName: state.handle.networkName,
    })
    safeRemoveLabTempDir(state.handle.sanitizedRepoDir, [LAB_PATHS.repoPrefix])
    safeRemoveLabTempDir(state.proxyDir, [LAB_PATHS.proxyPrefix])
    this.settleRunRecord(
      runId,
      {
        containerNames: [
          ...containerTargets.filter((name, i) => name !== '' && outcomes[i] === 'retained'),
          ...(sidecar && sidecarTeardown?.container === 'retained' ? [sidecar.containerName] : []),
        ],
        networkName: leftover.networkName,
        volumes: leftover.volumes,
        images: leftover.images,
        listingIncomplete: labelledImages.failure !== null,
      },
      {
        sanitizedRepoDir: state.handle.sanitizedRepoDir,
        proxyDir: state.proxyDir,
        ...(sidecar && (sidecarTeardown?.container === 'retained' || sidecarTeardown?.socketDirLeft)
          ? { externalSidecar: sidecar }
          : {}),
        startedAt: state.handle.startedAt,
      },
    )
  }

  async stopAll(): Promise<void> {
    const ids = [...this.active.keys()]
    await Promise.all(ids.map(id => this.stopRun(id)))
  }
}
