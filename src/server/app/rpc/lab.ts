/** RPC handlers for the per-run local LabRunner stack (`src/actions.ts` lab server functions). */
import { scanTargetRefusal } from '../../../domain/project-inputs.ts'
import { tmpdir } from 'node:os'
import { egressFetch, isLoopbackLiteral } from '../../boundary/egress/gateway.ts'
import { assertLabRunnerAllowed, labBootTimeoutMs } from '../../lab-runner.ts'
import { textOf } from '../../core/ids/lab-ids.ts'
import type { LabFsSentinelMount } from '../../runtime/lab/lab-runner-types.ts'
import { readLabMail as readMail } from '../../runtime/lab/lab-mail.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../../runtime/lab/oss-onboarder.ts'
import { registerRunDisposer } from '../../run-disposers.ts'
import type { LabTargetHandle } from '../../lab-runner.ts'
import { labConfigOfProject } from './lab-config-of-project.ts'
import { resolvePrimaryLabRepoDir } from '../../worker-session-reader.ts'
import type { ActionContext } from '../action-context.ts'

/** Out-of-root FS sentinels minted by product lab launches (`ctx.prove.fileBoundary`), keyed by run id. */
const ownedSentinelsByRun = new Map<string, LabFsSentinelMount>()
/**
 * Single-flight guard: the sentinel minted by the one in-flight `startRunLab` boot per run id. Overlapping
 * starts are refused before any owned sentinel is touched, so a racing call never tears down an active boot.
 */
const inflightBootSentinelsByRun = new Map<string, LabFsSentinelMount>()

function releaseOwnedLabFsSentinel(runId: string): void {
  const mount = ownedSentinelsByRun.get(runId)
  ownedSentinelsByRun.delete(runId)
  if (mount) removeLabFsSentinel(mount)
}

function disposeRunLabFsSentinels(runId: string): void {
  const owned = ownedSentinelsByRun.get(runId)
  const inflight = inflightBootSentinelsByRun.get(runId)
  ownedSentinelsByRun.delete(runId)
  inflightBootSentinelsByRun.delete(runId)
  if (owned) removeLabFsSentinel(owned)
  if (inflight) removeLabFsSentinel(inflight)
}

// Product-launched lab sentinels never outlive their run (lab stop releases them earlier).
registerRunDisposer('lab:owned-fs-sentinel', disposeRunLabFsSentinels)

export function serializeLabTarget(handle: LabTargetHandle | undefined) {
  if (!handle) return null
  return {
    targetId: handle.targetId,
    runId: textOf(handle.runId),
    networkName: handle.networkName,
    containerName: handle.containerName,
    containerNames: handle.containerNames,
    origin: handle.origin,
    baseUrls: handle.baseUrls,
    hostPort: handle.hostPort,
    internalPort: handle.internalPort,
    healthPath: handle.healthPath,
    seededPersonas: handle.seededPersonas,
    startedAt: handle.startedAt,
  }
}

async function startRunLab({ store, execution }: ActionContext, data: { runId: string }) {
  const db = store()
  const run = db.run(data.runId)
  const project = db.project(run.projectId)
  const refusal = scanTargetRefusal(project.seeds)
  if (refusal) throw new Error(refusal)
  assertLabRunnerAllowed('local-lab')
  if (!project.labConfig?.enabled) {
    throw new Error('Enable local lab in Project settings before starting LabRunner.')
  }
  const labConfig = labConfigOfProject(project.labConfig)
  const repoDir = resolvePrimaryLabRepoDir(db.directory, project.id, project.labConfig.repo)
  if (inflightBootSentinelsByRun.has(run.id)) {
    throw new Error('LabRunner is already starting for this run; wait for the in-flight boot to finish.')
  }
  // Per-run out-of-root FS sentinels (`ctx.prove.fileBoundary`), removed on lab stop or run cleanup.
  const fsSentinelMount = mintLabFsSentinel({ baseDir: tmpdir() })
  inflightBootSentinelsByRun.set(run.id, fsSentinelMount)
  try {
    const handle = await execution().labRunner.startLabTarget({
      runId: run.id,
      environment: 'local-lab',
      repoDir,
      labConfig,
      storage: db,
      projectId: project.id,
      fsSentinelMount,
      signal: AbortSignal.timeout(labBootTimeoutMs(labConfig)),
    })
    if (inflightBootSentinelsByRun.get(run.id) !== fsSentinelMount) {
      // Run state was disposed mid-boot: the disposer already removed this sentinel; never re-own it.
      await execution().labRunner.stopLabTarget(run.id)
      throw new Error('LabRunner boot finished after its run was disposed; lab sentinel already released.')
    }
    // The relaunch has replaced the previous stack: only now release the previous owned sentinel.
    releaseOwnedLabFsSentinel(run.id)
    ownedSentinelsByRun.set(run.id, fsSentinelMount)
    return { target: serializeLabTarget(handle) }
  } catch (err) {
    // Release only the sentinel THIS call minted; the previously owned (active) sentinel stays intact.
    if (ownedSentinelsByRun.get(run.id) !== fsSentinelMount) removeLabFsSentinel(fsSentinelMount)
    throw err
  } finally {
    if (inflightBootSentinelsByRun.get(run.id) === fsSentinelMount) inflightBootSentinelsByRun.delete(run.id)
  }
}

async function stopRunLab({ execution }: ActionContext, data: { runId: string }) {
  try {
    await execution().labRunner.stopLabTarget(data.runId)
  } finally {
    releaseOwnedLabFsSentinel(data.runId)
  }
  return { stopped: true }
}

async function checkRunLabHealth({ execution }: ActionContext, data: { runId: string }) {
  const handle = execution().labRunner.getTarget(data.runId)
  if (!handle) {
    return { running: false, healthy: false, message: 'Lab stack is not running.' }
  }
  try {
    const originUrl = new URL(handle.origin)
    if (originUrl.protocol !== 'http:' && originUrl.protocol !== 'https:') {
      throw new Error(`Lab health check refused unsupported scheme "${originUrl.protocol}".`)
    }
    if (originUrl.username || originUrl.password) {
      throw new Error('Lab health check refused embedded credentials in lab origin.')
    }
    if (!isLoopbackLiteral(originUrl.hostname)) {
      throw new Error(`Lab health check refused non-loopback origin host "${originUrl.hostname}".`)
    }
    const rawPath = handle.healthPath.trim()
    const path = rawPath.startsWith('/') ? rawPath : '/' + rawPath
    if (path.startsWith('//')) {
      throw new Error('Lab health check refused protocol-relative healthPath.')
    }
    const targetUrl = new URL(path, originUrl.origin)
    if (targetUrl.origin !== originUrl.origin || targetUrl.username || targetUrl.password) {
      throw new Error('Lab health check refused healthPath escaping the pinned loopback origin.')
    }
    // Lab targets are host-bound loopback proxies (`http://127.0.0.1:<port>`): dial through the canonical
    // EgressGateway pinned strictly to that loopback origin + host (public/RFC1918/ULA/metadata blocked, no redirects).
    const res = await egressFetch(targetUrl.href, { method: 'GET', redirect: 'manual' }, {
      allowedOrigins: [originUrl.origin],
      allowedLoopbackOnlyHosts: [originUrl.hostname],
      followRedirects: false,
      timeoutMs: 3_000,
    })
    await res.body?.cancel().catch(() => undefined)
    return {
      running: true,
      healthy: res.status < 500,
      statusCode: res.status,
      origin: handle.origin,
      message: `HTTP ${res.status} at ${targetUrl.href}`,
    }
  } catch (err) {
    return {
      running: true,
      healthy: false,
      origin: handle.origin,
      message: err instanceof Error ? err.message : 'Health check failed.',
    }
  }
}

function readLabMail(
  { store }: ActionContext,
  data: Omit<Parameters<typeof readMail>[0], 'dataDir'>,
) {
  return readMail({ ...data, dataDir: store().directory })
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const labRpc = Object.freeze({
  startRunLab,
  stopRunLab,
  checkRunLabHealth,
  readLabMail,
})
