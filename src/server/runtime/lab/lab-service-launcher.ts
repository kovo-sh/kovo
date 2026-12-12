/**
 * c58 M1/M2 `LabServiceLauncher`: launches the services of a closed {@link LabBootPlan} in topological order.
 *
 * - Every engine call goes through the injected SANDBOX-RULE runner (`runDocker` -> `runEngineArgv`), never a raw CLI.
 * - Container env reaches the engine ONLY through a `0600` `--env-file` written into the run's owner-only (`0700`)
 *   scratch dir and unlinked as soon as the engine returned — never `-e K=V` (argv is world-readable in `/proc`).
 * - Every image `Config.Volumes` path becomes a `uid:gid`-owned `0700` tmpfs on the `--read-only` rootfs, so a declared
 *   `VOLUME` never materializes as an anonymous (unlabelled, unreaped) engine volume.
 * - Each container is named in the run's crash-recovery record BEFORE `docker run` (write-ahead through the
 *   `ContainerSupervisor` boot claim), so a crash mid-launch always leaves a record that recovery reaps.
 * - Readiness is a `TCP_PROBE` over the runtime `LabStdioMuxBridge` (the host never routes to the `--internal` network);
 *   each dependent launches only after its dependencies answered. The only bound is the caller's operator deadline signal.
 *   An unanswered probe inspects the container: an early exit fails at once with its exit code and a bounded log tail.
 * - Law 8: every plan service needs an explicit env entry and the owner labels must validate (`labOwnerLabelArgs`);
 *   neither falls back silently (a container missing owner labels reads as ownerless and a sibling recovery reaps it).
 *
 * Failures are {@link LabServiceLaunchError} values rendered by the exhaustive {@link describeLabServiceLaunchError}.
 */
import { createHash } from 'node:crypto'
import { closeSync, lstatSync, openSync, unlinkSync, writeSync } from 'node:fs'
import { isAbsolute, join, posix } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import { readLabRunRecord, writeLabRunRecord } from '../sandbox/container-supervisor.ts'
import { lowerLabServiceRunArgs } from './lab-boot-plan.ts'
import { labOwnerLabelArgs } from './lab-proxy-container-args.ts'
import type { LabBootPlan } from './lab-boot-plan.ts'
import { validateLabRunId } from './lab-proxy-relay.ts'
import {
  FORBIDDEN_ENV_KEYS,
  LAB_CONTAINER_USER_ENV,
  LAB_LABELS,
  SAFE_ENV_KEY,
  SAFE_SERVICE_NAME,
  assertSafeLabImageReference,
  assertValidNonRootNumericUser,
} from './lab-proxy-spec.ts'
import type { DockerRunner, LabServiceSpec } from './lab-proxy-spec.ts'
import type { LabStdioMuxBridge } from './lab-stdio-mux.ts'

/** Durable write-ahead of each container name into the run's crash-recovery record (throwing refuses the launch). */
export interface LabLaunchLedger {
  writeAhead(runId: string, containerName: string): void
}

/** Service resources the plan left unset (the plan already clamped every value it carries). */
export interface LabServiceResourceDefaults {
  readonly memoryLimit: string
  readonly cpus: string
  readonly pidsLimit: number
}

export interface LabServiceLaunchInput {
  readonly runId: string
  readonly networkName: string
  readonly plan: LabBootPlan
  /** Image reference per plan service (built image id, `--locked` pin, or the declared image). */
  readonly images: ReadonlyMap<string, string>
  /** Boot env per plan service, `$ref(origin:…)` slots already resolved (`resolveLabBootEnv`). */
  readonly env: ReadonlyMap<string, Readonly<Record<string, string>>>
  /** Non-root numeric `uid:gid` every service container runs as. */
  readonly user: string
  /** The run's owner-only (`0700`) disk scratch dir; env files live here only while `docker run` reads them. */
  readonly scratchDir: string
  readonly resources: LabServiceResourceDefaults
  /** Owner identity labels (`ContainerSupervisor.ownerExtraLabels()`). */
  readonly ownerLabels: Readonly<Record<string, string>>
  /** Operator boot deadline (and run cancellation); the readiness loop has no other bound. */
  readonly signal: AbortSignal
  readonly probe: { readonly intervalMs: number; readonly timeoutMs: number }
}

export interface LabServiceLauncherPorts {
  readonly engine: DockerRunner
  readonly ledger: LabLaunchLedger
  readonly readiness: Pick<LabStdioMuxBridge, 'tcpProbe'>
}

export type LabServiceReadiness =
  | { readonly kind: 'tcp_ready'; readonly port: number; readonly probes: number }
  | { readonly kind: 'no_port' }
  /** Started, but readiness failed (only ever reported in a failed launch's `launched` list). */
  | { readonly kind: 'unconfirmed' }

export interface LaunchedLabPlanService {
  readonly service: string
  readonly containerName: string
  readonly containerId: string
  readonly image: string
  readonly configVolumeTmpfs: readonly string[]
  readonly readiness: LabServiceReadiness
}

export type LabServiceLaunchError =
  | { readonly kind: 'image_missing'; readonly service: string }
  | { readonly kind: 'scratch_untrusted'; readonly scratchDir: string; readonly reason: string }
  | {
      readonly kind: 'env_rejected'
      readonly service: string
      readonly key: string
      readonly reason: string
    }
  | { readonly kind: 'env_missing'; readonly service: string }
  | { readonly kind: 'owner_labels_rejected'; readonly reason: string }
  | { readonly kind: 'config_volume_rejected'; readonly service: string; readonly path: string }
  | {
      readonly kind: 'engine_failed'
      readonly service: string
      readonly step: string
      readonly message: string
    }
  | { readonly kind: 'write_ahead_failed'; readonly service: string; readonly message: string }
  | {
      readonly kind: 'not_ready'
      readonly service: string
      readonly port: number
      readonly cause: string
    }
  | {
      readonly kind: 'container_exited'
      readonly service: string
      readonly status: string
      readonly exitCode: number
      readonly oomKilled: boolean
      /** Last `docker logs --tail` stdout, byte-bounded (a truncation note is appended when cut). */
      readonly logs: string
    }

export type LabServiceLaunchResult =
  | { readonly ok: true; readonly services: readonly LaunchedLabPlanService[] }
  | {
      readonly ok: false
      readonly error: LabServiceLaunchError
      /** Containers already started (each also named in the write-ahead record); the caller's teardown reaps them. */
      readonly launched: readonly LaunchedLabPlanService[]
    }

export function describeLabServiceLaunchError(error: LabServiceLaunchError): string {
  switch (error.kind) {
    case 'image_missing':
      return `lab launch: service "${error.service}" has no image reference`
    case 'scratch_untrusted':
      return `lab launch: scratch dir ${error.scratchDir} refused (${error.reason})`
    case 'env_rejected':
      return `lab launch: service "${error.service}" env "${error.key}" rejected (${error.reason})`
    case 'env_missing':
      return `lab launch: service "${error.service}" has no resolved boot env entry`
    case 'owner_labels_rejected':
      return `lab launch: owner labels rejected (${error.reason})`
    case 'config_volume_rejected':
      return `lab launch: service "${error.service}" image volume "${error.path}" is not a safe tmpfs target`
    case 'engine_failed':
      return `lab launch: service "${error.service}" ${error.step} failed: ${error.message}`
    case 'write_ahead_failed':
      return `lab launch: service "${error.service}" write-ahead record failed: ${error.message}`
    case 'not_ready':
      return `lab launch: service "${error.service}" port ${error.port} not ready (${error.cause})`
    case 'container_exited':
      return (
        `lab launch: service "${error.service}" container ${error.status} before readiness ` +
        `(exitCode=${error.exitCode} oomKilled=${error.oomKilled}); logs:\n${error.logs}`
      )
    default:
      return assertNever(error, 'Unhandled lab service launch error')
  }
}

class LaunchRefused extends Error {
  readonly error: LabServiceLaunchError
  constructor(error: LabServiceLaunchError) {
    super(describeLabServiceLaunchError(error))
    this.error = error
  }
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

/**
 * Production ledger over the supervisor's boot claim: `markBooting` wrote the owned record, and each container is
 * appended to it here. A run that is not booting under this owner refuses the launch instead of writing unowned state.
 */
export function supervisorLaunchLedger(
  supervisor: Pick<ContainerSupervisor, 'stateDir' | 'ownerPid' | 'isBooting'>,
): LabLaunchLedger {
  return {
    writeAhead(runId, containerName) {
      if (!supervisor.isBooting(runId)) throw new Error(`run ${runId} holds no boot claim`)
      const record = readLabRunRecord(supervisor.stateDir, runId)
      if (record === null || record.pid !== supervisor.ownerPid) {
        throw new Error(
          `run ${runId} write-ahead record is missing or not owned by pid ${supervisor.ownerPid}`,
        )
      }
      if (record.containerNames.includes(containerName)) return
      writeLabRunRecord(supervisor.stateDir, {
        ...record,
        containerNames: [...record.containerNames, containerName],
      })
    },
  }
}

/** Deterministic per-run container name for a plan service (a valid engine object name). */
export function labPlanContainerName(runId: string, service: string): string {
  const run =
    validateLabRunId(runId)
      .replace(/[^a-z0-9]/gi, '')
      .slice(0, 12)
      .toLowerCase() || 'run'
  const svc =
    service
      .replace(/[^a-z0-9]/gi, '')
      .slice(0, 20)
      .toLowerCase() || 'svc'
  const digest = createHash('sha256').update(`${runId}\0${service}`).digest('hex').slice(0, 8)
  return `kovo-lab-${run}-${svc}-${digest}`
}

function assertOwnerOnlyScratch(scratchDir: string): void {
  const refuse = (reason: string): never => {
    throw new LaunchRefused({ kind: 'scratch_untrusted', scratchDir, reason })
  }
  if (!isAbsolute(scratchDir)) refuse('not absolute')
  let st: ReturnType<typeof lstatSync>
  try {
    st = lstatSync(scratchDir)
  } catch (err) {
    return refuse(messageOf(err))
  }
  if (st.isSymbolicLink() || !st.isDirectory()) refuse('not a real directory')
  if ((st.mode & 0o077) !== 0) refuse(`mode 0${(st.mode & 0o777).toString(8)} is not owner-only`)
  const uid = typeof process.getuid === 'function' ? process.getuid() : null
  if (uid !== null && st.uid !== uid) refuse('foreign owner')
}

/** Synthetic lab env first, plan env after (the plan wins), each pair validated for the line-based env-file format. */
function serviceEnvLines(
  service: LabServiceSpec,
  planEnv: Readonly<Record<string, string>>,
): string {
  const env: Record<string, string> = { KOVO_LAB: '1' }
  if (service.internalPort !== undefined) {
    env.PORT = String(service.internalPort)
    env.HOST = '0.0.0.0'
  }
  Object.assign(env, planEnv)
  const lines: string[] = []
  for (const [key, value] of Object.entries(env)) {
    const reject = (reason: string): never => {
      throw new LaunchRefused({ kind: 'env_rejected', service: service.name, key, reason })
    }
    if (!SAFE_ENV_KEY.test(key)) reject('unsafe key')
    if (FORBIDDEN_ENV_KEYS.has(key)) reject('forbidden key')
    // The env-file format is one `KEY=VALUE` per line: a newline / NUL would smuggle a second assignment.
    if (/[\r\n\0]/.test(value)) reject('value spans lines')
    lines.push(`${key}=${value}\n`)
  }
  return lines.join('')
}

/** Exclusive `0600` create (`wx`: never follows or reuses an existing path) for secret-bearing lab files. */
export function writeOwnerOnlyFile(path: string, body: string): void {
  const fd = openSync(path, 'wx', 0o600)
  try {
    writeSync(fd, body)
  } finally {
    closeSync(fd)
  }
}

/** Command argv: an array runs as-is, a string runs under `sh -c`; an array entrypoint's tail prefixes the command. */
function serviceCommand(service: LabServiceSpec): { entrypoint: string | null; cmd: string[] } {
  const raw = service.command ?? service.startCommand
  let cmd: string[] = []
  if (Array.isArray(raw)) cmd = [...raw]
  else if (typeof raw === 'string' && raw.trim()) cmd = ['sh', '-c', raw.trim()]
  const entry = service.entrypoint
  if (Array.isArray(entry)) {
    return entry.length === 0
      ? { entrypoint: null, cmd }
      : { entrypoint: entry[0], cmd: [...entry.slice(1), ...cmd] }
  }
  return { entrypoint: typeof entry === 'string' && entry.trim() ? entry.trim() : null, cmd }
}

async function engineStep(
  ports: LabServiceLauncherPorts,
  service: string,
  step: string,
  argv: string[],
  signal: AbortSignal,
): Promise<string> {
  try {
    return await ports.engine(argv, signal, 'lab')
  } catch (err) {
    throw new LaunchRefused({ kind: 'engine_failed', service, step, message: messageOf(err) })
  }
}

/** Image `Config.Volumes` paths not already covered by a plan mount, each as a `uid:gid` `0700` tmpfs spec. */
async function configVolumeTmpfs(
  ports: LabServiceLauncherPorts,
  service: LabServiceSpec,
  image: string,
  user: string,
  signal: AbortSignal,
): Promise<string[]> {
  const out = await engineStep(
    ports,
    service.name,
    'image inspect',
    ['image', 'inspect', '--format', '{{json .Config.Volumes}}', image],
    signal,
  )
  let parsed: unknown
  try {
    parsed = JSON.parse(out.trim() || 'null')
  } catch (err) {
    throw new LaunchRefused({
      kind: 'engine_failed',
      service: service.name,
      step: 'image inspect',
      message: messageOf(err),
    })
  }
  if (parsed === null) return []
  if (typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new LaunchRefused({
      kind: 'engine_failed',
      service: service.name,
      step: 'image inspect',
      message: 'Config.Volumes is not an object',
    })
  }
  const covered = new Set((service.mounts ?? []).map(mount => posix.normalize(mount.target)))
  covered.add('/tmp')
  const [uid, gid] = user.split(':')
  const specs: string[] = []
  for (const path of Object.keys(parsed).sort()) {
    // `--tmpfs <path>:<opts>` is colon / comma delimited: such a path cannot be expressed safely, so it fails closed.
    if (!path.startsWith('/') || /[:,\s\0]/.test(path) || posix.normalize(path) !== path) {
      throw new LaunchRefused({ kind: 'config_volume_rejected', service: service.name, path })
    }
    if (covered.has(path)) continue
    // Size is bounded by the container's `--memory` cgroup clamp (tmpfs pages charge to the container).
    specs.push(`${path}:rw,nosuid,nodev,uid=${uid},gid=${gid},mode=0700`)
  }
  return specs
}

/** Lab/run/service labels plus the owner labels, validated fail-closed by the shared `labOwnerLabelArgs`. */
function labelArgs(input: LabServiceLaunchInput, service: string): string[] {
  const labels = [
    `${LAB_LABELS.lab}=1`,
    `${LAB_LABELS.run}=${input.runId}`,
    `${LAB_LABELS.service}=${service}`,
  ]
  return [...labels.flatMap(label => ['--label', label]), ...ownerLabelArgs(input)]
}

function ownerLabelArgs(input: LabServiceLaunchInput): string[] {
  try {
    return labOwnerLabelArgs(input.ownerLabels)
  } catch (err) {
    throw new LaunchRefused({ kind: 'owner_labels_rejected', reason: messageOf(err) })
  }
}

/** Pure `docker run` argv for one plan service; env rides only on `--env-file`. */
function buildLabServiceLaunchArgs(input: {
  readonly launch: LabServiceLaunchInput
  readonly service: LabServiceSpec
  readonly containerName: string
  readonly image: string
  readonly envFile: string
  readonly configVolumeTmpfs: readonly string[]
}): string[] {
  const { launch, service } = input
  const user = assertValidNonRootNumericUser(launch.user, LAB_CONTAINER_USER_ENV)
  const image = assertSafeLabImageReference(input.image, `lab service "${service.name}"`)
  const aliases = [...new Set([service.name, ...(service.networkAliases ?? [])])].filter(alias =>
    SAFE_SERVICE_NAME.test(alias),
  )
  const memory = service.memoryLimit ?? launch.resources.memoryLimit
  const { entrypoint, cmd } = serviceCommand(service)
  return [
    'run',
    '--detach',
    '--pull=never',
    '--name',
    input.containerName,
    '--network',
    launch.networkName,
    ...aliases.flatMap(alias => ['--network-alias', alias]),
    '--user',
    user,
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges',
    '--read-only',
    '--tmpfs',
    '/tmp:rw,nosuid,nodev,size=64m',
    ...input.configVolumeTmpfs.flatMap(spec => ['--tmpfs', spec]),
    '--memory',
    memory,
    '--memory-swap',
    memory,
    '--cpus',
    service.cpus ?? launch.resources.cpus,
    '--pids-limit',
    String(service.pidsLimit ?? launch.resources.pidsLimit),
    ...labelArgs(launch, service.name),
    '--env-file',
    input.envFile,
    ...lowerLabServiceRunArgs(service, launch.runId),
    ...(entrypoint === null ? [] : ['--entrypoint', entrypoint]),
    '--',
    image,
    ...cmd,
  ]
}

// kovo-cap: physical: crash-log lines requested from the engine (the CLI buffers the whole answer in memory).
const LAB_CRASH_LOG_TAIL_LINES = 200
/** Physical bound on the crash-log excerpt folded into a launch error (a truncation note marks the cut). */
const LAB_CRASH_LOG_BYTES = 8_192

const containerStateSchema = z.object({
  Status: z.string(),
  ExitCode: z.number(),
  OOMKilled: z.boolean(),
})

function boundedLogTail(raw: string): string {
  const bytes = Buffer.from(raw, 'utf8')
  if (bytes.length <= LAB_CRASH_LOG_BYTES) return raw
  const tail = bytes.subarray(bytes.length - LAB_CRASH_LOG_BYTES).toString('utf8')
  return `[truncated: last ${LAB_CRASH_LOG_BYTES} of ${bytes.length} bytes]\n${tail}`
}

/** Fail at once (with exit code + bounded log tail) when the container already exited instead of waiting it out. */
async function assertContainerStillRunning(
  ports: LabServiceLauncherPorts,
  input: LabServiceLaunchInput,
  service: string,
  containerId: string,
): Promise<void> {
  const raw = await engineStep(
    ports,
    service,
    'inspect',
    ['inspect', '--type', 'container', '--format', '{{json .State}}', containerId],
    input.signal,
  )
  let state: z.infer<typeof containerStateSchema>
  try {
    state = containerStateSchema.parse(JSON.parse(raw.trim()) as unknown)
  } catch (err) {
    throw new LaunchRefused({
      kind: 'engine_failed',
      service,
      step: 'inspect',
      message: messageOf(err),
    })
  }
  if (state.Status !== 'exited' && state.Status !== 'dead') return
  const logs = await engineStep(
    ports,
    service,
    'logs',
    ['logs', '--tail', String(LAB_CRASH_LOG_TAIL_LINES), containerId],
    input.signal,
  )
  throw new LaunchRefused({
    kind: 'container_exited',
    service,
    status: state.Status,
    exitCode: state.ExitCode,
    oomKilled: state.OOMKilled,
    logs: boundedLogTail(logs),
  })
}

async function awaitTcpReady(
  ports: LabServiceLauncherPorts,
  input: LabServiceLaunchInput,
  service: LabServiceSpec,
  containerId: string,
): Promise<LabServiceReadiness> {
  const port = service.internalPort
  if (port === undefined) return { kind: 'no_port' }
  let probes = 0
  let cause = 'deadline'
  while (!input.signal.aborted) {
    probes += 1
    const probe = await ports.readiness.tcpProbe(service.name, port, input.probe.timeoutMs)
    if (!probe.ok) {
      throw new LaunchRefused({
        kind: 'not_ready',
        service: service.name,
        port,
        cause: `mux_${probe.error.kind}`,
      })
    }
    if (probe.reachable) return { kind: 'tcp_ready', port, probes }
    cause = probe.code
    await assertContainerStillRunning(ports, input, service.name, containerId)
    try {
      await delay(input.probe.intervalMs, undefined, { signal: input.signal })
    } catch {
      break
    }
  }
  throw new LaunchRefused({
    kind: 'not_ready',
    service: service.name,
    port,
    cause: `aborted_after_${cause}`,
  })
}

async function launchOne(
  ports: LabServiceLauncherPorts,
  input: LabServiceLaunchInput,
  service: LabServiceSpec,
  launched: LaunchedLabPlanService[],
): Promise<void> {
  const image = input.images.get(service.name)
  if (image === undefined) throw new LaunchRefused({ kind: 'image_missing', service: service.name })
  const tmpfs = await configVolumeTmpfs(ports, service, image, input.user, input.signal)
  const containerName = labPlanContainerName(input.runId, service.name)
  const envFile = join(input.scratchDir, `${containerName}.env`)
  const argv = buildLabServiceLaunchArgs({
    launch: input,
    service,
    containerName,
    image,
    envFile,
    configVolumeTmpfs: tmpfs,
  })
  const planEnv = input.env.get(service.name)
  if (planEnv === undefined) throw new LaunchRefused({ kind: 'env_missing', service: service.name })
  const envBody = serviceEnvLines(service, planEnv)
  try {
    ports.ledger.writeAhead(input.runId, containerName)
  } catch (err) {
    throw new LaunchRefused({
      kind: 'write_ahead_failed',
      service: service.name,
      message: messageOf(err),
    })
  }
  writeOwnerOnlyFile(envFile, envBody)
  let containerId: string
  try {
    containerId = (await engineStep(ports, service.name, 'run', argv, input.signal)).trim()
  } finally {
    // The engine CLI read the file while parsing argv; the secret-bearing env never outlives the call.
    unlinkSync(envFile)
  }
  const record = {
    service: service.name,
    containerName,
    containerId,
    image,
    configVolumeTmpfs: tmpfs,
  }
  // Started containers are reported even when readiness fails, so the caller's teardown sees every one of them.
  launched.push({ ...record, readiness: { kind: 'unconfirmed' } })
  const readiness = await awaitTcpReady(ports, input, service, containerId)
  launched[launched.length - 1] = { ...record, readiness }
}

/**
 * Launch every plan service in topological order: write-ahead record, `0600` env file, `docker run`, env file unlink,
 * then `TCP_PROBE` readiness before the next (dependent) service starts.
 */
export async function launchLabPlanServices(
  ports: LabServiceLauncherPorts,
  input: LabServiceLaunchInput,
): Promise<LabServiceLaunchResult> {
  const launched: LaunchedLabPlanService[] = []
  try {
    validateLabRunId(input.runId)
    assertOwnerOnlyScratch(input.scratchDir)
    // Law 8 preconditions for EVERY service before the first container starts (no partial launch on a later miss).
    ownerLabelArgs(input)
    const missingEnv = input.plan.services.find(service => !input.env.has(service.name))
    if (missingEnv !== undefined) {
      throw new LaunchRefused({ kind: 'env_missing', service: missingEnv.name })
    }
    for (const service of input.plan.services) await launchOne(ports, input, service, launched)
    return { ok: true, services: launched }
  } catch (err) {
    if (err instanceof LaunchRefused) return { ok: false, error: err.error, launched }
    throw err
  }
}
