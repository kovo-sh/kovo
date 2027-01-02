/**
 * Per-runtime one-container smoke check (`INFRA-GUARD: a`, $0, < 5 s on a warm engine): does this machine's container
 * runtime actually boot ONE disposable non-root worker container with a host scratch mounted, and run a shell in it?
 * Fleet routing requires a pass per runtime before it routes benchmarks to a machine (`runRuntimeContainerSmoke`), so a
 * dead shell fails in seconds instead of a 15-minute run burning blind.
 *
 * Every step drives the production worker primitives, never a re-implementation:
 *   1. classify the engine from the ONE `info` + `version` document pair (`classifyContainerRuntime`: the `/version`
 *      `Podman Engine` component, or the native Podman `info` shape) and derive its `workerPortabilityPlan`;
 *      `auto` probes through the Docker CLI on the worker endpoint (`DOCKER_HOST`, else the active CLI context), the
 *      same path every worker create takes; `podman` / `docker` probe through that CLI and must classify to it;
 *   2. the plan's engine CLI (`workerEngineCli`) and identity args (`workerIdentityArgs`: a rootless Docker engine
 *      fails closed `ROOTLESS_DOCKER_MOUNT_IDENTITY` before any container exists);
 *   3. `image inspect` (absent: `WORKER_IMAGE_MISSING`), then `run --rm --pull never` as `--user 10001:10001`,
 *      `--cap-drop ALL`, `no-new-privileges`, `--network none`, `--read-only`, with a `prepareStickyScratchDir`
 *      scratch mounted by `resolveScratchMountArgs`; every argv is SANDBOX-RULE admitted (`worker` role).
 * Pass = exit 0, `KOVO_SMOKE_OK` on stdout AND in the host scratch (the mount round-trips), and zero
 * `workerSandboxUnavailable` lines (`ROOTLESS_DOCKER_MOUNT_IDENTITY`, ...) in the CLI output. Every child exit is
 * read through `merge-infra-verdict.mts`: a crash / timeout / spawn failure is a failed smoke, never a pass.
 * `--host <ssh-node>` runs the same CLI on the node (`ssh`, BatchMode) and reads its JSON verdict.
 */
import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { release } from 'node:os'
import { join } from 'node:path'
import { assertSandboxRuleArgv } from '../../src/server/runtime/lab/sandbox-rule.ts'
import { UNLOGGED } from '../../src/server/runtime/lab/sandbox-rule-log-driver.ts'
import {
  classifyContainerRuntime,
  parseProbeDoc,
  workerPortabilityPlan,
} from '../../src/server/runtime/sandbox/container-runtime-profile.ts'
import { WORKER_UID } from '../../src/server/runtime/sandbox/mount-manifest.ts'
import {
  isContainerUid10001,
  resolveWorkerSharedGid,
} from '../../src/server/runtime/sandbox/worker-backend-docker.ts'
import {
  prepareStickyScratchDir,
  resolveScratchMountArgs,
} from '../../src/server/runtime/sandbox/worker-backend-mounts.ts'
import {
  resolveWorkerDockerHost,
  workerDockerCliEnv,
  workerEngineCli,
  workerIdentityArgs,
  type EngineCli,
} from '../../src/server/runtime/sandbox/worker-backend-portability.ts'
import { scanInfraErrors } from './infra-error-counters.mts'
import { remoteDirExpr, REMOTE_PATH_PREFIX } from './kovo-paths.mts'
import {
  type ChildExit,
  childVerdict,
  closeExit,
  foldInfraVerdict,
} from './merge-infra-verdict.mts'
import { shellQuote, sshConnectArgs } from './pool-remote-run.mts'
import { withSessionBus } from './session-bus-env.mts'

export type SmokeRuntime = 'podman' | 'docker'
export type SmokeRuntimeRequest = 'auto' | SmokeRuntime
export const SMOKE_RUNTIME_REQUESTS: readonly SmokeRuntimeRequest[] = ['auto', 'podman', 'docker']

/** The `--json` verdict: a pass, or a fail naming its typed reason. */
export type RuntimeSmokeResult =
  | {
      readonly ok: true
      readonly runtime: SmokeRuntime
      readonly image: string
      readonly elapsedMs: number
    }
  | {
      readonly ok: false
      readonly runtime: SmokeRuntime
      readonly image: string
      readonly elapsedMs: number
      readonly reason: string
    }

/** Where the smoke runs: this machine, or a pool node over ssh (its checkout at `remoteRepo`). */
export type SmokeHost =
  | { readonly kind: 'local' }
  | { readonly kind: 'ssh'; readonly node: string; readonly remoteRepo: string }

export interface RuntimeSmokeOptions {
  readonly runtime: SmokeRuntimeRequest
  readonly image: string
  readonly host: SmokeHost
  /** Wall-clock deadline of the whole smoke (every probe + the container run). */
  readonly timeoutMs: number
  readonly env: NodeJS.ProcessEnv
}

const SMOKE_MARKER = 'KOVO_SMOKE_OK'
const SMOKE_FILE = 'kovo-smoke'
const SCRATCH_TARGET = '/kovo-scratch'
const SMOKE_COMMAND = `echo ${SMOKE_MARKER} > ${SCRATCH_TARGET}/${SMOKE_FILE} && cat ${SCRATCH_TARGET}/${SMOKE_FILE}`
/** An ssh destination (`host`, `user@host`): never an option (`-o...`) or a shell word. */
const SSH_NODE_RE = /^[A-Za-z0-9][A-Za-z0-9._@-]*$/

/**
 * The one-container smoke on `o.host`; never throws (every failure is a typed `ok: false` verdict). Fleet routing
 * routes benchmarks to a machine only after `ok: true` for its runtime.
 */
export async function runRuntimeContainerSmoke(
  o: RuntimeSmokeOptions,
): Promise<RuntimeSmokeResult> {
  const started = Date.now()
  const deadline = started + o.timeoutMs
  const fallback: SmokeRuntime = o.runtime === 'auto' ? 'docker' : o.runtime
  try {
    switch (o.host.kind) {
      case 'local':
        return await localSmoke(o, deadline, started)
      case 'ssh':
        return await remoteSmoke(o, o.host, deadline, started)
      default:
        return assertNeverHost(o.host)
    }
  } catch (err) {
    // A typed startup refusal (`ROOTLESS_DOCKER_MOUNT_IDENTITY`, `PODMAN_CLI_UNAVAILABLE`) or a host-side setup error.
    return fail(fallback, o.image, started, err instanceof Error ? err.message : String(err))
  }
}

function fail(
  runtime: SmokeRuntime,
  image: string,
  started: number,
  reason: string,
): RuntimeSmokeResult {
  return { ok: false, runtime, image, elapsedMs: Date.now() - started, reason }
}

interface ChildRun {
  readonly exit: ChildExit
  readonly stdout: string
  readonly stderr: string
}

/** Spawn `binary args` until it closes or the smoke deadline kills it (SIGKILL, reported `timed_out`). */
function runChild(
  binary: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  deadline: number,
) {
  return new Promise<ChildRun>(resolve => {
    const budgetMs = Math.max(0, deadline - Date.now())
    const child = spawn(binary, args, { env, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    let timedOut = ''
    const timer = setTimeout(() => {
      timedOut = `smoke deadline (${budgetMs} ms left at spawn)`
      child.kill('SIGKILL')
    }, budgetMs)
    child.stdout.on('data', (c: Buffer) => (stdout += c.toString('utf8')))
    child.stderr.on('data', (c: Buffer) => (stderr += c.toString('utf8')))
    child.once('error', err => {
      clearTimeout(timer)
      resolve({ exit: { kind: 'spawn_error', message: err.message }, stdout, stderr })
    })
    child.once('close', (code, signal) => {
      clearTimeout(timer)
      resolve({ exit: closeExit(code, signal, timedOut), stdout, stderr })
    })
  })
}

/** An admitted engine argv; its stdout on exit 0, else the inconclusive / failed detail (+ the CLI's stderr). */
async function engine(cli: EngineCli, argv: string[], deadline: number) {
  assertSandboxRuleArgv(argv, 'worker')
  const run = await runChild(cli.binary, argv, cli.env, deadline)
  const label = `${cli.binary} ${argv.slice(0, 2).join(' ')}`
  const read = childVerdict(run.exit, label, code => (code === 0 ? run.stdout : null))
  return foldInfraVerdict<
    string,
    { ok: true; stdout: string; stderr: string } | { ok: false; detail: string }
  >(read, {
    conclusive: stdout => ({ ok: true, stdout, stderr: run.stderr }),
    inconclusive: (_fault, detail) => ({ ok: false, detail: withStderr(detail, run.stderr) }),
  })
}

function withStderr(detail: string, stderr: string): string {
  const first = stderr.trim().split('\n')[0]?.trim()
  return first ? `${detail}: ${first}` : detail
}

/** The probe CLI: `auto` / `docker` drive the Docker CLI on the validated worker endpoint, `podman` its own CLI. */
function probeCli(runtime: SmokeRuntimeRequest, env: NodeJS.ProcessEnv): EngineCli {
  if (runtime === 'podman') return { binary: 'podman', env: withSessionBus(env) }
  return { binary: 'docker', env: workerDockerCliEnv(env, resolveWorkerDockerHost(env)) }
}

async function localSmoke(o: RuntimeSmokeOptions, deadline: number, started: number) {
  const probe = probeCli(o.runtime, o.env)
  const fallback: SmokeRuntime = o.runtime === 'auto' ? 'docker' : o.runtime
  const info = await engine(probe, ['info', '--format', '{{json .}}'], deadline)
  if (!info.ok)
    return fail(fallback, o.image, started, `CONTAINER_ENGINE_UNAVAILABLE: ${info.detail}`)
  const version = await engine(probe, ['version', '--format', '{{json .}}'], deadline)
  const runtime = classifyContainerRuntime(
    parseProbeDoc(info.stdout),
    version.ok ? parseProbeDoc(version.stdout) : { kind: 'unanswered', reason: 'exit_failed' },
    { platform: process.platform, kernelRelease: release() },
  )
  if (runtime.kind === 'unclassified') {
    const why = `CONTAINER_ENGINE_UNAVAILABLE: the engine cannot be classified (${runtime.reason})`
    return fail(fallback, o.image, started, why)
  }
  const plan = workerPortabilityPlan(runtime.profile, isContainerUid10001())
  if (o.runtime !== 'auto' && plan.cli !== o.runtime) {
    const why = `RUNTIME_MISMATCH: requested ${o.runtime}, but the engine drives worker argv through ${plan.cli}`
    return fail(plan.cli, o.image, started, why)
  }
  const cli = plan.cli === probe.binary ? probe : workerEngineCli(plan, probe.env)
  const identity = workerIdentityArgs(plan, WORKER_UID, resolveWorkerSharedGid(o.env)) // throws typed, fail closed
  const image = await engine(cli, ['image', 'inspect', o.image], deadline)
  if (!image.ok) return fail(plan.cli, o.image, started, `WORKER_IMAGE_MISSING: ${image.detail}`)
  const scratch = prepareStickyScratchDir(o.env)
  const name = `kovo-smoke-${randomBytes(6).toString('hex')}`
  try {
    const argv = [
      'run',
      '--rm',
      '--name',
      name,
      '--pull',
      'never',
      '--network',
      'none',
      '--user',
      `${WORKER_UID}:${WORKER_UID}`,
      ...identity,
      '--read-only',
      '--cap-drop',
      'ALL',
      '--security-opt',
      'no-new-privileges',
      ...UNLOGGED, // the attached CLI still streams the marker
      ...resolveScratchMountArgs(
        { scratchDir: scratch.scratchDir },
        o.env,
        resolveWorkerSharedGid(o.env),
      ),
      '--entrypoint',
      'sh',
      o.image,
      '-c',
      SMOKE_COMMAND,
    ]
    const run = await engine(cli, argv, deadline)
    if (!run.ok) {
      // A killed / timed-out CLI can leave the container behind: remove it by name (its own verdict is reported).
      const rm = await engine(cli, ['rm', '--force', name], Date.now() + o.timeoutMs)
      const cleanup = rm.ok ? 'removed' : `cleanup failed: ${rm.detail}`
      return fail(plan.cli, o.image, started, `CONTAINER_RUN_FAILED: ${run.detail} (${cleanup})`)
    }
    const infra = scanInfraErrors(`${run.stdout}\n${run.stderr}`)
    if (infra.counts.workerSandboxUnavailable > 0)
      return fail(
        plan.cli,
        o.image,
        started,
        `WORKER_SANDBOX_UNAVAILABLE: ${firstLine(run.stderr || run.stdout)}`,
      )
    if (!run.stdout.split('\n').some(l => l.trim() === SMOKE_MARKER))
      return fail(plan.cli, o.image, started, `SMOKE_OUTPUT_MISSING: stdout lacks ${SMOKE_MARKER}`)
    if (readFileSync(join(scratch.scratchDir, SMOKE_FILE), 'utf8').trim() !== SMOKE_MARKER)
      return fail(
        plan.cli,
        o.image,
        started,
        `SCRATCH_MOUNT_MISMATCH: host scratch lacks ${SMOKE_MARKER}`,
      )
    return { ok: true, runtime: plan.cli, image: o.image, elapsedMs: Date.now() - started } as const
  } finally {
    scratch.cleanup()
  }
}

const firstLine = (text: string): string => text.trim().split('\n')[0]?.trim() ?? ''

/** `ssh <node>` runs this CLI in the node's checkout (`--host local --json`) and its JSON verdict is read back. */
async function remoteSmoke(
  o: RuntimeSmokeOptions,
  host: Extract<SmokeHost, { kind: 'ssh' }>,
  deadline: number,
  started: number,
) {
  const fallback: SmokeRuntime = o.runtime === 'auto' ? 'docker' : o.runtime
  if (!SSH_NODE_RE.test(host.node))
    return fail(fallback, o.image, started, `USAGE: invalid ssh node ${host.node}`)
  const remaining = Math.max(1, deadline - Date.now())
  const remote = [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    `cd ${remoteDirExpr(host.remoteRepo)}`,
    [
      'exec node scripts/kovo-runtime-smoke.mts --host local --json',
      `--runtime ${shellQuote(o.runtime)} --image ${shellQuote(o.image)} --timeout-ms ${remaining}`,
    ].join(' '),
  ].join(' && ')
  const run = await runChild(
    'ssh',
    [...sshConnectArgs(remaining), host.node, remote],
    o.env,
    deadline,
  )
  // The remote CLI exits 0 (pass) or 1 (fail) with ONE JSON verdict line; anything else names no verdict.
  const read = childVerdict(run.exit, `ssh ${host.node}`, code =>
    code === 0 || code === 1 ? parseSmokeResult(run.stdout) : null,
  )
  return foldInfraVerdict(read, {
    conclusive: result => result,
    inconclusive: (_fault, detail) =>
      fail(
        fallback,
        o.image,
        started,
        `REMOTE_SMOKE_UNAVAILABLE: ${withStderr(detail, run.stderr)}`,
      ),
  })
}

/** The last stdout line as a `RuntimeSmokeResult`, else null (a partial / foreign document is no verdict). */
function parseSmokeResult(stdout: string): RuntimeSmokeResult | null {
  const last = stdout.trim().split('\n').pop() ?? ''
  let doc: unknown
  try {
    doc = JSON.parse(last)
  } catch {
    return null // not a verdict line: the caller reports the run as inconclusive
  }
  if (typeof doc !== 'object' || doc === null) return null
  const r = doc as Record<string, unknown>
  const runtime = r.runtime === 'podman' || r.runtime === 'docker' ? r.runtime : null
  if (runtime === null || typeof r.image !== 'string' || typeof r.elapsedMs !== 'number')
    return null
  const base: { runtime: SmokeRuntime; image: string; elapsedMs: number } = {
    runtime,
    image: r.image,
    elapsedMs: r.elapsedMs,
  }
  if (r.ok === true) return { ok: true, ...base }
  if (r.ok === false && typeof r.reason === 'string')
    return { ok: false, ...base, reason: r.reason }
  return null
}

function assertNeverHost(host: never): never {
  throw new Error(`runtime-container-smoke: unhandled host ${JSON.stringify(host)}`)
}
