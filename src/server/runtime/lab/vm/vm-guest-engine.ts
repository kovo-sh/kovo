/**
 * One snapshot-fork guest as the host holds it (`layer: runtime`), shared by the template builder and the clone
 * materializer: its pre-spawn custody, its QEMU process, its QMP session, and the container engine running inside it.
 *
 * - Custody: the VM is claimed in the run's crash record before its directories or any pid exist. QEMU
 *   (its control socket) and every relay process carry the socket directory on their command line, so teardown finds each
 *   process by name, removes the directories only once none is left, and otherwise keeps the claim for recovery.
 * - Lifetime: QEMU is a child of this process and ends with it, however this process ends (`-run-with exit-with-parent`).
 * - Engine (Seam Edge `E7`): the guest's `docker.sock` is a `0600` host socket. Whatever runs over it carries its
 *   `guest` {@link EngineEndpoint}, so no host lookup mistakes a guest container for one of the host's.
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { once } from 'node:events'
import { mkdirSync, rmSync } from 'node:fs'
import { Socket, connect } from 'node:net'
import { join } from 'node:path'
import type { Readable } from 'node:stream'
import { setTimeout as delay, setImmediate as nextImmediate } from 'node:timers/promises'
import { isMainThread } from 'node:worker_threads'
import { QMP_REPLY_TIMEOUT_MS } from '../../../../../packages/cli/src/runtime/qmp.mjs'
import { assertNever } from '../../../../shared/run-status.ts'
import { RunScope } from '../../../core/fx/run-scope.ts'
import type { TeardownHost } from '../../../core/fx/run-scope.ts'
import type { EngineEndpoint } from '../../../core/ports/engine-endpoint.ts'
import {
  HOSTFWD_BIND_MAX_ATTEMPTS,
  LAB_CONTAINER_RM_TIMEOUT_MS,
  QEMU_STDERR_TAIL_BYTES,
} from '../../../run-safety-budgets.ts'
import { listenDisposableStream, spawnDisposable } from '../../disposable-handles.ts'
import { LAB_VM_DIR_PREFIX } from '../../sandbox/container-supervisor-contract.ts'
import type { RunArtifact } from '../../sandbox/container-supervisor-contract.ts'
import {
  PROC_VM_PROCESSES,
  VM_EXIT_POLL_MS,
  killVmGroup,
  vmNameIn,
} from '../../sandbox/container-supervisor-reaper.ts'
import type { ContainerSupervisor } from '../../sandbox/container-supervisor.ts'
import { ownedDirPrefix } from '../../sandbox/owned-shm-dir.ts'
import { runEngineArgv } from '../container-engine-runner.ts'
import type { DbPlantExecutor } from '../db-plant.ts'
import { createLabDbExecutor } from '../db-plant-read-session.ts'
import type { VmGuestDockerRunner } from '../lab-cgroup-resolver.ts'
import type { LabGuestVm } from '../lab-proxy-egress-sink.ts'
import { assertSandboxRuleVmArgv, assertVmHostPath } from '../sandbox-rule-vm.ts'
import { openCorrelatedQmpSession, qmpConnectionLost } from './qmp-session.ts'
import type { QmpLiveSession, QmpResult } from './qmp-session.ts'
import type { HostVmCapability } from './vm-capability.ts'
import type { VmCloneRelays } from './vm-clone-relays.ts'
import type { VmGuestBoot } from './vm-guest-image.ts'
import {
  forwardVmGuestDockerSocket,
  readVmGuestClock,
  routeVmGuestApp,
  routeVmGuestPeer,
  sendVmGuestGeneration,
  vmGuestDockerRunner,
} from './vm-guest-agent.ts'
import type { VmGuestAgentTarget, VmGuestAppRoute, VmGuestPeerRoute } from './vm-guest-agent.ts'
import { buildCanonicalVmArgv } from './vm-machine-spec.ts'
import type { VmLauncher, VmMachineShape, VmMachineSpec } from './vm-machine-spec.ts'

/** One message per QEMU start repeated on fresh ports, after another process took one of its own: `{ by, attempt }`. */
const hostfwdRetried = channel('lab.fork.vm_hostfwd_retry')

export type KvmSnapshotHost = Extract<HostVmCapability, { readonly kind: 'kvm_snapshot' }>

/** The run ledger's write side: a claim precedes what it names, a release follows its removal. */
export type VmCustody = Pick<ContainerSupervisor, 'claimArtifact' | 'releaseArtifact'>

/** What the guest image fixes: its hardware, the ports its agent and app listen on, and the agent's key. */
export interface VmGuestContract {
  readonly shape: VmMachineShape
  readonly agentPort: number
  readonly agentKey: Buffer
  readonly appPort: number
}

/** What a VM is launched with of its host streams. */
type VmRelayEnds = Pick<VmCloneRelays, 'socketDir' | 'guestForwards' | 'endHelpers' | 'close'>

/** Binds the host streams of one VM (`openCloneRelays` over the run's services, or none of them). */
export type VmRelayOpener = (asked: {
  readonly vm: LabGuestVm
  readonly socketBaseDir: string
  readonly overlayDir: string
}) => Promise<VmRelayEnds>

/** Everything a guest VM of one run needs from its host. */
export interface VmHostPorts {
  readonly runId: string
  readonly host: KvmSnapshotHost
  readonly custody: VmCustody
  /** Disk-backed: RAM files and disks live here (never `/tmp`). */
  readonly scratchBaseDir: string
  /** Short (`sun_path`), e.g. `$XDG_RUNTIME_DIR`. */
  readonly socketBaseDir: string
  readonly openRelays: VmRelayOpener
  readonly env: NodeJS.ProcessEnv
}

/** No VM snapshot for this fork, and why: the caller boots a cold Docker fork instead. */
export interface ColdDockerFallback {
  readonly kind: 'cold_docker_only'
  readonly detail: string
}

/** How long the target may take to become healthy: the operator's own budget, or its registered default. */
export interface VmHealthBudget {
  readonly healthTimeoutMs: number
}

/** `signal`, bounded for one step that waits on the target's VM. */
export const vmStepSignal = (signal: AbortSignal, target: VmHealthBudget): AbortSignal =>
  AbortSignal.any([signal, AbortSignal.timeout(target.healthTimeoutMs)])

export const errorText = (err: unknown): string =>
  err instanceof Error ? err.message : String(err)

/** A `kovo-lab-vm-*` path under `base`: the only names recovery deletes. */
export const labVmDir = (base: string, name: string): string =>
  assertVmHostPath(join(base, `${LAB_VM_DIR_PREFIX}${name}`), 'VM scratch dir')

async function endedHostTool(
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
  output: 'ignore' | 'pipe',
): Promise<string> {
  signal.throwIfAborted()
  const [program = '', ...args] = argv
  await using scope = new RunScope(signal)
  const { child } = spawnDisposable(scope, program, args, {
    env,
    stdio: ['ignore', output, 'pipe'],
  })
  const stdout: Buffer[] = []
  const stderr: Buffer[] = []
  child.stdout?.on('data', (chunk: Buffer) => stdout.push(chunk))
  child.stderr?.on('data', (chunk: Buffer) => stderr.push(chunk))
  await new Promise<void>((resolve, reject) => {
    const onAbort = (): void => reject(signal.reason as Error)
    signal.addEventListener('abort', onAbort, { once: true })
    child.once('error', reject)
    child.once('close', (code, killedBy) => {
      signal.removeEventListener('abort', onAbort)
      const detail = Buffer.concat(stderr).toString('utf8').trim()
      if (code === 0) resolve()
      else reject(new Error(`${program} ended with ${code ?? killedBy}: ${detail}`))
    })
  })
  return Buffer.concat(stdout).toString('utf8')
}

/** Run a host tool to its end; a non-zero exit rejects with its stderr. */
export async function runHostTool(
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<void> {
  await endedHostTool(argv, env, signal, 'ignore')
}

/** {@link runHostTool}, answering what the tool printed. */
export const runHostToolCapture = (
  argv: readonly string[],
  env: NodeJS.ProcessEnv,
  signal: AbortSignal,
): Promise<string> => endedHostTool(argv, env, signal, 'pipe')

// ---- Custody ----

type VmCloneArtifact = Extract<RunArtifact, { readonly kind: 'vm_clone' }>

const vmPids = (vm: VmCloneArtifact): number[] =>
  PROC_VM_PROCESSES.pids().filter(pid => vmNameIn(PROC_VM_PROCESSES.cmdline(pid), vm) !== undefined)

/** SIGKILL every process of the VM until none is left; throws when one outlives the removal bound. */
async function killVm(vm: VmCloneArtifact): Promise<void> {
  const pidNs = PROC_VM_PROCESSES.identity(process.pid)?.pidNs
  if (typeof pidNs !== 'string') throw new Error('VM teardown needs a readable pid namespace')
  const deadlineAtMs = Date.now() + LAB_CONTAINER_RM_TIMEOUT_MS
  for (;;) {
    const live = vmPids(vm)
    if (live.length === 0) return
    if (Date.now() >= deadlineAtMs)
      throw new Error(`VM ${vm.vmToken}: pids ${live.join(', ')} still run after SIGKILL`)
    for (const pid of live) {
      const name = vmNameIn(PROC_VM_PROCESSES.cmdline(pid), vm)
      if (name !== undefined) killVmGroup(PROC_VM_PROCESSES, pid, name, pidNs)
    }
    await delay(VM_EXIT_POLL_MS)
  }
}

/** Claim one VM and create its directories; `scope` ends every process of it, removes them, then drops the claim. */
export function claimVm(
  scope: TeardownHost,
  ports: Pick<VmHostPorts, 'runId' | 'custody' | 'scratchBaseDir' | 'socketBaseDir'>,
  claimScope: string,
): VmCloneArtifact {
  const { runId, custody } = ports
  const vmToken = randomBytes(16).toString('hex')
  const vm: VmCloneArtifact = {
    ...{ kind: 'vm_clone', vmToken, scope: claimScope },
    overlayDir: labVmDir(ports.scratchBaseDir, vmToken),
    socketDir: labVmDir(ports.socketBaseDir, randomBytes(4).toString('hex')),
  }
  custody.claimArtifact(runId, vm)
  scope.defer(async () => {
    await killVm(vm)
    for (const dir of [vm.overlayDir, vm.socketDir]) rmSync(dir, { recursive: true, force: true })
    custody.releaseArtifact(runId, vm, 'removed')
  })
  for (const dir of [vm.overlayDir, vm.socketDir]) mkdirSync(dir, { mode: 0o700 })
  return vm
}

/**
 * Claim a directory of the run's template under `base` and create it; `scope` removes it, then drops the claim. Its name
 * records this process as owner, so the sweep of dead `/dev/shm` dirs removes it once a killed process left it behind.
 */
export function claimTemplateDir(
  scope: TeardownHost,
  ports: Pick<VmHostPorts, 'runId' | 'custody'>,
  base: string,
): string {
  const owned = ownedDirPrefix(`${randomBytes(16).toString('hex')}-`)
  const templateDir = labVmDir(base, `${owned}${randomBytes(3).toString('hex')}`)
  const claim = { kind: 'vm_template', templateDir, scope: 'base' } as const
  ports.custody.claimArtifact(ports.runId, claim)
  scope.defer(() => {
    rmSync(templateDir, { recursive: true, force: true })
    ports.custody.releaseArtifact(ports.runId, claim, 'removed')
  })
  mkdirSync(templateDir, { mode: 0o700 })
  return templateDir
}

// ---- Process ----

/** Loopback ports handed to a QEMU of this process that has not bound them yet, or ended. */
const IN_FLIGHT_HOSTFWD_PORTS = new Set<number>()

/** Lease `count` loopback ports to {@link IN_FLIGHT_HOSTFWD_PORTS}, all free and none leased before. */
async function reserveLoopbackPorts(count: number): Promise<readonly number[]> {
  const ports: number[] = []
  try {
    // A leased port stays bound here until all are chosen, so the kernel never offers it twice.
    await using scope = new RunScope()
    while (ports.length < count) {
      const listener = await listenDisposableStream(scope, socket => socket.destroy(), {})
      if (listener.kind !== 'tcp' || IN_FLIGHT_HOSTFWD_PORTS.has(listener.port)) continue
      IN_FLIGHT_HOSTFWD_PORTS.add(listener.port)
      ports.push(listener.port)
    }
  } catch (err) {
    releaseLoopbackPorts(ports)
    throw err
  }
  return ports
}

function releaseLoopbackPorts(ports: readonly number[]): void {
  for (const port of ports) IN_FLIGHT_HOSTFWD_PORTS.delete(port)
}

/** QEMU could not bind a `hostfwd` port. A malformed rule, or any `guestfwd` error, reads differently. */
const isHostfwdBindCollision = (err: unknown): boolean =>
  errorText(err).includes('Could not set up host forwarding rule')

/**
 * QEMU's own error first, then the whole of `detail`: QEMU echoes the option it refused before saying why, and a
 * `-netdev` with its `guestfwd` relays is longer than what readers of the error keep.
 */
function formatQemuExitError(detail: string): string {
  // `<program>: -<option> <value>: <reason>`
  const reasons = detail.split('\n').map(line => {
    const option = line.indexOf(': -')
    const end = option < 0 ? -1 : line.indexOf(': ', option + 1)
    return end < 0 ? undefined : line.slice(end + 2)
  })
  const reason = reasons.findLast(found => found !== undefined)
  return reason === undefined ? detail : `${reason} (${detail})`
}

/** The kernel QEMU loads for a guest that has no boot sector. A restore names it too: its board is the capture's. */
function directKernelOf(boot: VmGuestBoot): Pick<VmMachineSpec, 'directKernel'> {
  switch (boot.kind) {
    case 'boot_sector':
      return {}
    case 'direct_kernel':
      return { directKernel: boot.directKernel }
    default:
      return assertNever(boot, 'guest boot')
  }
}

/** Pause between two dials of a QEMU that does not serve its control socket yet. */
const QMP_DIAL_PAUSE_MS = 10

interface QemuChild {
  readonly pid: number
  /** Aborts once the process ended; the reason carries what it printed. */
  readonly ended: AbortSignal
}

/** Everything `stderr` says, read as it comes so that its writer never blocks; only the last part is kept. */
function stderrTail(stderr: Readable): () => string {
  let tail = Buffer.alloc(0)
  let dropped = 0
  stderr.on('data', (chunk: Buffer) => {
    const all = Buffer.concat([tail, chunk])
    tail = all.subarray(Math.max(0, all.length - QEMU_STDERR_TAIL_BYTES))
    dropped += all.length - tail.length
  })
  return () => {
    const text = tail.toString('utf8').trim()
    return dropped === 0 ? text : `[${dropped} earlier bytes dropped] ${text}`
  }
}

/** Start QEMU as a child in its own process group, which `scope` ends unless it ended by itself. */
async function startQemu(
  scope: TeardownHost,
  launcher: VmLauncher,
  args: readonly string[],
): Promise<QemuChild> {
  // Linux ends the child with the thread that started it, and only the main thread lives as long as the process.
  if (!isMainThread) throw new Error('QEMU must be started on the main thread')
  const [program = '', ...prefix] = launcher.argv
  const ended = new AbortController()
  // Once it ended, its pid may be another process's.
  const whileRunning: TeardownHost = {
    defer: end => scope.defer(() => (ended.signal.aborted ? undefined : end())),
  }
  const { child } = spawnDisposable(whileRunning, program, [...prefix, ...args], {
    env: { ...launcher.env },
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  const { pid, stderr } = child
  if (pid === undefined || stderr === null) {
    const [err] = await once(child, 'error')
    throw err
  }
  const said = stderrTail(stderr)
  // Not `close`: a guest's relays inherit stderr and may hold it open.
  child.once('exit', async (code, killedBy) => {
    // What QEMU said last may still be unread: between two immediates the event loop reads all that is there.
    await nextImmediate()
    await nextImmediate()
    ended.abort(new Error(`${program} ended with ${code ?? killedBy}: ${said()}`))
  })
  child.unref()
  if (stderr instanceof Socket) stderr.unref()
  return { pid, ended: ended.signal }
}

/**
 * Dial QEMU's control socket until it negotiates. The socket is there before the ports are bound, but QEMU answers a
 * command only once the whole machine is set up, so by then it holds them. Throws at once when `ended` or `signal` aborts.
 */
async function awaitQmp(
  path: string,
  ended: AbortSignal,
  signal: AbortSignal,
): Promise<QmpLiveSession> {
  const stop = AbortSignal.any([ended, signal])
  for (;;) {
    stop.throwIfAborted()
    const socket = connect({ path })
    const drop = (): void => void socket.destroy()
    stop.addEventListener('abort', drop, { once: true })
    const opened = await openCorrelatedQmpSession(socket, { replyTimeoutMs: QMP_REPLY_TIMEOUT_MS })
    stop.removeEventListener('abort', drop)
    if (opened.kind === 'ok') return opened.session
    socket.destroy()
    stop.throwIfAborted()
    if (!qmpConnectionLost(opened)) throw new Error(`QMP: ${opened.reason}`)
    await delay(QMP_DIAL_PAUSE_MS)
  }
}

export interface LaunchedVm {
  readonly pid: number
  /** Aborts when the machine ends, with the reason. */
  readonly ended: AbortSignal
  readonly qmp: QmpLiveSession
  readonly agent: VmGuestAgentTarget
  /** The loopback port of the guest's app. */
  readonly appHostPort: number
  readonly topologyDigest: string
}

/**
 * Start the claimed VM's QEMU and negotiate QMP. `scope` ends every process of the VM before it closes `relays`, whose
 * sockets they use. A start that lost one of its ports to another process is repeated on fresh ones.
 */
export async function launchVm(
  scope: TeardownHost,
  input: {
    readonly host: KvmSnapshotHost
    readonly vm: VmCloneArtifact
    readonly guest: VmGuestContract
    readonly relays: VmRelayEnds
    readonly machine: Pick<
      VmMachineSpec,
      'mode' | 'ramFile' | 'ramWrites' | 'overlayDisk' | 'backingDisk' | 'generationId'
    >
    readonly signal: AbortSignal
  },
): Promise<LaunchedVm> {
  const { host, vm, guest, relays, signal } = input
  // Torn down after the next one, which already killed it: only its exit is left to wait for.
  const qemu = new RunScope()
  scope.defer(() => qemu.dispose())
  scope.defer(async () => {
    try {
      // `killVm` would end them too, but by SIGKILL, which `vm-podman-peer-relay.ts` must not end by.
      await relays.endHelpers()
    } finally {
      await killVm(vm)
    }
  })
  const qmpSocket = join(relays.socketDir, 'qmp.sock')
  const start = async (): Promise<LaunchedVm> => {
    const ports = await reserveLoopbackPorts(2)
    try {
      const [agentHostPort = 0, appHostPort = 0] = ports
      const { argv, topologyDigest } = buildCanonicalVmArgv({
        ...input.machine,
        ...directKernelOf(host.guestImage.boot),
        ...{ shape: guest.shape, firmwareDir: host.firmwareDir, socat: host.socat },
        ...{ qmpSocket, guestForwards: relays.guestForwards },
        hostForwards: [
          { hostPort: agentHostPort, guestPort: guest.agentPort },
          { hostPort: appHostPort, guestPort: guest.appPort },
        ],
      })
      assertSandboxRuleVmArgv(argv)
      signal.throwIfAborted()
      const { pid, ended } = await startQemu(qemu, host.qemu, argv)
      const qmp = await awaitQmp(qmpSocket, ended, signal)
      const agent = { hostPort: agentHostPort, key: guest.agentKey }
      return { pid, ended, qmp, agent, appHostPort, topologyDigest }
    } finally {
      // QEMU holds them itself by now, or ended, or teardown ends it.
      releaseLoopbackPorts(ports)
    }
  }
  const startOnFreePorts = async (): Promise<LaunchedVm> => {
    for (let attempt = 1; ; attempt += 1) {
      try {
        return await start()
      } catch (err) {
        if (signal.aborted) throw err
        if (!isHostfwdBindCollision(err) || attempt >= HOSTFWD_BIND_MAX_ATTEMPTS)
          throw new Error(formatQemuExitError(errorText(err)), { cause: err })
        hostfwdRetried.publish({ by: 1, attempt })
      }
    }
  }
  const launched = await startOnFreePorts()
  scope.defer(() => launched.qmp.close())
  return launched
}

/**
 * Wait for the guest's agent; a booting guest drops connections, so each attempt ends with the QMP reply timeout. Throws
 * at once when the machine `ended`.
 */
async function awaitGuestAgent(
  { agent, ended }: Pick<LaunchedVm, 'agent' | 'ended'>,
  signal: AbortSignal,
): Promise<void> {
  let last = 'no attempt ended'
  for (;;) {
    ended.throwIfAborted()
    if (signal.aborted) throw new Error(`the guest agent never answered: ${last}`)
    try {
      const attempt = AbortSignal.any([signal, ended, AbortSignal.timeout(QMP_REPLY_TIMEOUT_MS)])
      return void (await readVmGuestClock(agent, attempt))
    } catch (err) {
      if (!signal.aborted) last = errorText(err)
    }
    await delay(AGENT_RETRY_PAUSE_MS)
  }
}
/** Pause between two dials of a booting guest. */
const AGENT_RETRY_PAUSE_MS = 100

/**
 * Launch a VM that boots from its disk, and wait until its agent answers and has its generation id. Each step that waits on
 * the guest gets a signal of its own from `step`.
 */
export async function bootGuest(
  scope: TeardownHost,
  input: Omit<Parameters<typeof launchVm>[1], 'signal'> & { readonly step: () => AbortSignal },
): Promise<LaunchedVm> {
  const { step, guest, machine } = input
  const launched = await launchVm(scope, { ...input, signal: step() })
  const { agent, ended } = launched
  await awaitGuestAgent(launched, step())
  const alive = AbortSignal.any([step(), ended])
  await sendVmGuestGeneration(agent, guest.shape, machine.generationId, alive)
  return launched
}

/** Wait until the machine ended by itself (after `quit`: it flushes its disk before it exits). */
export async function awaitVmEnd(
  { ended }: Pick<LaunchedVm, 'ended'>,
  signal: AbortSignal,
): Promise<void> {
  if (!ended.aborted) await once(ended, 'abort', { signal })
}

/** The value of a QMP step that has to succeed. */
export function qmpValue(what: string, result: QmpResult): unknown {
  if (result.kind === 'error') throw new Error(`QMP ${what}: ${result.reason}`)
  return result.value
}

/** Create `path` as a qcow2 overlay of `backing`. */
export async function createOverlayDisk(
  qemuImg: VmLauncher,
  paths: { readonly path: string; readonly backing: string },
  signal: AbortSignal,
): Promise<void> {
  const [path, backing] = [paths.path, paths.backing].map(p => assertVmHostPath(p, 'overlay disk'))
  const argv = ['create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', String(backing), String(path)]
  await runHostTool([...qemuImg.argv, ...argv], { ...qemuImg.env }, signal)
}

// ---- Engine ----

type GuestEngineEndpoint = Extract<EngineEndpoint, { readonly kind: 'guest' }>

export interface VmGuestEngine {
  readonly endpoint: GuestEngineEndpoint
  readonly docker: VmGuestDockerRunner
  /** Where the host reaches the guest's app port. */
  readonly appOrigin: string
  /** The CLI environment that reaches this engine and no other. */
  readonly env: NodeJS.ProcessEnv
  /** Point the guest's app port at one of its containers. */
  readonly routeApp: (route: VmGuestAppRoute, signal: AbortSignal) => Promise<void>
  /** Lead a port of one of its containers to a relay of the host. */
  readonly routePeer: (route: VmGuestPeerRoute, signal: AbortSignal) => Promise<void>
  /** Aborts when the guest goes away. */
  readonly lifetime: AbortSignal
}

/** Serve the guest's engine on a `0600` socket in `socketDir` until `scope` ends. */
export async function openGuestEngine(
  scope: RunScope,
  input: {
    readonly cloneId: string
    readonly agent: VmGuestAgentTarget
    readonly appHostPort: number
    readonly socketDir: string
    readonly env: NodeJS.ProcessEnv
  },
): Promise<VmGuestEngine> {
  const { cloneId, agent, env: base } = input
  const engineSocketPath = join(input.socketDir, 'docker.sock')
  await forwardVmGuestDockerSocket(scope, {
    ...{ target: agent, socketPath: engineSocketPath, signal: scope.signal },
    onRefused: err => {
      if (!scope.signal.aborted)
        console.warn(`[lab] VM ${cloneId}: guest engine connection refused: ${errorText(err)}`)
    },
  })
  const env = { ...base, DOCKER_HOST: `unix://${engineSocketPath}` }
  const lifetime = scope.signal
  const docker = vmGuestDockerRunner(
    (args, signal, role = 'lab') =>
      runEngineArgv(
        args,
        signal === undefined ? lifetime : AbortSignal.any([signal, lifetime]),
        role,
        env,
      ),
    cloneId,
  )
  const endpoint = { kind: 'guest', cloneId, engineSocketPath } as const
  const routeApp: VmGuestEngine['routeApp'] = (route, signal) =>
    routeVmGuestApp(agent, route, AbortSignal.any([signal, lifetime]))
  const routePeer: VmGuestEngine['routePeer'] = (route, signal) =>
    routeVmGuestPeer(agent, route, AbortSignal.any([signal, lifetime]))
  const appOrigin = `http://127.0.0.1:${input.appHostPort}`
  return { endpoint, docker, appOrigin, routeApp, routePeer, env, lifetime }
}

/** A DB executor whose containers are the guest's: its endpoint travels with it. */
export type GuestDbExecutor = DbPlantExecutor & { readonly endpoint: GuestEngineEndpoint }

/** The lab's DB executor over the guest engine; every session ends with the guest. */
export function createGuestDbExecutor(engine: VmGuestEngine): GuestDbExecutor {
  return { ...createLabDbExecutor(engine.env, engine.lifetime), endpoint: engine.endpoint }
}
