import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { lstatSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { connect as connectTcp, createServer as createTcpServer } from 'node:net'
import type { Server as TcpServer, Socket } from 'node:net'
import { basename, isAbsolute, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { bindWithLoopbackRetry } from '../../boundary/transport/loopback-bind-fault.ts'
import type { WorkerPortabilityPlan } from '../sandbox/container-runtime-profile.ts'
import {
  forwarderCensus,
  trackForwarderSocket,
  trackForwarderSockets,
} from '../sandbox/container-supervisor-forwarders.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { resolveMysqlFamilyBin } from './db-engine/mysql-mariadb.ts'
import { err, isOk, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import type { LoopbackBind } from '../../core/ports/universe-dial.ts'
import { readyOrExit } from './lab-fork-ready.ts'
import type { LabDatabaseKind } from './lab-proxy-container-args.ts'
import {
  LAB_PATHS,
  LAB_PROXY_SOCKET_FILE,
  LAB_PROXY_TARGET_FILE,
  SAFE_SERVICE_NAME,
} from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'

// ===========================================================================
// Loopback -> proxy-container relay handshake (socket, target file, host forwarder)
// ===========================================================================

/**
 * What one proxy container serves. `live_and_forks`: a booted run's proxy (the live target, every fork, the egress
 * sink). `forks_only`: an attach run's proxy, which never joins the operator's network: only the `fork.sock` mux, with
 * no live target, no TCP listener and no `kovo-egress` alias.
 */
export type LabProxyIngress =
  | { readonly kind: 'live_and_forks'; readonly targetHost: string; readonly targetPort: number }
  | { readonly kind: 'forks_only' }

export interface LabProxyRunArgsInput {
  containerName: string
  networkName: string
  runId: string
  proxyDir: string
  image?: string
  user: string
  /** The engine's portability plan (`cachedWorkerPortabilityPlan`): how the relay uid reaches the bind-mounted dir. */
  portability: WorkerPortabilityPlan
  ingress: LabProxyIngress
  memoryLimit?: string
  cpus?: string
  pidsLimit?: number
  /**
   * Owner-identity labels (`ContainerSupervisor.ownerExtraLabels()`): a sibling `recoverAll()` spares the
   * proxy while its owner process is live. Required — an unstamped proxy reads as ownerless and is reapable.
   */
  ownerLabels: Readonly<Record<string, string>>
}

/** Atomically retarget the proxy (used on start and after a patch rebuild). */
export function writeLabProxyTarget(dir: string, host: string, port: number): void {
  writeLabProxyTargetFile(dir, LAB_PROXY_TARGET_FILE, host, port)
}

function writeLabProxyTargetFile(dir: string, file: string, host: string, port: number): void {
  if (!SAFE_SERVICE_NAME.test(host) && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
    throw new Error(`Unsafe lab proxy target host "${host}" rejected.`)
  }
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Error(`Unsafe lab proxy target port "${port}" rejected.`)
  }
  const targetPath = join(dir, file)
  const tmpPath = join(dir, `.target-${randomUUID()}.tmp`)
  writeFileSync(tmpPath, `${host}:${port}\n`, { encoding: 'utf8', mode: 0o644, flag: 'wx' })
  try {
    renameSync(tmpPath, targetPath)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
}

/** The proxy container's two ingress listeners: the live target's, and the fork universes' preamble mux. */
export type LabProxySocketFile = typeof LAB_PROXY_SOCKET_FILE | typeof LAB_FORK_SOCKET_FILE

/** How long a started proxy container may take until its sockets accept. */
export const LAB_PROXY_SOCKET_WAIT_MS = 15_000

/** One real connect to a listener's socket: `null` once it accepts, else why it does not yet. */
function dialLabProxySocket(socketPath: string): Promise<Error | null> {
  return new Promise(resolve => {
    const socket = connectTcp({ path: socketPath })
    socket.once('connect', () => {
      socket.destroy()
      resolve(null)
    })
    socket.once('error', resolve)
  })
}

/**
 * Wait until every listener in `sockets` ACCEPTS a connection (a bound file alone proves nothing: it may be stale or
 * not listening yet). A booted run's proxy serves both; a `forks_only` proxy never binds `proxy.sock`.
 */
export async function waitForLabProxySocket(
  dir: string,
  sockets: readonly [LabProxySocketFile, ...LabProxySocketFile[]],
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<void> {
  const deadline = Date.now() + timeoutMs
  for (const file of sockets) {
    for (;;) {
      signal?.throwIfAborted()
      const refused = await dialLabProxySocket(join(dir, file))
      if (refused === null) break
      if (Date.now() >= deadline)
        throw new Error(
          `Lab proxy handshake socket ${file} did not accept within ${timeoutMs}ms: ${refused.message}`,
          { cause: refused },
        )
      await delay(50, undefined, { signal })
    }
  }
}

/**
 * Host-side loopback listener. Each accepted TCP connection opens a Unix-socket connection to the
 * proxy container, so no `docker exec` process is spawned per connection and long-lived/streaming
 * protocols survive. Bound strictly to 127.0.0.1 (no 0.0.0.0, no published docker port).
 */
export function createLoopbackSocketForwarder(
  socketPath: string,
  signal: AbortSignal,
): Promise<BoundForwarder> {
  return bindLoopbackForwarder({ kind: 'live', socketPath }, '127.0.0.1', signal)
}

/**
 * Fork universes share the run's one proxy container: its `fork.sock` listener reads ONE host-written `FORK <forkId>\n`
 * preamble per connection and dials the fork container named only by the host-written `fork-<forkId>.target` file
 * (the live `target` file is never touched, no engine port is published).
 */
export const LAB_FORK_SOCKET_FILE = 'fork.sock'
/** Fork ids are host-minted universe ids (`kovo_fork_<hex>` / `kovo-fork-<hex>`); the proxy re-validates the shape. */
// @syntactic-regex: canary `SAFE_LAB_FORK_ID` — host-minted fork id alphabet `[a-z0-9_-]`, not a semantic classifier.
const SAFE_LAB_FORK_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/

const labForkTargetFile = (forkId: string): string => {
  if (!SAFE_LAB_FORK_ID.test(forkId))
    throw new Error(`Unsafe lab fork id "${forkId.slice(0, 64)}" rejected.`)
  return `fork-${forkId}.target`
}

/** Host loopback forwarder to one fork universe: every connection is prefixed with its `FORK <forkId>\n` preamble. */
export function createForkLoopbackForwarder(
  proxyDir: string,
  forkId: string,
  bind: LoopbackBind,
  signal: AbortSignal,
): Promise<BoundForwarder> {
  labForkTargetFile(forkId)
  const route = { kind: 'fork', socketPath: join(proxyDir, LAB_FORK_SOCKET_FILE), forkId } as const
  return bindLoopbackForwarder(route, bind, signal)
}

/** Loopback forwarder to one copy of an installed lab: to the relay its gate named, and nowhere else. */
export const createLabCopyForwarder = (
  { host, port }: { readonly host: string; readonly port: number },
  signal: AbortSignal,
): Promise<BoundForwarder> =>
  bindLoopbackForwarder({ kind: 'lab_copy', host, port }, '127.0.0.1', signal)

/** Atomically point fork `forkId` at `<host>:<port>` (`0o644`, rename-into-place; same host/port rules as the live target). */
export function writeLabForkTarget(dir: string, forkId: string, host: string, port: number): void {
  writeLabProxyTargetFile(dir, labForkTargetFile(forkId), host, port)
}

/** Remove fork `forkId`'s target file (idempotent): the proxy then refuses every connection naming it. */
export function removeLabForkTarget(dir: string, forkId: string): void {
  rmSync(join(dir, labForkTargetFile(forkId)), { force: true })
}

/**
 * Pipe two `allowHalfOpen` sockets both ways. One side's EOF only ends the other's write side after its queued bytes
 * flush (`pipe` calls `end()`), so a `Connection: close` body is never cut and a client may still read its answer after
 * it ended its request; a side that closes WITHOUT an EOF (reset, destroy) tears both down at once.
 * `LAB_PROXY_SCRIPT` relays its own hop the same way.
 */
function relayHalfOpen(a: Socket, b: Socket): void {
  const teardown = () => {
    a.destroy()
    b.destroy()
  }
  for (const socket of [a, b]) {
    socket.on('error', teardown)
    socket.on('close', () => {
      if (!socket.readableEnded) teardown()
    })
  }
  a.pipe(b)
  b.pipe(a)
}

/** Where a forwarder's connections go. */
type LoopbackRoute =
  | { readonly kind: 'live'; readonly socketPath: string }
  | { readonly kind: 'fork'; readonly socketPath: string; readonly forkId: string }
  | { readonly kind: 'lab_copy'; readonly host: string; readonly port: number }

/** One connection of `route`, with what the other end must read first already queued. */
function connectRoute(route: LoopbackRoute): Socket {
  switch (route.kind) {
    case 'live':
      return connectTcp({ path: route.socketPath, allowHalfOpen: true })
    case 'fork': {
      const upstream = connectTcp({ path: route.socketPath, allowHalfOpen: true })
      upstream.write(`FORK ${route.forkId}\n`)
      return upstream
    }
    case 'lab_copy':
      return connectTcp({ host: route.host, port: route.port, allowHalfOpen: true })
    default:
      return assertNever(route)
  }
}

/** A listening forwarder; its owner ends it, and every socket it holds, with `closeForwarderBounded`. */
interface BoundForwarder {
  readonly server: TcpServer
  readonly port: number
}

/**
 * Bind one forwarder on a free port of `bind`. A bind refused as `EADDRINUSE` is tried again after a jittered backoff;
 * the last refusal rejects with its raw fields and the host's TCP sockets by state. `signal` ends the bind and its
 * waits, never a forwarder already handed over. Whatever rejects leaves no listener behind.
 */
async function bindLoopbackForwarder(
  route: LoopbackRoute,
  bind: LoopbackBind,
  signal: AbortSignal,
): Promise<BoundForwarder> {
  return bindWithLoopbackRetry(() => listenForwarder(route, bind, signal), {
    tag: 'lab',
    subject: 'lab loopback forwarder',
    transient: ['EADDRINUSE'],
    signal,
    held: () => {
      const { listeners, sockets } = forwarderCensus()
      return [`tracked_listeners=${listeners}`, `tracked_sockets=${sockets}`]
    },
  })
}

async function listenForwarder(
  route: LoopbackRoute,
  bind: LoopbackBind,
  signal: AbortSignal,
): Promise<BoundForwarder> {
  signal.throwIfAborted()
  const server = createTcpServer({ allowHalfOpen: true }, clientSocket => {
    const upstream = connectRoute(route)
    trackForwarderSocket(server, upstream)
    relayHalfOpen(clientSocket, upstream)
  })
  trackForwarderSockets(server)
  let state: 'binding' | 'bound' | 'abandoned' = 'binding'
  // A failed bind rejects below; a listener that is up reports its accept errors here and keeps serving.
  server.on('error', error => {
    if (state === 'bound') console.warn(`[lab] loopback forwarder: ${error.message}`)
  })
  // An abort can land between `listen` and its bind: a listener that comes up after it is closed at once.
  server.on('listening', () => {
    if (state === 'abandoned') server.close()
  })
  try {
    server.listen(0, bind)
    await once(server, 'listening', { signal })
    const address = server.address()
    if (address === null || typeof address === 'string')
      throw new Error('Failed to allocate loopback ephemeral port for lab target.')
    state = 'bound'
    return { server, port: address.port }
  } catch (error) {
    state = 'abandoned'
    server.close()
    throw error
  }
}

// ===========================================================================
// Readiness probes
// ===========================================================================

type ReadinessProbe =
  | { readonly kind: 'argv'; readonly argv: readonly string[] }
  | { readonly kind: 'mysql_family'; readonly engine: 'mysql' | 'mariadb' }
  | { readonly kind: 'tcp_connect' }

/**
 * `ping` needs no login. `mongosh` is the shell of current images, `mongo` that of images before 5.0.
 * - It dials the container's own name: while the image creates its root user, a temporary server answers on loopback only.
 * - The shell takes about 170 MB of the database's own memory limit: it starts only once the port accepts, and offers itself
 *   to the kernel's OOM killer first. `/dev/tcp` needs bash, which the image's own entrypoint runs on.
 */
const MONGO_PING_SCRIPT = [
  'set -e; host="$(hostname)"',
  '(: <>"/dev/tcp/$host/$1")',
  'echo 1000 >/proc/self/oom_score_adj',
  'bin=mongosh; command -v "$bin" >/dev/null || bin=mongo',
  'exec "$bin" --quiet --norc --host "$host" --port "$1" --eval "db.adminCommand({ ping: 1 })"',
].join('\n')

function readinessProbeOf(kind: LabDatabaseKind | null, port: number): ReadinessProbe {
  switch (kind) {
    case 'postgres':
      return { kind: 'argv', argv: ['pg_isready', '-h', '127.0.0.1', '-p', String(port)] }
    case 'mysql':
    case 'mariadb':
      // Stock `mariadb:11.x` images ship only `mariadb-admin`, MySQL only `mysqladmin`: the binary is resolved.
      return { kind: 'mysql_family', engine: kind }
    case 'redis':
      return { kind: 'argv', argv: ['redis-cli', '-h', '127.0.0.1', '-p', String(port), 'ping'] }
    case 'mongo':
      return { kind: 'argv', argv: ['bash', '-c', MONGO_PING_SCRIPT, 'bash', String(port)] }
    case 'sqlite':
    case null:
      return { kind: 'tcp_connect' }
    default:
      return assertNever(kind)
  }
}

/**
 * Wait for a sidecar's port. A sidecar that stops rejects with its exit diagnostics; an expired wait is advisory (an
 * image without `node` can never answer the TCP probe): the app health check is the authoritative gate.
 */
export async function waitForContainerPort(
  docker: DockerRunner,
  containerName: string,
  port: number,
  options: { kind?: LabDatabaseKind | null; timeoutMs?: number; signal?: AbortSignal } = {},
): Promise<void> {
  const timeoutMs = options.timeoutMs ?? 10_000
  const probeJs = `const net=require('net');const s=net.connect(${port},'127.0.0.1',()=>{s.end();process.exit(0)});s.on('error',()=>process.exit(1));setTimeout(()=>process.exit(1),1000);`
  const probe = readinessProbeOf(options.kind ?? null, port)
  // One executor for the whole wait: a resolved admin binary is cached on it, a failed resolution retried.
  const exec: Pick<DbPlantExecutor, 'run'> = {
    run: (argv, signal) => docker([...argv], signal),
  }
  const probeArgv = async (signal: AbortSignal): Promise<readonly string[]> => {
    switch (probe.kind) {
      case 'argv':
        return probe.argv
      case 'mysql_family': {
        const admin = await resolveMysqlFamilyBin(
          exec,
          containerName,
          probe.engine,
          'admin',
          signal,
        )
        return [admin, 'ping', '-h', '127.0.0.1', '-P', String(port), '--silent']
      }
      case 'tcp_connect':
        return ['node', '-e', probeJs]
      default:
        return assertNever(probe)
    }
  }
  await readyOrExit(docker, {
    containerName,
    probeArgv: async signal => ['exec', containerName, ...(await probeArgv(signal))],
    timeoutMs,
    attemptTimeoutMs: 2_000,
    signal: options.signal ?? new AbortController().signal,
  })
}

// ===========================================================================
// Lab path/run-id guards
// ===========================================================================

export function validateLabRunId(runId: string): string {
  if (typeof runId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(runId)) {
    throw new Error(
      `Invalid lab run id "${String(runId).slice(0, 64)}": must match [A-Za-z0-9][A-Za-z0-9._:-]{0,127}.`,
    )
  }
  return runId
}

/**
 * Remove a lab scratch directory only if it is a real directory named with one of our known
 * prefixes. `refused`: a symlink, a non-directory or an unexpected name, so a corrupted/stale record can never delete
 * an arbitrary path. `failed`: the directory, or part of it, may still be there.
 */
export function safeRemoveLabTempDir(
  dirPath: string | undefined,
  expectedPrefixes: readonly string[] = [LAB_PATHS.repoPrefix, LAB_PATHS.proxyPrefix],
): Result<'removed' | 'absent', 'refused' | 'failed'> {
  if (!dirPath) return ok('absent')
  const name = basename(dirPath)
  if (!isAbsolute(dirPath) || !expectedPrefixes.some(prefix => name.startsWith(prefix)))
    return err('refused')
  try {
    const st = lstatSync(dirPath, { throwIfNoEntry: false })
    if (st === undefined) return ok('absent')
    if (!st.isDirectory()) return err('refused')
    rmSync(dirPath, { recursive: true, force: true })
    return ok('removed')
  } catch (error) {
    console.warn(`[lab] scratch folder ${dirPath} not removed: ${String(error)}`)
    return err('failed')
  }
}

/**
 * {@link safeRemoveLabTempDir} over a run's scratch folders. `left` must stay named in the run's record; a refused path
 * is no folder of ours, so no later pass could remove it either: it is reported and not kept.
 */
export function removeLabTempDirs(dirPaths: readonly (string | undefined)[]): {
  removed: number
  left: string[]
} {
  const left: string[] = []
  let removed = 0
  for (const dirPath of new Set(dirPaths)) {
    if (!dirPath) continue
    const removal = safeRemoveLabTempDir(dirPath)
    if (isOk(removal)) {
      if (removal.value === 'removed') removed += 1
      continue
    }
    switch (removal.error) {
      case 'failed':
        left.push(dirPath)
        break
      case 'refused':
        console.warn(`[lab] ${dirPath} is not a lab scratch folder; not removed`)
        break
      default:
        assertNever(removal.error)
    }
  }
  return { removed, left }
}
