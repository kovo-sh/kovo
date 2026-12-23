import { randomUUID } from 'node:crypto'
import { existsSync, lstatSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { connect as connectTcp, createServer as createTcpServer } from 'node:net'
import type { AddressInfo, Server as TcpServer } from 'node:net'
import { basename, isAbsolute, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import type { DbPlantExecutor } from './db-plant.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { resolveMysqlFamilyBin } from './lab-db-mysql-client.ts'
import type { LoopbackBind } from './lab-fork-origin.ts'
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

export interface LabProxyRunArgsInput {
  containerName: string
  networkName: string
  runId: string
  proxyDir: string
  image?: string
  user: string
  targetHost: string
  targetPort: number
  socketMode: '600' | '666'
  memoryLimit?: string
  cpus?: string
  pidsLimit?: number
  /**
   * Owner-identity labels (`ContainerSupervisor.ownerExtraLabels()`): a sibling `recoverAll()` spares the
   * proxy while its owner process is live. Required — an unstamped proxy reads as ownerless and is reapable.
   */
  ownerLabels: Readonly<Record<string, string>>
}

/**
 * Decide the handshake socket mode. The handshake dir is 0700 and owned by the lab container uid
 * (createLabProxyDir rejects a non-root uid mismatch), so a 0600 socket is always connectable by
 * the host relay. The '666' branch is retained for operator-supplied dirs that intentionally widen
 * access.
 */
export function labProxySocketMode(_containerUser?: string): '600' | '666' {
  return '600'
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

export async function waitForLabProxySocket(
  dir: string,
  timeoutMs = 15_000,
  signal?: AbortSignal,
): Promise<string> {
  const socketPath = join(dir, LAB_PROXY_SOCKET_FILE)
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    signal?.throwIfAborted()
    if (existsSync(socketPath)) return socketPath
    await delay(50, undefined, { signal }).catch(() => undefined)
  }
  throw new Error(`Lab proxy did not create its handshake socket within ${timeoutMs}ms.`)
}

/**
 * Host-side loopback listener. Each accepted TCP connection opens a Unix-socket connection to the
 * proxy container, so no `docker exec` process is spawned per connection and long-lived/streaming
 * protocols survive. Bound strictly to 127.0.0.1 (no 0.0.0.0, no published docker port).
 */
export function createLoopbackSocketForwarder(
  socketPath: string,
): Promise<{ server: TcpServer; port: number }> {
  return bindLoopbackForwarder(socketPath, { kind: 'live' }, '127.0.0.1')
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
): Promise<{ server: TcpServer; port: number }> {
  labForkTargetFile(forkId)
  return bindLoopbackForwarder(join(proxyDir, LAB_FORK_SOCKET_FILE), { kind: 'fork', forkId }, bind)
}

/** Atomically point fork `forkId` at `<host>:<port>` (`0o644`, rename-into-place; same host/port rules as the live target). */
export function writeLabForkTarget(dir: string, forkId: string, host: string, port: number): void {
  writeLabProxyTargetFile(dir, labForkTargetFile(forkId), host, port)
}

/** Remove fork `forkId`'s target file (idempotent): the proxy then refuses every connection naming it. */
export function removeLabForkTarget(dir: string, forkId: string): void {
  rmSync(join(dir, labForkTargetFile(forkId)), { force: true })
}

type LoopbackRoute = { readonly kind: 'live' } | { readonly kind: 'fork'; readonly forkId: string }

function bindLoopbackForwarder(
  socketPath: string,
  route: LoopbackRoute,
  bind: LoopbackBind,
): Promise<{ server: TcpServer; port: number }> {
  return new Promise((resolvePromise, reject) => {
    const server = createTcpServer(clientSocket => {
      const upstream = connectTcp({ path: socketPath })
      if (route.kind === 'fork') upstream.write(`FORK ${route.forkId}\n`)
      clientSocket.pipe(upstream)
      upstream.pipe(clientSocket)
      const teardown = () => {
        try {
          clientSocket.destroy()
        } catch {
          /* ignore */
        }
        try {
          upstream.destroy()
        } catch {
          /* ignore */
        }
      }
      clientSocket.on('error', teardown)
      upstream.on('error', teardown)
      clientSocket.on('close', () => {
        try {
          upstream.destroy()
        } catch {
          /* ignore */
        }
      })
      upstream.on('close', () => {
        try {
          clientSocket.destroy()
        } catch {
          /* ignore */
        }
      })
    })
    server.once('error', reject)
    server.listen(0, bind, () => {
      const addr = server.address() as AddressInfo | null
      if (!addr || typeof addr.port !== 'number') {
        server.close()
        reject(new Error('Failed to allocate loopback ephemeral port for lab target.'))
        return
      }
      resolvePromise({ server, port: addr.port })
    })
  })
}

// ===========================================================================
// Readiness probes
// ===========================================================================

type ReadinessProbe =
  | { readonly kind: 'argv'; readonly argv: readonly string[] }
  | { readonly kind: 'mysql_family'; readonly engine: 'mysql' | 'mariadb' }
  | { readonly kind: 'tcp_connect' }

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
    default:
      return { kind: 'tcp_connect' }
  }
}

export async function waitForContainerPort(
  docker: DockerRunner,
  containerName: string,
  port: number,
  options: { kind?: LabDatabaseKind | null; timeoutMs?: number; signal?: AbortSignal } = {},
): Promise<void> {
  const timeoutMs = options.timeoutMs ?? 10_000
  const deadline = Date.now() + timeoutMs
  const probeJs = `const net=require('net');const s=net.connect(${port},'127.0.0.1',()=>{s.end();process.exit(0)});s.on('error',()=>process.exit(1));setTimeout(()=>process.exit(1),1000);`
  const probe = readinessProbeOf(options.kind ?? null, port)
  // One executor for the whole wait: a resolved admin binary is cached on it, a failed resolution retried.
  const exec: DbPlantExecutor = { run: (argv, signal) => docker([...argv], signal) }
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
  while (Date.now() < deadline) {
    options.signal?.throwIfAborted()
    try {
      const signal = AbortSignal.timeout(2_000)
      await docker(['exec', containerName, ...(await probeArgv(signal))], signal)
      return
    } catch {
      await delay(200, undefined, { signal: options.signal }).catch(() => undefined)
    }
  }
  // Readiness of optional sidecars is advisory: the app health check is the authoritative gate.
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
 * prefixes. Refuses symlinks and unexpected names so a corrupted/stale record can never delete an
 * arbitrary path.
 */
export function safeRemoveLabTempDir(
  dirPath: string | undefined,
  expectedPrefixes: readonly string[] = [LAB_PATHS.repoPrefix, LAB_PATHS.proxyPrefix],
): boolean {
  if (!dirPath || !isAbsolute(dirPath)) return false
  const name = basename(dirPath)
  if (!expectedPrefixes.some(prefix => name.startsWith(prefix))) return false
  try {
    const st = lstatSync(dirPath)
    if (st.isSymbolicLink() || !st.isDirectory()) return false
    rmSync(dirPath, { recursive: true, force: true })
    return true
  } catch {
    return false
  }
}
