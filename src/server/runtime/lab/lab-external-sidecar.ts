/**
 * c57 M2 `kovo-ext` sidecar: a hardened, stateless TCP -> AF_UNIX pipe container on the lab (or operator
 * compose) network. Target containers dial fixed `<alias>:<port>` endpoints; the sidecar pipes each
 * connection to a host AF_UNIX socket in a short DooD-safe socket dir bind-mounted read-only at
 * `/kovo-ext`. The sockets are served by in-process host listeners (`LabExternalServicesHost` binds
 * `oidc.sock` / `smtp.sock` / `http.sock` in that dir; the run's canary broker binds `oob.sock`), so every
 * control API (subject / route programming, capture queries) stays in-process and physically unreachable
 * from target containers: the sidecar only moves bytes.
 *
 * Hardening mirrors `buildLabProxyRunArgs`: `65534:65534`, `--cap-drop ALL`, `no-new-privileges:true`,
 * `--read-only`, the existing `128m` memory / `64` pids defaults, zero published ports, lab + run + role
 * labels plus the supervisor's owner-identity labels (a sibling `recoverAll()` spares a live owner's
 * sidecar). Teardown is driven by `ContainerSupervisorReaper`; an operator compose network
 * (`owned: false`) is only ever detached from, never removed.
 */
import { createHash, randomUUID } from 'node:crypto'
import { chmodSync } from 'node:fs'
import type { Server, Socket } from 'node:net'
import { isAbsolute, join } from 'node:path'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import { DEFAULT_UNPRIVILEGED_LAB_USER } from '../../lab-proxy.ts'
import {
  LAB_LABELS,
  SAFE_LABEL_VALUE,
  assertSafeLabImageReference,
  assertValidNonRootNumericUser,
} from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { safeRemoveLabTempDir, validateLabRunId } from './lab-proxy-relay.ts'
import { createLabSocketDir, probeAndCleanupStaleUnixSocket } from './lab-socket-dir.ts'

/** Compose/lab network aliases the sidecar answers on (all resolve to the sidecar's one address). */
export const LAB_EXTERNAL_SIDECAR_ALIASES = [
  'kovo-ext',
  'mock-idp',
  'mock-smtp',
  'oob-relay',
  'oob-relay.internal',
] as const

/**
 * Stateless pipe table: TCP `port` inside the sidecar -> `/kovo-ext/<socket>`. Socket names match the
 * host binders (`LabExternalServicesHost` service sockets, the canary broker's OOB relay socket).
 */
const LAB_EXTERNAL_PIPES = {
  oidc: { socket: 'oidc.sock', host: 'mock-idp', port: 8080 },
  http: { socket: 'http.sock', host: 'kovo-ext', port: 8081 },
  oob: { socket: 'oob.sock', host: 'oob-relay.internal', port: 8082 },
  smtp: { socket: 'smtp.sock', host: 'mock-smtp', port: 2525 },
} as const

const SIDECAR_SOCKET_MOUNT = '/kovo-ext'
/** `createLabSocketDir` names every dir `kl-XXXXXX`; recovery removes only dirs carrying that prefix. */
const LAB_SOCKET_DIR_NAME_PREFIX = 'kl-'
const DOCKER_OBJECT_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/

/**
 * Trusted pipe script run by the sidecar (no user input beyond the builder-fixed pipe table): one TCP
 * listener per pipe, each connection spliced to a fresh AF_UNIX connection; either side closing or
 * erroring tears both down. A missing host socket refuses the connection (fail closed).
 */
export const LAB_EXTERNAL_SIDECAR_SCRIPT = [
  "const net=require('net')",
  // argv: <socket dir> <JSON [[socket, port], ...]> [bind host]; ready once every pipe listens.
  'const [dir,table,bind]=process.argv.slice(1)',
  'const pipes=JSON.parse(table)',
  'let pending=pipes.length',
  'for(const [sock,port] of pipes){',
  "  if(!/^[a-z0-9]+\\.sock$/.test(sock)||!Number.isInteger(port))throw new Error('bad pipe '+sock)",
  '  net.createServer(client=>{',
  "    const upstream=net.connect({path:dir+'/'+sock})",
  '    const teardown=()=>{client.destroy();upstream.destroy()}',
  '    client.pipe(upstream)',
  '    upstream.pipe(client)',
  "    for(const s of [client,upstream]){s.on('error',teardown);s.on('close',teardown)}",
  "  }).listen(port,bind||'0.0.0.0',()=>{if(--pending===0)console.log('kovo-ext-ready')})",
  '}',
].join('\n')

/**
 * The network the sidecar joins: the run's own lab network (`owned: true`, removed by the run teardown)
 * or an operator `--compose-network` (`owned: false`, detached on teardown and never removed).
 */
export type LabExternalSidecarNetwork =
  | { name: string; owned: true }
  | { name: string; owned: false }

/** Persisted (crash-record) view of one run's sidecar. */
export interface LabExternalSidecarRecord {
  containerName: string
  socketDir: string
  networkName: string
  networkOwned: boolean
}

export interface StartLabExternalSidecarInput {
  runId: string
  network: LabExternalSidecarNetwork
  /** Short host path identical inside Kovo and on the Docker host (DooD): `createLabSocketDir` base. */
  socketBaseDir: string
  /** Trusted Node runtime image (the lab proxy image: `KOVO_LAB_PROXY_IMAGE`, else its default). */
  image: string
  /** `ContainerSupervisor.ownerExtraLabels()`; required so a sibling `recoverAll()` spares a live owner. */
  ownerLabels: Readonly<Record<string, string>>
  signal: AbortSignal
}

function ownerLabelArgs(ownerLabels: Readonly<Record<string, string>>): string[] {
  const reserved: readonly string[] = Object.values(LAB_LABELS)
  const entries = Object.entries(ownerLabels)
  if (entries.length === 0) throw new Error('kovo-ext sidecar requires owner labels.')
  return entries.flatMap(([key, value]) => {
    if (!key.startsWith('dev.kovo.') || reserved.includes(key) || !/^[a-z.-]{1,48}$/.test(key))
      throw new Error(`kovo-ext sidecar owner label key "${key}" rejected.`)
    // The PID-namespace label value is `pid:[N]`; brackets are the only addition to the label alphabet.
    if (!SAFE_LABEL_VALUE.test(value.replace(/[[\]]/g, '')))
      throw new Error(`kovo-ext sidecar owner label value for "${key}" rejected.`)
    return ['--label', `${key}=${value}`]
  })
}

function buildLabExternalSidecarRunArgs(input: {
  containerName: string
  runId: string
  networkName: string
  socketDir: string
  image: string
  ownerLabels: Readonly<Record<string, string>>
}): string[] {
  const user = assertValidNonRootNumericUser(DEFAULT_UNPRIVILEGED_LAB_USER, 'kovo-ext sidecar user')
  if (!isAbsolute(input.socketDir) || /[,\0]/.test(input.socketDir))
    throw new Error('kovo-ext socket dir must be a clean absolute path.')
  const pipes = Object.values(LAB_EXTERNAL_PIPES).map(p => [p.socket, p.port])
  return [
    ...['run', '-d', '--pull=never', '--name', input.containerName, '--network', input.networkName],
    ...LAB_EXTERNAL_SIDECAR_ALIASES.flatMap(alias => ['--network-alias', alias]),
    ...[
      '--user',
      user,
      '--cap-drop',
      'ALL',
      '--security-opt',
      'no-new-privileges:true',
      '--read-only',
      '--log-driver',
      'none',
    ],
    ...['--tmpfs', '/tmp:rw,nosuid,nodev,size=16m'],
    ...['--memory', '128m', '--memory-swap', '128m', '--cpus', '0.5', '--pids-limit', '64'],
    ...['--label', `${LAB_LABELS.lab}=1`, '--label', `${LAB_LABELS.run}=${input.runId}`],
    ...['--label', `${LAB_LABELS.role}=ext-sidecar`, ...ownerLabelArgs(input.ownerLabels)],
    ...['--mount', `type=bind,source=${input.socketDir},target=${SIDECAR_SOCKET_MOUNT},readonly`],
    ...['--', input.image, 'node', '-e', LAB_EXTERNAL_SIDECAR_SCRIPT],
    ...[SIDECAR_SOCKET_MOUNT, JSON.stringify(pipes)],
  ]
}

/**
 * Allocate a `<64B` DooD-safe socket dir (search-only for the sidecar's foreign uid) and start the sidecar
 * on `input.network`. Any failure removes the half-created container and the socket dir before rethrowing.
 */
export async function startLabExternalSidecar(
  docker: DockerRunner,
  input: StartLabExternalSidecarInput,
): Promise<LabExternalSidecarRecord> {
  validateLabRunId(input.runId)
  if (!DOCKER_OBJECT_NAME.test(input.network.name))
    throw new Error(`kovo-ext sidecar network "${input.network.name}" rejected.`)
  const image = assertSafeLabImageReference(input.image, 'kovo-ext sidecar')
  const suffix = createHash('sha256')
    .update(`${input.runId}:${randomUUID()}`)
    .digest('hex')
    .slice(0, 12)
  const containerName = `kovo-lab-ext-${suffix}`
  const socketDir = createLabSocketDir({
    baseDir: input.socketBaseDir,
    access: { kind: 'foreign_uid_peer' },
  })
  try {
    const args = buildLabExternalSidecarRunArgs({
      containerName,
      runId: input.runId,
      networkName: input.network.name,
      socketDir: socketDir.dir,
      image,
      ownerLabels: input.ownerLabels,
    })
    await docker(args, input.signal, 'relay')
  } catch (err) {
    socketDir.remove()
    await docker(['container', 'rm', '--force', containerName], AbortSignal.timeout(10_000)).catch(
      (rmErr: unknown) =>
        console.warn(`[lab] kovo-ext sidecar ${containerName} rollback rm: ${String(rmErr)}`),
    )
    throw new Error(
      `kovo-ext sidecar start failed: ${err instanceof Error ? err.message : String(err)}`,
      {
        cause: err,
      },
    )
  }
  return {
    containerName,
    socketDir: socketDir.dir,
    networkName: input.network.name,
    networkOwned: input.network.owned,
  }
}

/** `network disconnect` argv for an operator-owned network; `null` for the run's own (removed) network. */
export function labExternalSidecarDetachArgs(sidecar: LabExternalSidecarRecord): string[] | null {
  if (sidecar.networkOwned) return null
  return ['network', 'disconnect', '--force', sidecar.networkName, sidecar.containerName]
}

/** Remove the sidecar's socket dir (only a real `kl-*` dir; never follows a symlink). */
export function removeLabExternalSocketDir(sidecar: LabExternalSidecarRecord): boolean {
  return safeRemoveLabTempDir(sidecar.socketDir, [LAB_SOCKET_DIR_NAME_PREFIX])
}

/** Validate an untrusted crash-record `externalSidecar` field; `null` when absent or malformed. */
export function parseLabExternalSidecarRecord(raw: unknown): LabExternalSidecarRecord | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const r = raw as Record<string, unknown>
  if (
    typeof r.containerName !== 'string' ||
    !DOCKER_OBJECT_NAME.test(r.containerName) ||
    typeof r.networkName !== 'string' ||
    !DOCKER_OBJECT_NAME.test(r.networkName) ||
    typeof r.socketDir !== 'string' ||
    !isAbsolute(r.socketDir) ||
    typeof r.networkOwned !== 'boolean'
  )
    return null
  return {
    containerName: r.containerName,
    socketDir: r.socketDir,
    networkName: r.networkName,
    networkOwned: r.networkOwned,
  }
}

/**
 * Bind the sidecar's OOB relay pipe to a host listener path: clears a dead leftover `oob.sock`, refuses
 * (never takes custody from) a live holder, and returns the canary listener relay fields: the broker binds
 * `relaySocketPath` itself and advertises `publicBaseUrl` (`oob-relay.internal` on the lab network).
 */
export async function bindExternalOobRelaySocket(
  sidecar: LabExternalSidecarRecord,
): Promise<{ relaySocketPath: string; publicBaseUrl: string }> {
  const pipe = LAB_EXTERNAL_PIPES.oob
  const relaySocketPath = join(sidecar.socketDir, pipe.socket)
  const probe = await probeAndCleanupStaleUnixSocket(relaySocketPath)
  if (probe.kind === 'live')
    throw new Error(`kovo-ext OOB relay socket ${relaySocketPath} is held by another live listener`)
  return { relaySocketPath, publicBaseUrl: `http://${pipe.host}:${pipe.port}` }
}

/**
 * Bind a lab-bridge sensor's host AF_UNIX stream server (`kovo-db-tap` / `kovo-net-sinkhole`) inside the run's 0700
 * proxy handshake dir: the inode is `0666` so the sensor container's uid can dial it, and teardown (on `host`)
 * destroys every live stream before closing the listener (which unlinks the socket).
 */
export async function listenLabSensorSocket(host: TeardownHost, server: Server, socketPath: string): Promise<void> {
  const sockets = new Set<Socket>()
  server.on('connection', (socket: Socket) => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(socketPath, () => {
      server.off('error', reject)
      resolve()
    })
  })
  host.defer(
    () =>
      new Promise<void>((resolve, reject) => {
        for (const socket of sockets) socket.destroy()
        sockets.clear()
        server.close(err => (err ? reject(err) : resolve()))
      }),
  )
  chmodSync(socketPath, 0o666)
}
