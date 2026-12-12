/**
 * c58 M2 `LabBridgeDaemon`: the detached host owner of one lab's data plane.
 *
 * One daemon per lab holds, for the lab's whole life (independent of the CLI invocation that booted it):
 * - the runtime-role {@link LabStdioMuxBridge} attached to the relay container's attach stdio;
 * - the c57 `LabExternalServicesHost` behind its {@link LabExtTransport}, bound into the bridge so relay-opened
 *   `OPEN_EXT` streams reach the external services;
 * - the c57 pre-bound loopback forwarder (bound before any target container launched, so the primary origin is known
 *   at `t=0`); every accepted connection rides one `OPEN_INGRESS` stream.
 *
 * Control plane: HTTP over an AF_UNIX socket in a fresh `0700` dir under `$KOVO_DATA_DIR/lab-bridge` (resolved from
 * `runtimeConfigEnv()`), socket `0600`, every request authenticated by a per-lab 256-bit bearer token stored `0600`
 * beside it and compared in constant time. A `0600` descriptor (`<labId>.json`) lets a later CLI process find the
 * daemon; a second daemon for a lab whose control socket is live is refused.
 *
 * Request bodies are bounded by the registered `LAB_STDIO_MUX_MAX_FRAME_BYTES` (each control command is exactly one
 * mux control frame); refusals and oversize bodies are published on `lab.bridge_daemon.event`.
 */
import { randomBytes, timingSafeEqual } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
} from 'node:fs'
import { request as httpRequest } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Server as TcpServer, Socket } from 'node:net'
import { basename, dirname, join } from 'node:path'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import type { ConfigEnv } from '../../core/config/schema.ts'
import { resolveKovoPaths } from '../../core/config/kovo-paths.ts'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import { LAB_STDIO_MUX_MAX_FRAME_BYTES } from '../../run-safety-budgets.ts'
import { listenDisposable } from '../disposable-handles.ts'
import {
  closeForwarderBounded,
  trackForwarderSockets,
} from '../sandbox/container-supervisor-reaper.ts'
import { spawnEngineArgv } from './container-engine-runner.ts'
import { describeLabExtTransportError, openLabExtTransport } from './lab-ext-transport.ts'
import type { LabExtService, LabExtTransport } from './lab-ext-transport.ts'
import { validateLabRunId } from './lab-proxy-relay.ts'
import { createLabSocketDir, probeAndCleanupStaleUnixSocket } from './lab-socket-dir.ts'
import type { LabSocketDir } from './lab-socket-dir.ts'
import { writeOwnerOnlyFile } from './lab-service-launcher.ts'
import { LabStdioMuxBridge } from './lab-stdio-mux.ts'
import type { LabStdioMuxBridgeOptions } from './lab-stdio-mux.ts'

const LAB_BRIDGE_DIR = 'lab-bridge'
const CONTROL_SOCKET = 'control.sock'
const TOKEN_FILE = 'token'
// kovo-cap: physical: 256-bit per-lab control token (32 random bytes).
const TOKEN_BYTES = 32
const LAB_EXT_SERVICES: readonly LabExtService[] = ['oidc', 'smtp', 'http']

export type LabBridgeDaemonEvent =
  | { kind: 'auth_refused'; labId: string; reason: 'missing' | 'mismatch' }
  | { kind: 'control_body_oversize'; labId: string; limitBytes: number }
  | { kind: 'ingress_refused'; labId: string; code: string }
const daemonEvents = channel('lab.bridge_daemon.event')

/** The three data-plane parts the daemon owns once started (closed with it). */
export interface LabBridgeDaemonParts {
  /** Runtime-role bridge (its single-attacher lock names the relay container). */
  readonly bridge: LabStdioMuxBridge
  readonly ext: LabExtTransport
  /** The c57 pre-bound loopback forwarder: listening, with no connection handler of its own. */
  readonly forwarder: TcpServer
}

export interface StartLabBridgeDaemonInput {
  readonly labId: string
  /** Path env (`KOVO_DATA_DIR`); production passes `runtimeConfigEnv()`. */
  readonly env: ConfigEnv
  readonly host: TeardownHost
  readonly parts: LabBridgeDaemonParts
}

/** Discovery record a later CLI process reads to reach the daemon (`0600`). */
export interface LabBridgeDaemonDescriptor {
  readonly version: 1
  readonly labId: string
  readonly pid: number
  readonly socketPath: string
  readonly tokenPath: string
  readonly forwarderPort: number
}

export interface LabBridgeDaemon {
  readonly descriptor: LabBridgeDaemonDescriptor
  readonly descriptorPath: string
  /** Settles once the daemon released every part (after `close()` or a `POST /shutdown`). */
  readonly closed: Promise<void>
  close(): Promise<void>
}

/** `$KOVO_DATA_DIR/lab-bridge`: the owner-only parent of every lab's control dir and descriptor. */
export function labBridgeBaseDir(env: ConfigEnv): string {
  return join(resolveKovoPaths(env).dataDir, LAB_BRIDGE_DIR)
}

export function labBridgeDescriptorPath(env: ConfigEnv, labId: string): string {
  return join(labBridgeBaseDir(env), `${validateLabRunId(labId)}.json`)
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

/** Refuse a symlinked, foreign-owned, or group/other-accessible path (the token and descriptor are secrets). */
function assertOwnerOnly(path: string, kind: 'directory' | 'file'): void {
  const st = lstatSync(path)
  const typeOk = kind === 'directory' ? st.isDirectory() : st.isFile()
  if (st.isSymbolicLink() || !typeOk) throw new Error(`lab bridge: ${path} is not a real ${kind}`)
  const uid = typeof process.getuid === 'function' ? process.getuid() : null
  if (uid !== null && st.uid !== uid)
    throw new Error(`lab bridge: ${path} is owned by uid ${st.uid}`)
  if ((st.mode & 0o077) !== 0) {
    throw new Error(`lab bridge: ${path} mode 0${(st.mode & 0o777).toString(8)} is not owner-only`)
  }
}

function ensureOwnerOnlyDir(path: string): void {
  mkdirSync(path, { recursive: true, mode: 0o700 })
  const st = lstatSync(path)
  if (st.isSymbolicLink() || !st.isDirectory())
    throw new Error(`lab bridge: ${path} is not a real directory`)
  chmodSync(path, 0o700)
  assertOwnerOnly(path, 'directory')
}

function readOwnerOnlyFile(path: string): string {
  assertOwnerOnly(path, 'file')
  return readFileSync(path, 'utf8')
}

function parseDescriptor(text: string, path: string): LabBridgeDaemonDescriptor {
  const raw = JSON.parse(text) as Partial<LabBridgeDaemonDescriptor> | null
  if (
    raw?.version !== 1 ||
    typeof raw.labId !== 'string' ||
    typeof raw.pid !== 'number' ||
    typeof raw.socketPath !== 'string' ||
    typeof raw.tokenPath !== 'string' ||
    typeof raw.forwarderPort !== 'number'
  ) {
    throw new Error(`lab bridge: descriptor ${path} is malformed`)
  }
  return raw as LabBridgeDaemonDescriptor
}

/** Single owner per lab: a live control socket refuses the start; a dead one's descriptor and dir are reclaimed. */
async function reclaimStaleDescriptor(base: string, descriptorPath: string): Promise<void> {
  let prior: LabBridgeDaemonDescriptor
  try {
    prior = parseDescriptor(readOwnerOnlyFile(descriptorPath), descriptorPath)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return
    throw err
  }
  const probe = await probeAndCleanupStaleUnixSocket(prior.socketPath)
  if (probe.kind === 'live') {
    throw new Error(`lab bridge: lab ${prior.labId} already has a live daemon (pid ${prior.pid})`)
  }
  const priorDir = dirname(prior.socketPath)
  if (dirname(priorDir) === base && basename(priorDir).startsWith('kl-')) {
    rmSync(priorDir, { recursive: true, force: true })
  }
  unlinkSync(descriptorPath)
}

function bearerMatches(header: string | undefined, token: Buffer): 'ok' | 'missing' | 'mismatch' {
  const match = /^Bearer ([0-9a-f]+)$/.exec(header ?? '')
  if (!match) return 'missing'
  const presented = Buffer.from(match[1], 'utf8')
  return presented.length === token.length && timingSafeEqual(presented, token) ? 'ok' : 'mismatch'
}

type ControlBody =
  | { ok: true; body: Record<string, unknown> }
  | { ok: false; status: number; code: string }

function readControlBody(req: IncomingMessage, labId: string): Promise<ControlBody> {
  return new Promise(resolve => {
    const chunks: Buffer[] = []
    let bytes = 0
    req.on('data', (chunk: Buffer) => {
      bytes += chunk.length
      if (bytes > LAB_STDIO_MUX_MAX_FRAME_BYTES) {
        daemonEvents.publish({
          kind: 'control_body_oversize',
          labId,
          limitBytes: LAB_STDIO_MUX_MAX_FRAME_BYTES,
        } satisfies LabBridgeDaemonEvent)
        req.destroy()
        resolve({ ok: false, status: 413, code: 'body_too_large' })
        return
      }
      chunks.push(chunk)
    })
    req.once('error', () => resolve({ ok: false, status: 400, code: 'body_unreadable' }))
    req.once('end', () => {
      const text = Buffer.concat(chunks).toString('utf8')
      if (text === '') return resolve({ ok: true, body: {} })
      try {
        const parsed: unknown = JSON.parse(text)
        if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
          return resolve({ ok: true, body: parsed as Record<string, unknown> })
        }
      } catch {
        return resolve({ ok: false, status: 400, code: 'body_not_json' })
      }
      resolve({ ok: false, status: 400, code: 'body_not_object' })
    })
  })
}

function reply(res: ServerResponse, status: number, body: Record<string, unknown>): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function stringField(body: Record<string, unknown>, key: string): string | null {
  return typeof body[key] === 'string' ? body[key] : null
}

function intField(body: Record<string, unknown>, key: string): number | null {
  return Number.isInteger(body[key]) ? (body[key] as number) : null
}

class HostLabBridgeDaemon implements LabBridgeDaemon {
  readonly descriptor: LabBridgeDaemonDescriptor
  readonly descriptorPath: string
  readonly closed: Promise<void>
  readonly #parts: LabBridgeDaemonParts
  readonly #token: Buffer
  readonly #socketDir: LabSocketDir
  readonly #onIngress: (socket: Socket) => void
  #closeListener: (() => Promise<void>) | null = null
  #closing: Promise<void> | null = null
  #settleClosed: () => void = () => {}

  constructor(init: {
    descriptor: LabBridgeDaemonDescriptor
    descriptorPath: string
    parts: LabBridgeDaemonParts
    token: Buffer
    socketDir: LabSocketDir
  }) {
    this.descriptor = init.descriptor
    this.descriptorPath = init.descriptorPath
    this.#parts = init.parts
    this.#token = init.token
    this.#socketDir = init.socketDir
    this.closed = new Promise(resolve => (this.#settleClosed = resolve))
    const { labId } = init.descriptor
    this.#onIngress = socket => {
      void init.parts.bridge.routeIngress(socket).then(routed => {
        if (routed.ok) return
        const code = routed.error.kind === 'relay_refused' ? routed.error.code : routed.error.kind
        daemonEvents.publish({
          kind: 'ingress_refused',
          labId,
          code,
        } satisfies LabBridgeDaemonEvent)
      })
    }
  }

  async listen(host: TeardownHost): Promise<void> {
    const listener = await listenDisposable(host, (req, res) => void this.#handle(req, res), {
      socketPath: this.descriptor.socketPath,
    })
    this.#closeListener = listener.close
    chmodSync(this.descriptor.socketPath, 0o600)
    trackForwarderSockets(this.#parts.forwarder)
    this.#parts.forwarder.on('connection', this.#onIngress)
  }

  close(): Promise<void> {
    this.#closing ??= (async () => {
      const failures: string[] = []
      const step = async (what: string, fn: () => Promise<unknown> | void): Promise<void> => {
        try {
          await fn()
        } catch (err) {
          failures.push(`${what}: ${messageOf(err)}`)
        }
      }
      await step('control listener', () => this.#closeListener?.())
      this.#parts.forwarder.off('connection', this.#onIngress)
      await step('forwarder', async () => {
        const outcome = await closeForwarderBounded(this.#parts.forwarder)
        if (outcome === 'abandoned') throw new Error('forwarder close abandoned after grace')
      })
      await step('bridge', () => this.#parts.bridge.close())
      await step('ext transport', () => this.#parts.ext.close())
      await step('descriptor', () => rmSync(this.descriptorPath, { force: true }))
      await step('control dir', () => this.#socketDir.remove())
      this.#settleClosed()
      if (failures.length > 0)
        throw new Error(`lab bridge ${this.descriptor.labId} close: ${failures.join('; ')}`)
    })()
    return this.#closing
  }

  async #handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const { labId } = this.descriptor
    const auth = bearerMatches(req.headers.authorization, this.#token)
    if (auth !== 'ok') {
      daemonEvents.publish({
        kind: 'auth_refused',
        labId,
        reason: auth,
      } satisfies LabBridgeDaemonEvent)
      req.resume()
      return reply(res, 401, { ok: false, code: 'unauthorized' })
    }
    const route = `${req.method ?? ''} ${req.url ?? ''}`
    const body = await readControlBody(req, labId)
    if (!body.ok) return reply(res, body.status, { ok: false, code: body.code })
    const { bridge } = this.#parts
    switch (route) {
      case 'GET /status':
        return reply(res, 200, {
          ok: true,
          labId,
          bridge: bridge.stats(),
          ext: this.#extEndpoints(),
        })
      case 'POST /retarget': {
        const host = stringField(body.body, 'host')
        const port = intField(body.body, 'port')
        if (host === null || port === null)
          return reply(res, 400, { ok: false, code: 'bad_request' })
        const result = await bridge.retarget(host, port)
        return reply(res, result.ok ? 200 : 409, { ...result })
      }
      case 'POST /tcp-probe': {
        const host = stringField(body.body, 'host')
        const port = intField(body.body, 'port')
        const timeoutMs = intField(body.body, 'timeoutMs')
        if (host === null || port === null || timeoutMs === null) {
          return reply(res, 400, { ok: false, code: 'bad_request' })
        }
        const result = await bridge.tcpProbe(host, port, timeoutMs)
        return reply(res, result.ok ? 200 : 409, { ...result })
      }
      case 'POST /shutdown':
        res.once('finish', () => void this.close().catch(() => undefined))
        return reply(res, 202, { ok: true })
      default:
        return reply(res, 404, { ok: false, code: 'unknown_route' })
    }
  }

  #extEndpoints(): Record<string, unknown> {
    const out: Record<string, unknown> = {}
    for (const service of LAB_EXT_SERVICES) {
      const described = this.#parts.ext.describeEndpoint(service)
      out[service] = described.ok ? described.endpoint : { error: described.error.kind }
    }
    return out
  }
}

/**
 * Take ownership of `parts` and publish the authenticated control socket. The ext transport is bound into the bridge
 * (`OPEN_EXT`) and the forwarder's connections are routed over `OPEN_INGRESS`; everything closes with the daemon.
 */
export async function startLabBridgeDaemon(
  input: StartLabBridgeDaemonInput,
): Promise<LabBridgeDaemon> {
  const labId = validateLabRunId(input.labId)
  const forwarderAddress = input.parts.forwarder.address()
  if (
    !input.parts.forwarder.listening ||
    forwarderAddress === null ||
    typeof forwarderAddress === 'string'
  ) {
    throw new Error(
      'lab bridge: the forwarder must be pre-bound to a loopback TCP port before the daemon starts',
    )
  }
  const base = labBridgeBaseDir(input.env)
  ensureOwnerOnlyDir(base)
  const descriptorPath = labBridgeDescriptorPath(input.env, labId)
  await reclaimStaleDescriptor(base, descriptorPath)

  const socketDir = createLabSocketDir({ baseDir: base, access: { kind: 'owner_only' } })
  const token = Buffer.from(randomBytes(TOKEN_BYTES).toString('hex'), 'utf8')
  const tokenPath = join(socketDir.dir, TOKEN_FILE)
  const descriptor: LabBridgeDaemonDescriptor = {
    version: 1,
    labId,
    pid: process.pid,
    socketPath: socketDir.socketPath(CONTROL_SOCKET),
    tokenPath,
    forwarderPort: forwarderAddress.port,
  }
  const daemon = new HostLabBridgeDaemon({
    descriptor,
    descriptorPath,
    parts: input.parts,
    token,
    socketDir,
  })
  input.host.defer(() => daemon.close())
  writeOwnerOnlyFile(tokenPath, token.toString('utf8'))
  input.parts.bridge.attachExtHost(input.parts.ext)
  await daemon.listen(input.host)
  const tmp = `${descriptorPath}.${process.pid}.tmp`
  writeOwnerOnlyFile(tmp, `${JSON.stringify(descriptor)}\n`)
  renameSync(tmp, descriptorPath)
  return daemon
}

export interface LabBridgeDaemonBootConfig {
  readonly labId: string
  /** Runtime relay container whose attach stdio carries the mux. */
  readonly relayContainerName: string
  /** `ext-host-state.json` + socket dir of the c57 external services minted for the lab. */
  readonly ext: { readonly statePath: string; readonly socketDir: string }
  readonly liveness: LabStdioMuxBridgeOptions['liveness']
  readonly forwarder: TcpServer
  /** Bounds the relay handshake (operator boot deadline). */
  readonly attachSignal: AbortSignal
}

/**
 * Production composition: rehydrate the c57 ext host, attach a runtime bridge to the relay container's stdio through
 * the SANDBOX-RULE runner, then start the daemon. The engine CLI and the control paths both read `runtimeConfigEnv()`.
 */
export async function bootLabBridgeDaemon(
  config: LabBridgeDaemonBootConfig,
  host: TeardownHost,
): Promise<LabBridgeDaemon> {
  const env = runtimeConfigEnv()
  const opened = await openLabExtTransport({
    kind: 'load',
    runtime: {
      statePath: config.ext.statePath,
      socketDir: config.ext.socketDir,
      loopback: 'disabled',
      nowMs: () => Date.now(),
    },
  })
  if (!opened.ok) throw new Error(describeLabExtTransportError(opened.error))
  host.defer(() => opened.transport.close())
  const bridge = new LabStdioMuxBridge({
    containerName: config.relayContainerName,
    spec: { role: 'runtime' },
    liveness: config.liveness,
  })
  host.defer(() => bridge.close())
  const relay = spawnEngineArgv(
    host,
    ['start', '--attach', '--interactive', config.relayContainerName],
    'relay',
    { ...env },
  )
  const { stdout, stdin } = relay.child
  if (stdout === null || stdin === null)
    throw new Error('lab bridge: relay attach has no stdio pipes')
  const attached = await bridge.attach({ input: stdout, output: stdin }, config.attachSignal)
  if (!attached.ok) throw new Error(`lab bridge: relay attach failed (${attached.error.kind})`)
  return startLabBridgeDaemon({
    labId: config.labId,
    env,
    host,
    parts: { bridge, ext: opened.transport, forwarder: config.forwarder },
  })
}

export interface LabBridgeControlResponse {
  readonly status: number
  readonly body: Record<string, unknown>
}

/** Authenticated control request from another process: reads the `0600` descriptor and token, refusing loose modes. */
export function requestLabBridgeControl(input: {
  readonly env: ConfigEnv
  readonly labId: string
  readonly method: 'GET' | 'POST'
  readonly path: '/status' | '/retarget' | '/tcp-probe' | '/shutdown'
  readonly body: Record<string, unknown> | null
}): Promise<LabBridgeControlResponse> {
  const descriptorPath = labBridgeDescriptorPath(input.env, input.labId)
  const descriptor = parseDescriptor(readOwnerOnlyFile(descriptorPath), descriptorPath)
  const token = readOwnerOnlyFile(descriptor.tokenPath).trim()
  const payload = input.body === null ? '' : JSON.stringify(input.body)
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        socketPath: descriptor.socketPath,
        method: input.method,
        path: input.path,
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      },
      res => {
        const chunks: Buffer[] = []
        let bytes = 0
        res.on('data', (chunk: Buffer) => {
          bytes += chunk.length
          if (bytes > LAB_STDIO_MUX_MAX_FRAME_BYTES) {
            res.destroy(
              new Error(`lab bridge: control reply exceeds ${LAB_STDIO_MUX_MAX_FRAME_BYTES} bytes`),
            )
            return
          }
          chunks.push(chunk)
        })
        res.once('error', reject)
        res.once('end', () => {
          try {
            resolve({
              status: res.statusCode ?? 0,
              body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
            })
          } catch (err) {
            reject(err)
          }
        })
      },
    )
    req.once('error', reject)
    req.end(payload)
  })
}
