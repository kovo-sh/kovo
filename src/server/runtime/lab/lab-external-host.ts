/**
 * c57 M2 `LabExternalServicesHost`: one host-side facade over the lab's external-party mocks (OIDC IdP, SMTP inbox,
 * HTTP / webhook / OpenAI sink).
 *
 * - Listeners: each service binds a short AF_UNIX socket under `socketDir` (relayed into target containers) plus an
 *   optional `127.0.0.1` ephemeral port for host-side HTTP / browser access. The socket mode follows the dir's
 *   `lab-socket-dir.ts` access class, read from disk at `start()`: an owner-only `0700` dir gets `0600` sockets, a
 *   foreign-uid-peer `0711` dir (search-only, for the non-root `kovo-ext` sidecar) gets `0666` sockets; any other
 *   dir mode, a non-directory, or a dir another uid owns fails closed before anything binds. Every listener is
 *   data plane only; subject / client / route programming and capture queries are in-process methods on
 *   `oidc` / `smtp` / `http`, never an HTTP route.
 * - Bounds: request bodies and SMTP frames are bounded by the operator capture budget, validated against the
 *   registered `CAPTURED_WIRE_VAULT_MAX_BYTES` ceiling; oversized frames are refused (`413` / `552`) and counted. A refused
 *   webhook or mail is a gap of its own sensor kind; a refused sign-in request is a fault of the `oidc` listener only.
 * - Persistence: the full state (signing JWK, subjects, clients, grants, consent-ticket digests, issuance ledger,
 *   capture rings, programmed routes) is written
 *   atomically to `ext-host-state.json` (`write tmp` -> `chmod 0600` -> `rename`) so a split-process `seed apply` ->
 *   `scan` sequence rehydrates byte-identical keys and claims via {@link LabExternalServicesHost.load}.
 * - Sign-in: a lab whose file has `signIn` gets {@link LabExternalServicesHost.applySignIn}: the OIDC listener then also
 *   answers for Google, Microsoft and Auth0 by `Host`, with the sign-in page (`lab-idp.ts`); the state file gains one key,
 *   `signIn`. Without it the file and the listener are unchanged.
 * - Snapshot-fork clones: {@link LabExternalServicesHost.openCloneScope} gives a clone its own mail inbox, HTTP sink and
 *   sensor journal behind its own sockets, so siblings that dial the same frozen address never see each other's captures.
 *   Sign-in is a copy too ({@link MockOidcProvider.clone}, {@link LabIdp.forClone}): same keys, and the codes, renewal tokens, users and
 *   issuance ledger as they were when the scope opened. Nothing a clone does is persisted or seen by the lab or a sibling.
 * - Custody isolation: this module owns its own state file and imports nothing from Kovo's auth vault / persona
 *   custody, so no mutable state is shared with it.
 */
import { randomBytes } from 'node:crypto'
import { chmod, lstat, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { createServer as createHttpServer } from 'node:http'
import type { IncomingMessage, Server as HttpServer, ServerResponse } from 'node:http'
import { createServer as createNetServer } from 'node:net'
import type { AddressInfo, Server as NetServer, Socket } from 'node:net'
import { join } from 'node:path'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import { unixSocketPathOverflow } from '../../core/config/unix-socket-path.ts'
import { isErr } from '../../core/fx/result.ts'
import { RunScope } from '../../core/fx/run-scope.ts'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../../run-safety-budgets.ts'
import { listenDisposable, listenDisposableStream } from '../disposable-handles.ts'
import { MockHttpSink } from './ext-mock-http.ts'
import type { ExtHttpReply, ExtHttpRequest } from './ext-mock-http.ts'
import { MockOidcProvider } from './ext-mock-oidc.ts'
import { idpIssuanceLedgerPlane } from './ext-oidc-issuance-ledger.ts'
import type { IdpIssuanceLedgerPlane } from './ext-oidc-issuance-ledger.ts'
import type { LabIdpConfig } from './lab-idp-config.ts'
import { LabIdp } from './lab-idp.ts'
import { MockSmtpInbox } from './ext-mock-smtp.ts'
import type { OutgoingMail } from './ext-mock-smtp.ts'
import { giveAllBack } from './lab-machine.ts'
import { writePaced } from './lab-paced-socket.ts'
import type { VmCloneListener } from './lab-proxy-egress-sink.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
  type LabSensorPeer,
  sensorPeerOf,
} from './physical-sensor-envelope.ts'

/** Socket inode mode per socket-dir mode (the `lab-socket-dir.ts` access classes); any other dir mode fails closed. */
const SOCKET_MODE_BY_DIR_MODE: ReadonlyMap<number, number> = new Map([
  [0o700, 0o600], // owner_only: only the creating uid reaches the dir
  [0o711, 0o666], // foreign_uid_peer: a non-root peer uid may search (never list) the dir and connect
])

/** The socket mode the dir's access class allows; refuses a non-directory, a foreign owner, or an unknown mode. */
async function socketModeForDir(socketDir: string): Promise<number> {
  const stat = await lstat(socketDir)
  const dirMode = stat.mode & 0o777
  const socketMode = SOCKET_MODE_BY_DIR_MODE.get(dirMode)
  if (!stat.isDirectory() || stat.uid !== process.getuid?.() || socketMode === undefined) {
    throw new Error(
      `lab external host: socket dir ${socketDir} must be a directory this uid owns with mode 0700 (owner-only) ` +
        `or 0711 (foreign-uid peer) (got ${stat.isDirectory() ? 'dir' : 'non-dir'} uid ${stat.uid} mode ${dirMode.toString(8)})`,
    )
  }
  return socketMode
}

/** Identity fixed when the state is first created (persisted; not overridable on load). */
export interface LabExternalHostSeed {
  /** Canonical issuer URL every client observes byte-identically (container, Chromium, undici, sandbox curl). */
  issuer: string
  tokenLifetimeSec: number
  /** Capture budget for every ring and grant store, at most `CAPTURED_WIRE_VAULT_MAX_BYTES`. */
  captureBudgetBytes: number
}

/** Per-process runtime wiring (not persisted). */
export interface LabExternalHostRuntime {
  statePath: string
  socketDir: string
  loopback: 'enabled' | 'disabled'
  nowMs: () => number
}

export interface LabExternalEndpoint {
  socketPath: string
  loopback: { host: '127.0.0.1'; port: number } | null
}

export interface LabExternalEndpoints {
  oidc: LabExternalEndpoint
  smtp: LabExternalEndpoint
  http: LabExternalEndpoint
}

/** Per-service listener fault telemetry (handler exception / client socket error): bounded count + last cause. */
export type LabExternalListenerFaults = Record<
  keyof LabExternalEndpoints,
  { count: number; lastMessage: string | null }
>

/** One snapshot-fork clone's own capture planes; `close` stops its listeners (idempotent) and keeps the captures. */
export interface LabExtCloneScope {
  readonly clone: VmCloneListener
  readonly smtp: MockSmtpInbox
  readonly http: MockHttpSink
  readonly sensors: LabPhysicalSensorJournal
  /** The issuance ledger of the clone's own copy of the sign-in provider. */
  readonly oidc: IdpIssuanceLedgerPlane
  close(): Promise<void>
}

/** Whom a listener tells what happened: the lab's own saves its state, a clone's only keeps its faults. */
interface ListenerObserver {
  changed(): void
  fault(service: keyof LabExternalEndpoints, err: unknown): void
}

const noFaults = (): LabExternalListenerFaults => ({
  oidc: { count: 0, lastMessage: null },
  smtp: { count: 0, lastMessage: null },
  http: { count: 0, lastMessage: null },
})

function addFault(
  faults: LabExternalListenerFaults,
  service: keyof LabExternalEndpoints,
  err: unknown,
): void {
  const lastMessage = err instanceof Error ? err.message : String(err)
  faults[service] = { count: faults[service].count + 1, lastMessage }
}

/** One line on stderr for the listeners of `whose` that had faults; none when there were none. */
function reportFaults(whose: string, faults: LabExternalListenerFaults): void {
  const had = Object.entries(faults).filter(([, { count }]) => count > 0)
  if (had.length > 0)
    console.warn(
      `kovo-ext: listener faults of ${whose}: ${JSON.stringify(Object.fromEntries(had))}`,
    )
}

const stateFileSchema = z.strictObject({
  version: z.literal(1),
  issuer: z.url(),
  tokenLifetimeSec: z.number().int().positive(),
  captureBudgetBytes: z.number().int().positive().max(CAPTURED_WIRE_VAULT_MAX_BYTES),
  oidc: z.unknown(),
  smtp: z.unknown(),
  http: z.unknown(),
  /** Present only in a lab whose file has `signIn` (`LabIdp.snapshot`). */
  signIn: z.unknown().optional(),
})

type Listener =
  | { kind: 'http'; server: HttpServer }
  | { kind: 'net'; server: NetServer; sockets: Set<Socket> }

/** No write is under way. `on_change`: each change starts one, and `onError` hears it fail. */
type Resting =
  | { readonly kind: 'on_request' }
  | { readonly kind: 'on_change'; readonly onError: (err: unknown) => void }

/**
 * Who saves the state file, and when. `again`: a change came after the write under way began, so one more follows.
 * `done` settles after the last of them. `signIn` is independent of all this: the listeners ask it in every phase.
 */
type HostState = { readonly signIn: LabIdp | null } & (
  | Resting
  | {
      readonly kind: 'writing'
      readonly again: boolean
      readonly done: Promise<void>
      readonly onError: (err: unknown) => void
    }
  /** {@link LabExternalServicesHost.close} or a new `persistOnChange` came during a write: `next` starts after it. */
  | {
      readonly kind: 'finishing'
      readonly again: boolean
      readonly done: Promise<void>
      readonly next: Resting
    }
  /** Another process took over the state file and the sockets. `done`: a write that had begun before that is over. */
  | { readonly kind: 'disowned'; readonly done: Promise<void> }
)

export class LabExternalServicesHost {
  readonly oidc: MockOidcProvider
  readonly smtp: MockSmtpInbox
  readonly http: MockHttpSink
  /** Shared physical sensor journal (SMTP deliveries + webhook requests, one strictly monotonic host order). */
  readonly sensors: LabPhysicalSensorJournal
  readonly #seed: LabExternalHostSeed
  readonly #runtime: LabExternalHostRuntime
  readonly #listeners: Listener[] = []
  readonly #cloneScopes = new Set<LabExtCloneScope>()
  #state: HostState = { kind: 'on_request', signIn: null }
  readonly #socketPaths: string[] = []
  readonly #faults = noFaults()
  readonly #observer: ListenerObserver = {
    changed: () => this.#changed(),
    fault: (service, err) => addFault(this.#faults, service, err),
  }

  constructor(
    seed: LabExternalHostSeed,
    runtime: LabExternalHostRuntime,
    services: {
      oidc: MockOidcProvider
      smtp: MockSmtpInbox
      http: MockHttpSink
      sensors: LabPhysicalSensorJournal
    },
  ) {
    this.#seed = seed
    this.#runtime = runtime
    this.oidc = services.oidc
    this.smtp = services.smtp
    this.http = services.http
    this.sensors = services.sensors
  }

  /** Fresh services (new signing key, empty rings). Refuses to clobber an existing state file: use {@link load}. */
  static async create(
    seed: LabExternalHostSeed,
    runtime: LabExternalHostRuntime,
  ): Promise<LabExternalServicesHost> {
    const parsed = stateFileSchema
      .pick({ issuer: true, tokenLifetimeSec: true, captureBudgetBytes: true })
      .parse(seed)
    if (
      await lstat(runtime.statePath).then(
        () => true,
        (err: NodeJS.ErrnoException) => (err.code === 'ENOENT' ? false : Promise.reject(err)),
      )
    ) {
      throw new Error(
        `lab external host: ${runtime.statePath} already exists; load() it instead of create()`,
      )
    }
    const budget = parsed.captureBudgetBytes
    const sensors = new LabPhysicalSensorJournal(budget, runtime.nowMs, processHostOrderClock())
    const services = {
      oidc: MockOidcProvider.create(
        {
          issuer: parsed.issuer,
          tokenLifetimeSec: parsed.tokenLifetimeSec,
          grantBudgetBytes: budget,
        },
        runtime.nowMs,
      ),
      smtp: MockSmtpInbox.create(budget, runtime.nowMs, sensors),
      http: MockHttpSink.create(budget, runtime.nowMs, sensors),
      sensors,
    }
    const host = new LabExternalServicesHost(parsed, runtime, services)
    await host.persist()
    return host
  }

  /** Rehydrates the persisted state (keys, subjects, clients, grants, captures) for a new process. */
  static async load(runtime: LabExternalHostRuntime): Promise<LabExternalServicesHost> {
    const stat = await lstat(runtime.statePath)
    if (!stat.isFile() || (stat.mode & 0o077) !== 0) {
      throw new Error(
        `lab external host: ${runtime.statePath} must be a regular file with mode 0600 (got ${(stat.mode & 0o777).toString(8)})`,
      )
    }
    const state = stateFileSchema.parse(
      JSON.parse(await readFile(runtime.statePath, 'utf8')) as unknown,
    )
    const sensors = new LabPhysicalSensorJournal(
      state.captureBudgetBytes,
      runtime.nowMs,
      processHostOrderClock(),
    )
    const services = {
      oidc: MockOidcProvider.restore(state.oidc, runtime.nowMs),
      smtp: MockSmtpInbox.restore(state.smtp, runtime.nowMs, sensors),
      http: MockHttpSink.restore(state.http, runtime.nowMs, sensors),
      sensors,
    }
    if (services.oidc.issuer !== state.issuer)
      throw new Error('lab external host: persisted OIDC issuer disagrees with the state envelope')
    for (const [name, budget] of [
      ['smtp', services.smtp.captureBudgetBytes],
      ['http', services.http.captureBudgetBytes],
    ] as const) {
      if (budget !== state.captureBudgetBytes)
        throw new Error(
          `lab external host: persisted ${name} budget ${budget} != ${state.captureBudgetBytes}`,
        )
    }
    const host = new LabExternalServicesHost(state, runtime, services)
    if (state.signIn !== undefined)
      host.#serveSignIn(LabIdp.restore(state.signIn, host.#signInOptions()))
    return host
  }

  #serveSignIn(signIn: LabIdp | null): void {
    this.#state = { ...this.#state, signIn }
  }

  #signInOptions() {
    return {
      primary: this.oidc,
      grantBudgetBytes: this.#seed.captureBudgetBytes,
      nowMs: this.#runtime.nowMs,
      log: LOG,
      sendMail: mailInto(this.smtp),
    }
  }

  /**
   * Serve exactly the clients and accounts of the lab file's `signIn` (`null`: it has none). Signing keys, the issuance
   * ledger and unchanged accounts are kept.
   */
  applySignIn(config: LabIdpConfig | null): void {
    const previous = this.#state.signIn?.snapshot() ?? null
    if (config !== null)
      this.#serveSignIn(LabIdp.configure(config, previous, this.#signInOptions()))
    else if (previous !== null) {
      this.oidc.replaceRegistrations([], [])
      this.#serveSignIn(null)
    }
  }

  /**
   * Also save the state after each change, one write at a time, so a killed process loses at most the write in flight.
   * `onError` hears a failed write; the next change tries again.
   */
  persistOnChange(onError: (err: unknown) => void): void {
    void this.#rest({ kind: 'on_change', onError })
  }

  /** Give up the state file and the sockets without writing or removing them: their next holder already has them. */
  disown(): void {
    const done = this.#rest({ kind: 'on_request' })
    this.#state = { kind: 'disowned', signIn: this.#state.signIn, done }
  }

  /** Go to `next`, after the write under way if there is one; the promise settles when that write is over. */
  #rest(next: Resting): Promise<void> {
    const state = this.#state
    const { signIn } = state
    switch (state.kind) {
      case 'on_request':
      case 'on_change':
        this.#state = { ...next, signIn }
        return Promise.resolve()
      case 'writing':
      case 'finishing':
        this.#state = { kind: 'finishing', signIn, again: state.again, done: state.done, next }
        return state.done
      case 'disowned':
        return state.done
      default:
        return assertNever(state)
    }
  }

  /** Called after every request or mail command that may have changed the state ({@link persistOnChange}). */
  #changed(): void {
    const state = this.#state
    switch (state.kind) {
      case 'on_change': {
        const done = this.#write(state.onError)
        this.#state = { ...state, kind: 'writing', again: false, done }
        return
      }
      case 'writing':
        this.#state = { ...state, again: true }
        return
      case 'on_request':
      case 'finishing':
      case 'disowned':
        return
      default:
        return assertNever(state)
    }
  }

  async #write(onError: (err: unknown) => void): Promise<void> {
    do await this.persist().catch(onError)
    while (this.#writesAgain())
  }

  /** One write is over: whether another follows it. */
  #writesAgain(): boolean {
    const state = this.#state
    const { signIn } = state
    switch (state.kind) {
      case 'writing':
      case 'finishing':
        if (state.again) this.#state = { ...state, again: false }
        else if (state.kind === 'finishing') this.#state = { ...state.next, signIn }
        else this.#state = { kind: 'on_change', signIn, onError: state.onError }
        return state.again
      case 'on_request':
      case 'on_change':
      case 'disowned':
        return false
      default:
        return assertNever(state)
    }
  }

  /** Listener faults observed so far (handler exceptions, client socket errors). */
  faults(): LabExternalListenerFaults {
    return structuredClone(this.#faults)
  }

  /** Binds every service listener; resolves with the socket paths and loopback ports. */
  async start(): Promise<LabExternalEndpoints> {
    if (this.#listeners.length > 0) throw new Error('lab external host: already started')
    const socketMode = await socketModeForDir(this.#runtime.socketDir)
    return {
      oidc: await this.#bindHttp('oidc', socketMode, req =>
        this.#handleOidc(req, this.oidc, this.#state.signIn),
      ),
      smtp: await this.#bindSmtp(socketMode),
      http: await this.#bindHttp('http', socketMode, (req, peer) => this.http.handle(req, peer)),
    }
  }

  #handleOidc(req: ExtHttpRequest, oidc: MockOidcProvider, signIn: LabIdp | null): ExtHttpReply {
    return signIn === null ? oidc.handle(req) : signIn.handle(hostOf(req), req)
  }

  /** Serve `clone` on its own `sockets` (owner-only) with empty capture planes until the scope or this host closes. */
  async openCloneScope(
    clone: VmCloneListener,
    sockets: Readonly<Record<keyof LabExternalEndpoints, string>>,
  ): Promise<LabExtCloneScope> {
    const budget = this.#seed.captureBudgetBytes
    const { nowMs } = this.#runtime
    const sensors = new LabPhysicalSensorJournal(budget, nowMs, processHostOrderClock())
    const smtp = MockSmtpInbox.create(budget, nowMs, sensors)
    const http = MockHttpSink.create(budget, nowMs, sensors)
    const oidc = this.oidc.clone(null)
    const signIn = this.#state.signIn?.forClone(oidc, mailInto(smtp)) ?? null
    const faults = noFaults()
    const observer: ListenerObserver = {
      changed: () => {}, // a clone has no state file
      fault: (service, err) => addFault(faults, service, err),
    }
    const listeners = new RunScope()
    listeners.defer(() => reportFaults(clone.containerId, faults))
    const scope: LabExtCloneScope = {
      clone,
      smtp,
      http,
      sensors,
      oidc: idpIssuanceLedgerPlane(oidc),
      close: () => {
        this.#cloneScopes.delete(scope)
        return listeners.dispose()
      },
    }
    this.#cloneScopes.add(scope)
    try {
      await listenDisposable(
        listeners,
        (req, res) =>
          this.#serveHttp('oidc', r => this.#handleOidc(r, oidc, signIn), http, observer, req, res),
        { socketPath: sockets.oidc },
      )
      await listenDisposable(
        listeners,
        (req, res) =>
          this.#serveHttp('http', (r, peer) => http.handle(r, peer), http, observer, req, res),
        { socketPath: sockets.http },
      )
      await listenDisposableStream(listeners, socket => this.#serveSmtp(smtp, observer, socket), {
        socketPath: sockets.smtp,
      })
      await Promise.all(Object.values(sockets).map(path => chmod(path, 0o600)))
    } catch (err) {
      await scope.close()
      throw err
    }
    return scope
  }

  /** Atomically writes the full state (`write tmp` -> `chmod 0600` -> `rename`). */
  async persist(): Promise<void> {
    const { kind, signIn } = this.#state
    if (kind === 'disowned') return
    const state: z.infer<typeof stateFileSchema> = {
      version: 1,
      issuer: this.#seed.issuer,
      tokenLifetimeSec: this.#seed.tokenLifetimeSec,
      captureBudgetBytes: this.#seed.captureBudgetBytes,
      oidc: this.oidc.snapshot(),
      smtp: this.smtp.snapshot(),
      http: this.http.snapshot(),
      ...(signIn === null ? {} : { signIn: signIn.snapshot() }),
    }
    const tmp = `${this.#runtime.statePath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`
    await writeFile(tmp, JSON.stringify(state), { mode: 0o600, flag: 'wx' })
    await chmod(tmp, 0o600)
    await rename(tmp, this.#runtime.statePath)
  }

  /** The operator capture budget every ring of this host is charged with (and one sensor frame's ceiling). */
  get captureBudgetBytes(): number {
    return this.#seed.captureBudgetBytes
  }

  /** Closes every listener, removes the sockets, reports the listeners' faults, and persists the final state. */
  async close(): Promise<void> {
    const isListening = this.#listeners.length > 0
    const closing = (listener: Listener): Promise<void> =>
      new Promise((resolve, reject) => {
        if (listener.kind === 'http') listener.server.closeAllConnections()
        else for (const socket of listener.sockets) socket.destroy()
        listener.server.close(err => (err === undefined ? resolve() : reject(err)))
      })
    const removeSockets = async (): Promise<void> => {
      const sockets = this.#socketPaths.splice(0)
      if (this.#state.kind !== 'disowned')
        await Promise.all(sockets.map(path => rm(path, { force: true })))
    }
    const closed = await giveAllBack([
      ...[...this.#cloneScopes].map(scope => () => scope.close()),
      ...this.#listeners.splice(0).map(listener => () => closing(listener)),
      removeSockets,
      async () => {
        if (isListening) reportFaults('the lab', this.#faults)
      },
      () => this.#rest({ kind: 'on_request' }),
      () => this.persist(),
    ])
    if (isErr(closed)) throw closed.error.error
  }

  #socketPath(service: keyof LabExternalEndpoints): string {
    const path = join(this.#runtime.socketDir, `${service}.sock`)
    const over = unixSocketPathOverflow(path)
    if (over) {
      throw new Error(
        `lab external host: socket path ${path} exceeds the ${over.maxBytes}-byte sun_path limit`,
      )
    }
    return path
  }

  async #bindHttp(
    service: 'oidc' | 'http',
    socketMode: number,
    handler: (req: ExtHttpRequest, peer: LabSensorPeer) => ExtHttpReply,
  ): Promise<LabExternalEndpoint> {
    const make = (): HttpServer => {
      const server = createHttpServer((req, res) =>
        this.#serveHttp(service, handler, this.http, this.#observer, req, res),
      )
      this.#listeners.push({ kind: 'http', server })
      return server
    }
    return this.#bind(service, socketMode, make)
  }

  async #bindSmtp(socketMode: number): Promise<LabExternalEndpoint> {
    const make = (): NetServer => {
      const sockets = new Set<Socket>()
      const server = createNetServer(socket => {
        sockets.add(socket)
        socket.on('close', () => sockets.delete(socket))
        this.#serveSmtp(this.smtp, this.#observer, socket)
      })
      this.#listeners.push({ kind: 'net', server, sockets })
      return server
    }
    return this.#bind('smtp', socketMode, make)
  }

  #serveSmtp(inbox: MockSmtpInbox, observer: ListenerObserver, socket: Socket): void {
    socket.on('error', err => observer.fault('smtp', err))
    const session = inbox.openSession('lab-mock-smtp', sensorPeerOf(socket))
    writePaced(socket, session.greeting())
    // Pipelined commands never grow the write queue past one chunk's replies (`writePaced` stops reading).
    socket.on('data', (chunk: Buffer) => {
      const result = session.feed(chunk)
      for (const reply of result.replies) writePaced(socket, reply)
      observer.changed()
      if (result.close) socket.end()
    })
  }

  async #bind(
    service: keyof LabExternalEndpoints,
    socketMode: number,
    make: () => NetServer | HttpServer,
  ): Promise<LabExternalEndpoint> {
    const socketPath = this.#socketPath(service)
    await rm(socketPath, { force: true })
    await listen(make(), { path: socketPath })
    this.#socketPaths.push(socketPath)
    await chmod(socketPath, socketMode)
    if (this.#runtime.loopback === 'disabled') return { socketPath, loopback: null }
    const loopbackServer = make()
    await listen(loopbackServer, { host: '127.0.0.1', port: 0 })
    const address = loopbackServer.address() as AddressInfo
    return { socketPath, loopback: { host: '127.0.0.1', port: address.port } }
  }

  #serveHttp(
    service: 'oidc' | 'http',
    handler: (req: ExtHttpRequest, peer: LabSensorPeer) => ExtHttpReply,
    /** Counts the `http` requests refused before `handler` sees them. */
    sink: MockHttpSink,
    observer: ListenerObserver,
    req: IncomingMessage,
    res: ServerResponse,
  ): void {
    const budget = this.#seed.captureBudgetBytes
    const refuse = (): void => {
      // No sign-in request is a webhook: one that is refused leaves the webhook sensor complete.
      if (service === 'http') sink.recordOversize()
      else observer.fault(service, new Error('a request over the capture budget was refused (413)'))
      res.writeHead(413, { 'content-type': 'application/json', connection: 'close' })
      res.end(JSON.stringify({ error: 'capture_budget_exceeded' }), () => req.socket.destroy())
    }
    req.on('error', err => observer.fault(service, err))
    if (Number(req.headers['content-length'] ?? 0) > budget) return refuse()
    const chunks: Buffer[] = []
    let bytes = 0
    let refused = false
    req.on('data', (chunk: Buffer) => {
      if (refused) return
      bytes += chunk.length
      if (bytes > budget) {
        refused = true
        chunks.length = 0
        refuse()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      if (refused) return
      const headers: Array<[string, string]> = []
      for (let i = 0; i + 1 < req.rawHeaders.length; i += 2)
        headers.push([req.rawHeaders[i] ?? '', req.rawHeaders[i + 1] ?? ''])
      let reply: ExtHttpReply
      try {
        const extReq = {
          method: req.method ?? 'GET',
          path: req.url ?? '/',
          headers,
          body: Buffer.concat(chunks),
        }
        reply = handler(extReq, sensorPeerOf(req.socket))
      } catch (err) {
        observer.fault(service, err)
        reply = {
          status: 500,
          headers: [['content-type', 'application/json']],
          body: JSON.stringify({ error: 'server_error' }),
        }
      }
      observer.changed()
      res.writeHead(reply.status, reply.headers.flat())
      res.end(reply.body)
    })
  }
}

const LOG = (line: string): void => console.info(`kovo-ext: ${line}`)

/** Puts the mail of the sign-in fake straight into `inbox`: the fake runs in this same process. */
const mailInto = (inbox: MockSmtpInbox) => (mail: OutgoingMail) => {
  if (inbox.deliver(mail) === null)
    LOG('a mail of the sign-in fake is too large for the mail catcher')
}

/** The request's Host header without its port. */
function hostOf(req: ExtHttpRequest): string {
  const raw = req.headers.find(([name]) => name.toLowerCase() === 'host')?.[1] ?? ''
  return URL.parse(`http://${raw}`)?.hostname ?? ''
}

function listen(
  server: NetServer | HttpServer,
  options: { path: string } | { host: string; port: number },
): Promise<void> {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(options, () => {
      server.off('error', reject)
      resolve()
    })
  })
}
