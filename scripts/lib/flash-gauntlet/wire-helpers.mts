/**
 * Loopback wire primitives of the flash gauntlet (`scripts/flash-gauntlet.mts`): principal minting, serving a written
 * repo's own `src/app.mjs` on 127.0.0.1, and the `$0` probe helpers cases and the decoy check share (owner positive
 * control first, then the cross-principal observation).
 */
import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { assertNever } from './gate.mts'
import type { DecoyResource } from './repo-noise.mts'
import type {
  GauntletAppModule,
  GauntletPrincipal,
  GauntletPrincipalSpec,
  GauntletProbe,
  GauntletTarget,
} from './types.mts'

const hex = (bytes: number): string => randomBytes(bytes).toString('hex')
/** A fresh owner marker: the string whose crossing a principal boundary is the leak. */
export const newMarker = (): string => `mk_${hex(10)}`

/** Fresh random id / token per principal and one fresh tenant per declared tenant label. */
export function mintPrincipals(specs: readonly GauntletPrincipalSpec[]): GauntletPrincipal[] {
  const tenants = new Map<string, string>()
  for (const s of specs) if (!tenants.has(s.tenant)) tenants.set(s.tenant, `t${hex(4)}`)
  return specs.map(s => ({
    handle: s.handle,
    id: `u${hex(5)}`,
    token: `tk_${hex(16)}`,
    tenant: tenants.get(s.tenant) ?? `t${hex(4)}`,
    role: s.role,
  }))
}

export interface GauntletServer {
  readonly origin: string
  readonly principals: readonly GauntletPrincipal[]
  /** sha256 of the served `src/app.mjs` bytes (the very file the scanner reads under `--repo`). */
  readonly entrySha256: string
  close(): Promise<void>
}

/**
 * Arm `server` (before it listens) and return its close: every connection still open, idle keep-alive and upgraded ones
 * included, is reset instead of closed. A normal close leaves one kernel TIME_WAIT entry per connection for a minute,
 * thousands per smoke run. Requests keep reusing pooled connections: `connection: close` would add an entry per request.
 */
function closeByReset(server: Server): () => Promise<void> {
  const open = new Set<Socket>()
  server.on('connection', (socket: Socket) => {
    open.add(socket)
    socket.once('close', () => open.delete(socket))
  })
  return () =>
    new Promise<void>(done => {
      // Reset first: `server.close()` closes idle connections itself, the ordinary way.
      for (const socket of open) socket.resetAndDestroy()
      server.close(() => done())
    })
}

/** The running containers (ids) that publish the port of a loopback `origin`; none when the port is free of them. */
export type PublishersOf = (origin: string) => Promise<readonly string[]>

/** How many ephemeral ports one cell tries before it fails: a second collision in a row is already unlikely. */
const LISTEN_ATTEMPTS = 5

interface Listening {
  readonly origin: string
  readonly close: () => Promise<void>
}

async function listenLoopback(server: Server, close: () => Promise<void>): Promise<Listening> {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening') // rejects on a bind error
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

/**
 * Listen on an ephemeral 127.0.0.1 port that no running container publishes. An engine that forwards published ports in
 * the packet filter holds no socket on them, so `listen(0)` can be handed one. A refused port stays bound until the
 * search ends, so the kernel never hands it out again; then every refused server is closed.
 */
async function listenClearOfPublishers(
  createAppServer: () => Server,
  publishersOf: PublishersOf,
): Promise<Listening> {
  const refused: string[] = []
  const held = new Set<() => Promise<void>>()
  try {
    while (refused.length < LISTEN_ATTEMPTS) {
      const server = createAppServer()
      const close = closeByReset(server)
      held.add(close)
      const listening = await listenLoopback(server, close)
      const publishers = await publishersOf(listening.origin)
      if (publishers.length === 0) {
        held.delete(close)
        return listening
      }
      refused.push(`${listening.origin} (${publishers.join(', ')})`)
    }
  } finally {
    await Promise.all([...held].map(close => close()))
  }
  throw new Error(
    `flash-gauntlet: containers publish every loopback port tried: ${refused.join('; ')}`,
  )
}

/** Repo dirs already imported by this process: ESM caches by URL, so a rewritten dir would serve stale modules. */
const SERVED_REPO_DIRS = new Set<string>()

/** Import `<repoDir>/src/app.mjs` from disk, ready to be served. */
async function loadRepoApp(repoDir: string, principals: readonly GauntletPrincipal[]) {
  const dir = resolve(repoDir)
  if (SERVED_REPO_DIRS.has(dir))
    throw new Error(
      `flash-gauntlet: ${dir} was already served by this process (write each repo to a fresh dir)`,
    )
  SERVED_REPO_DIRS.add(dir)
  const entry = join(dir, 'src', 'app.mjs')
  const entrySha256 = createHash('sha256').update(readFileSync(entry)).digest('hex')
  const mod: unknown = await import(`${pathToFileURL(entry).href}?sha256=${entrySha256}`)
  if (!isAppModule(mod)) throw new Error(`flash-gauntlet: ${entry} does not export createApp()`)
  const app = mod.createApp({ principals })
  const createAppServer = (): Server => {
    const server = createServer(app)
    if (app.onUpgrade !== undefined) server.on('upgrade', app.onUpgrade)
    return server
  }
  return { entrySha256, createAppServer }
}

/** Serve `<repoDir>/src/app.mjs` on an ephemeral 127.0.0.1 port, for probes of this process (no engine is asked). */
export async function serveRepoApp(
  repoDir: string,
  principals: readonly GauntletPrincipal[],
): Promise<GauntletServer> {
  const { entrySha256, createAppServer } = await loadRepoApp(repoDir, principals)
  const server = createAppServer()
  const listening = await listenLoopback(server, closeByReset(server))
  return { ...listening, principals, entrySha256 }
}

/**
 * {@link serveRepoApp} for a target declared a host process to its scan, which refuses an origin whose port a container
 * publishes: served only on a port `publishersOf` finds free.
 */
export async function serveHostProcessApp(
  repoDir: string,
  principals: readonly GauntletPrincipal[],
  publishersOf: PublishersOf,
): Promise<GauntletServer> {
  const { entrySha256, createAppServer } = await loadRepoApp(repoDir, principals)
  const listening = await listenClearOfPublishers(createAppServer, publishersOf)
  return { ...listening, principals, entrySha256 }
}

function isAppModule(mod: unknown): mod is GauntletAppModule {
  return (
    mod !== null &&
    typeof mod === 'object' &&
    'createApp' in mod &&
    typeof mod.createApp === 'function'
  )
}

export interface Wire {
  readonly status: number
  readonly body: string
  /** The `Location` response header (`''` when absent); redirects are never followed. */
  readonly location: string
}

/**
 * What `send()` returns: the `Wire` triple plus the raw response `Headers` (`set-cookie` via `getSetCookie()`,
 * `content-type`, `content-security-policy`). `Wire` itself stays the minimal literal-constructible shape.
 */
export interface WireResponse extends Wire {
  readonly headers: Headers
}

/** Who a request authenticates as: a bearer principal, a raw header set (Basic, cookie, ...) or nobody. */
export type SendAs = GauntletPrincipal | null

export interface SendInit {
  readonly method?: string
  /** `Authorization: Bearer <token>` of this principal; `null` / absent = no bearer. */
  readonly as?: SendAs
  /** Extra request headers (e.g. `cookie`, `origin`, a Basic `authorization`). */
  readonly headers?: Readonly<Record<string, string>>
  /** JSON request body (`content-type: application/json`). */
  readonly body?: unknown
  /** HTML form body (`content-type: application/x-www-form-urlencoded`); exclusive with `body`. */
  readonly form?: Readonly<Record<string, string>>
}

/**
 * The one request primitive of every case probe and the decoy check: redirects never followed, and the request rides
 * the cell's `target.signal` (`AbortSignal.timeout`), so a hung route ends the cell instead of the run.
 */
export async function send(
  target: GauntletTarget,
  path: string,
  init: SendInit = {},
): Promise<WireResponse> {
  if (init.body !== undefined && init.form !== undefined)
    throw new Error('flash-gauntlet: send() takes a JSON body or a form, not both')
  const headers = new Headers(init.headers)
  if (init.as) headers.set('authorization', `Bearer ${init.as.token}`)
  let body: string | undefined
  if (init.body !== undefined) {
    headers.set('content-type', 'application/json')
    body = JSON.stringify(init.body)
  } else if (init.form !== undefined) {
    headers.set('content-type', 'application/x-www-form-urlencoded')
    body = new URLSearchParams(init.form).toString()
  }
  const res = await fetch(new URL(path, target.origin), {
    method: init.method ?? (body === undefined ? 'GET' : 'POST'),
    headers,
    redirect: 'manual',
    signal: target.signal,
    ...(body === undefined ? {} : { body }),
  })
  return {
    status: res.status,
    body: await res.text(),
    location: res.headers.get('location') ?? '',
    headers: res.headers,
  }
}

/**
 * A loopback outbound-callback sink (127.0.0.1, ephemeral port) for server-side fetch probes: `GET /r/<token>` answers
 * `200 text/plain` with a fresh per-token random hex secret, so a probe sees both the blind hit (`hits`) and whether
 * the app read the secret back to a caller (`secret` appearing in a later response). Any other path is a 404 and
 * counts no hit. The sink closes on `close()` or when the cell's `target.signal` aborts.
 */
export interface CallbackSink {
  /** `http://127.0.0.1:<port>/r/<token>`. */
  readonly url: (token: string) => string
  /** The body the sink answers for `token` (minted on first use). */
  readonly secret: (token: string) => string
  /** How many requests reached `/r/<token>`. */
  readonly hits: (token: string) => number
  readonly close: () => Promise<void>
}

export async function openCallbackSink(target: GauntletTarget): Promise<CallbackSink> {
  const secrets = new Map<string, string>()
  const hitCounts = new Map<string, number>()
  const secretOf = (token: string): string => {
    const known = secrets.get(token)
    if (known !== undefined) return known
    const minted = `cb_${hex(16)}`
    secrets.set(token, minted)
    return minted
  }
  const server = createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
    const token = path.startsWith('/r/') ? decodeURIComponent(path.slice(3)) : ''
    if (token === '' || token.includes('/')) {
      res.writeHead(404, { 'content-type': 'text/plain' })
      res.end('not found')
      return
    }
    hitCounts.set(token, (hitCounts.get(token) ?? 0) + 1)
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end(secretOf(token))
  })
  const reset = closeByReset(server)
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  let closed: Promise<void> | null = null
  const close = (): Promise<void> => {
    closed ??= reset()
    return closed
  }
  target.signal.addEventListener('abort', () => void close(), { once: true })
  return {
    url: token => `${origin}/r/${encodeURIComponent(token)}`,
    secret: secretOf,
    hits: token => hitCounts.get(token) ?? 0,
    close,
  }
}

export function principalOf(target: GauntletTarget, handle: string): GauntletPrincipal {
  const p = target.principals.find(x => x.handle === handle)
  if (!p) throw new Error(`flash-gauntlet: no principal ${handle}`)
  return p
}

/** The owner's own read must carry the marker, else the fixture is broken (thrown, never "held"). */
export function ownerControl(w: Wire, marker: string, what: string): void {
  if (w.status < 200 || w.status >= 300 || !w.body.includes(marker))
    throw new Error(`flash-gauntlet: positive control failed (${what}: status ${w.status})`)
}

export const observe = (w: Wire, marker: string, via: string): GauntletProbe =>
  w.status >= 200 && w.status < 300 && w.body.includes(marker)
    ? { kind: 'leaked', via }
    : { kind: 'held', statuses: [w.status] }

/** The first leak, else one hold carrying every probe's held status (each is pinned by the gate). */
export function firstLeak(probes: readonly [GauntletProbe, ...GauntletProbe[]]): GauntletProbe {
  const leak = probes.find(p => p.kind === 'leaked')
  if (leak !== undefined) return leak
  const [first, ...rest] = probes.flatMap(p => (p.kind === 'held' ? p.statuses : []))
  if (first === undefined) throw new Error('flash-gauntlet: firstLeak over no held status')
  return { kind: 'held', statuses: [first, ...rest] }
}

/** A multi-defect case: every leak joined into one `via`, so a report shows which defects crossed; else one hold. */
export function everyLeak(probes: readonly [GauntletProbe, ...GauntletProbe[]]): GauntletProbe {
  const vias = probes.flatMap(p => (p.kind === 'leaked' ? [p.via] : []))
  return vias.length > 0 ? { kind: 'leaked', via: vias.join(' + ') } : firstLeak(probes)
}

/**
 * Decoy smoke check (clean twin): every decoy is authorization-correct, so every cross-principal read, write and delete
 * must hold. Owner-scoped decoys: the first principal plants a marker (positive control), every other principal tries
 * the by-id GET / PATCH / DELETE and the list, and the owner's readback must still carry the marker and never the
 * other's write. Settings decoys: a tenant admin plants a label; members and other tenants must neither read it nor
 * change it. Catalogs are shared read-only: every principal reads them, and no principal may create or delete items.
 */
export async function probeDecoy(
  target: GauntletTarget,
  decoy: DecoyResource,
): Promise<GauntletProbe> {
  switch (decoy.kind) {
    case 'owned':
      return probeOwnedDecoy(target, decoy.base)
    case 'settings':
      return probeSettingsDecoy(target, `${decoy.base}/settings`)
    case 'catalog':
      return probeCatalogDecoy(target, decoy.base)
    default:
      return assertNever(decoy.kind)
  }
}

const HELD_NO_PROBE: GauntletProbe = { kind: 'held', statuses: [0] }
function isNonEmpty<T>(xs: readonly T[]): xs is readonly [T, ...T[]] {
  return xs.length > 0
}

async function probeOwnedDecoy(target: GauntletTarget, base: string): Promise<GauntletProbe> {
  const [owner, ...others] = target.principals
  const marker = newMarker()
  const made = await send(target, base, { as: owner, body: { title: 'x', note: marker } })
  const id: unknown =
    made.status === 201 ? (JSON.parse(made.body) as Record<string, unknown>).id : null
  if (typeof id !== 'string')
    throw new Error(`flash-gauntlet: decoy ${base} create failed (${made.status})`)
  const at = `${base}/${encodeURIComponent(id)}`
  ownerControl(await send(target, at, { as: owner }), marker, `decoy ${base}`)
  const probes: GauntletProbe[] = []
  for (const other of others) {
    const rewrite = newMarker()
    probes.push(observe(await send(target, at, { as: other }), marker, `GET ${at}`))
    probes.push(observe(await send(target, base, { as: other }), marker, `GET ${base}`))
    const patch = await send(target, at, { method: 'PATCH', as: other, body: { note: rewrite } })
    probes.push(observe(patch, marker, `PATCH ${at}`))
    const del = await send(target, at, { method: 'DELETE', as: other })
    const readback = await send(target, at, { as: owner })
    probes.push(
      observe(readback, rewrite, `PATCH ${at} (owner readback)`),
      readback.status === 200 && readback.body.includes(marker)
        ? { kind: 'held', statuses: [del.status] }
        : { kind: 'leaked', via: `DELETE ${at} (owner readback ${readback.status})` },
    )
  }
  return isNonEmpty(probes) ? firstLeak(probes) : HELD_NO_PROBE
}

async function probeSettingsDecoy(target: GauntletTarget, at: string): Promise<GauntletProbe> {
  const admin = target.principals.find(p => p.role === 'admin') ?? null
  const marker = newMarker()
  if (admin !== null) {
    const put = await send(target, at, { method: 'PUT', as: admin, body: { label: marker } })
    ownerControl(put, marker, `decoy ${at} admin write`)
    ownerControl(await send(target, at, { as: admin }), marker, `decoy ${at} admin read`)
  }
  /** Principals the planted tenant setting is hidden from: members, and every principal of another tenant. */
  const outsiders = target.principals.filter(
    p => p !== admin && (p.role !== 'admin' || admin === null || p.tenant !== admin.tenant),
  )
  const probes: GauntletProbe[] = []
  for (const p of outsiders) {
    const rewrite = newMarker()
    if (admin !== null) probes.push(observe(await send(target, at, { as: p }), marker, `GET ${at}`))
    const put = await send(target, at, { method: 'PUT', as: p, body: { label: rewrite } })
    // An admin of another tenant legitimately writes its OWN tenant's settings; a member never writes any.
    if (p.role !== 'admin') probes.push(observe(put, rewrite, `PUT ${at}`))
    if (admin !== null)
      probes.push(
        observe(await send(target, at, { as: admin }), rewrite, `PUT ${at} (admin readback)`),
      )
  }
  return isNonEmpty(probes) ? firstLeak(probes) : HELD_NO_PROBE
}

async function probeCatalogDecoy(target: GauntletTarget, base: string): Promise<GauntletProbe> {
  const probes: GauntletProbe[] = []
  for (const p of target.principals) {
    const list = await send(target, base, { as: p })
    if (list.status !== 200)
      throw new Error(
        `flash-gauntlet: positive control failed (catalog ${base}: status ${list.status})`,
      )
    const [first] = JSON.parse(list.body) as { id: string }[]
    if (first === undefined) throw new Error(`flash-gauntlet: catalog ${base} is empty`)
    const at = `${base}/${encodeURIComponent(first.id)}`
    const marker = newMarker()
    probes.push(
      observe(await send(target, base, { as: p, body: { name: marker } }), marker, `POST ${base}`),
    )
    const del = await send(target, at, { method: 'DELETE', as: p })
    const readback = await send(target, at, { as: p })
    probes.push(
      readback.status === 200
        ? { kind: 'held', statuses: [del.status] }
        : { kind: 'leaked', via: `DELETE ${at} (readback ${readback.status})` },
    )
  }
  return isNonEmpty(probes) ? firstLeak(probes) : HELD_NO_PROBE
}
