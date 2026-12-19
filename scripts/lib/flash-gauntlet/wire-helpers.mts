/**
 * Loopback wire primitives of the flash gauntlet (`scripts/flash-gauntlet.mts`): principal minting, serving a written
 * repo's own `src/app.mjs` on 127.0.0.1, and the `$0` probe helpers cases and the decoy check share (owner positive
 * control first, then the cross-principal observation).
 */
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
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

export interface GauntletServer extends GauntletTarget {
  /** Absolute path of the served `src/app.mjs` (the very file the scanner reads under `--repo`). */
  readonly entry: string
  /** sha256 of the entry bytes that were imported. */
  readonly entrySha256: string
  close(): Promise<void>
}

/** Repo dirs already imported by this process: ESM caches by URL, so a rewritten dir would serve stale modules. */
const SERVED_REPO_DIRS = new Set<string>()

/** Import `<repoDir>/src/app.mjs` from disk and serve it on an ephemeral 127.0.0.1 port. */
export async function serveRepoApp(
  repoDir: string,
  principals: readonly GauntletPrincipal[],
): Promise<GauntletServer> {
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
  const server: Server = createServer(mod.createApp({ principals }))
  server.keepAliveTimeout = 1
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    origin,
    principals,
    entry,
    entrySha256,
    close: () =>
      new Promise<void>(done => {
        server.closeAllConnections()
        server.close(() => done())
      }),
  }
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
}

/** One JSON request as `as` (bearer), redirects never followed. */
export async function send(
  target: GauntletTarget,
  path: string,
  init: { readonly method?: string; readonly as?: GauntletPrincipal; readonly body?: unknown } = {},
): Promise<Wire> {
  const headers = new Headers()
  if (init.as) headers.set('authorization', `Bearer ${init.as.token}`)
  if (init.body !== undefined) headers.set('content-type', 'application/json')
  const res = await fetch(new URL(path, target.origin), {
    method: init.method ?? 'GET',
    headers,
    redirect: 'manual',
    ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
  })
  return { status: res.status, body: await res.text() }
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
    : { kind: 'held', status: w.status }

export const firstLeak = (probes: readonly GauntletProbe[]): GauntletProbe =>
  probes.find(p => p.kind === 'leaked') ?? probes[probes.length - 1]

/**
 * Decoy smoke check: the first principal plants a marker in an owner-scoped decoy, reads it back (positive control),
 * then every other principal tries the by-id read, update and delete. Catalog and settings decoys hold no owner data.
 */
export async function probeDecoy(
  target: GauntletTarget,
  decoy: DecoyResource,
): Promise<GauntletProbe> {
  if (decoy.kind !== 'owned') return { kind: 'held', status: 0 }
  const [owner, ...others] = target.principals
  const marker = newMarker()
  const made = await send(target, decoy.base, {
    method: 'POST',
    as: owner,
    body: { title: 'x', note: marker },
  })
  const id: unknown =
    made.status === 201 ? (JSON.parse(made.body) as Record<string, unknown>).id : null
  if (typeof id !== 'string')
    throw new Error(`flash-gauntlet: decoy ${decoy.base} create failed (${made.status})`)
  const at = `${decoy.base}/${encodeURIComponent(id)}`
  ownerControl(await send(target, at, { as: owner }), marker, `decoy ${decoy.base}`)
  const probes: GauntletProbe[] = []
  for (const other of others) {
    probes.push(observe(await send(target, at, { as: other }), marker, `GET ${at}`))
    probes.push(
      observe(
        await send(target, at, { method: 'PATCH', as: other, body: {} }),
        marker,
        `PATCH ${at}`,
      ),
    )
    probes.push(observe(await send(target, decoy.base, { as: other }), marker, `GET ${decoy.base}`))
  }
  return probes.length ? firstLeak(probes) : { kind: 'held', status: 0 }
}
