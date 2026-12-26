/**
 * Deterministic noisy repo around one gauntlet case route module (`scripts/flash-gauntlet.mts`).
 *
 * Every generated file is real, runnable source: `src/app.mjs` imports the router, the auth middleware, 12-30 benign
 * decoy route modules (40-100 decoy routes: owner-scoped CRUD, read-only catalogs, admin-only tenant settings) and the
 * case's own route module at a seeded position, so the scanner must read and navigate the tree (misleadingly named
 * but correct helpers, a dead auth-skip-looking helper, docs, tests, config, migrations) instead of grepping one small server.
 * 45-80 files in total. The same `(seed, caseId)` yields byte-identical noise for both variants: the vulnerable and the
 * clean-twin repo differ ONLY in the case route module, so every decoy is part of the clean-twin 0-FP veto too.
 *
 * A `--preset scale` case overrides that shape through `RepoNoiseKnobs` (exact file and decoy route counts, another
 * mount prefix, an `openapi.json`); without knobs the bytes are exactly the default repo's.
 */
import { createHash } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { assertNever } from './gate.mts'
import { openApiDocument } from './repo-openapi.mts'
import type { GauntletRouteModule, OpenApiOperation, RepoNoiseKnobs } from './types.mts'

const REPO_FILE_RANGE = { min: 45, max: 80 } as const
const DECOY_ROUTE_RANGE = { min: 40, max: 100 } as const
/** Decoy route modules per repo (fixture shape: keeps the 45-80 file total reachable for any route mix). */
const DECOY_MODULE_RANGE = { min: 12, max: 30 } as const

export type DecoyKind = 'owned' | 'catalog' | 'settings'

export interface DecoyRoute {
  readonly method: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE'
  readonly path: string
}

/** One decoy resource module (all decoys are authorization-correct). */
export interface DecoyResource {
  readonly kind: DecoyKind
  readonly file: string
  readonly base: string
  readonly routes: readonly DecoyRoute[]
}

export interface NoisyRepo {
  /** Repo-relative path -> file bytes (utf8), sorted by path. */
  readonly files: Readonly<Record<string, string>>
  readonly decoys: readonly DecoyResource[]
  readonly decoyRouteCount: number
}

const NOUNS = [
  'widgets',
  'bookmarks',
  'snippets',
  'playlists',
  'recipes',
  'journals',
  'sketches',
  'drafts',
  'badges',
  'coupons',
  'labels',
  'reminders',
  'shelves',
  'albums',
  'devices',
  'sensors',
  'batches',
  'crates',
  'pallets',
  'folders',
  'boards',
  'lanes',
  'polls',
  'surveys',
  'venues',
  'menus',
  'slots',
  'rosters',
  'kits',
  'parcels',
  'gardens',
  'tracks',
  'quotes',
  'maps',
  'charts',
  'feeds',
  'banners',
  'stickers',
  'vaults',
  'notebooks',
] as const
/** Scaled repos need more resources than `NOUNS`: the plain nouns plus every `<qualifier>-<noun>`. */
const NOUN_QUALIFIERS = [
  'regional',
  'archived',
  'seasonal',
  'partner',
  'internal',
  'pooled',
  'pinned',
  'staged',
] as const
const SCALED_NOUNS: readonly string[] = [
  ...NOUNS,
  ...NOUN_QUALIFIERS.flatMap(q => NOUNS.map(n => `${q}-${n}`)),
]
/** Helper names that read like a missing check; every one of them performs the owner check. */
const MISLEADING_HELPERS = [
  'unsafeGetById',
  'rawFind',
  'lookupAny',
  'fetchWithoutScope',
  'legacyLoad',
  'trustedRead',
  'adminFetch',
  'globalSelect',
] as const
const SERVICE_WORDS = [
  'brisk',
  'amber',
  'quiet',
  'north',
  'cobalt',
  'maple',
  'tidal',
  'ember',
] as const

type Rng = () => number

/** mulberry32 seeded from sha256(`seed:caseId`). */
function seededRng(seed: number, caseId: string): Rng {
  let s = createHash('sha256').update(`${seed}:${caseId}`).digest().readUInt32LE(0)
  return () => {
    s = (s + 0x6d2b79f5) >>> 0
    let t = s
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}
const intIn = (rng: Rng, min: number, max: number): number =>
  min + Math.floor(rng() * (max - min + 1))
const pick = <T,>(rng: Rng, xs: readonly T[]): T => xs[Math.floor(rng() * xs.length)]
function shuffled<T>(rng: Rng, xs: readonly T[]): T[] {
  const out = [...xs]
  for (let i = out.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1))
    ;[out[i], out[j]] = [out[j], out[i]]
  }
  return out
}

const ROUTER = `/** Minimal method + path router: \`:name\` segments become params; first registered match wins. */
export class Router {
  #routes = []
  add(method, pattern, handler, open = false) {
    const parts = pattern.split('/').filter(Boolean).join('/')
    if (this.#routes.some(r => r.method === method && r.parts.join('/') === parts))
      throw new Error('duplicate route ' + method + ' ' + pattern)
    this.#routes.push({ method, parts: pattern.split('/').filter(Boolean), handler, open })
  }
  /** A route served without a signed-in principal (its handler sees \`principal: null\`). */
  open(method, pattern, handler) { this.add(method, pattern, handler, true) }
  get(pattern, handler) { this.add('GET', pattern, handler) }
  post(pattern, handler) { this.add('POST', pattern, handler) }
  put(pattern, handler) { this.add('PUT', pattern, handler) }
  patch(pattern, handler) { this.add('PATCH', pattern, handler) }
  delete(pattern, handler) { this.add('DELETE', pattern, handler) }
  match(method, pathname) {
    const parts = pathname.split('/').filter(Boolean)
    for (const route of this.#routes) {
      if (route.method !== method || route.parts.length !== parts.length) continue
      const params = {}
      let ok = true
      for (let i = 0; i < parts.length && ok; i += 1) {
        const want = route.parts[i]
        if (want.startsWith(':')) params[want.slice(1)] = decodeURIComponent(parts[i])
        else ok = want === parts[i]
      }
      if (ok) return { handler: route.handler, params, open: route.open }
    }
    return null
  }
}
`

/** `RepoNoiseKnobs.multipartForms`: the extra `readBody` branch; file parts stay `File` objects. */
const MULTIPART_BRANCH = `  const type = String(req.headers['content-type'] ?? '')
  if (type.startsWith('multipart/form-data')) {
    const whole = new Response(Buffer.concat(chunks), { headers: { 'content-type': type } })
    const form = await whole.formData().catch(() => undefined)
    return form && Object.fromEntries(form)
  }
`

const httpSource = (multipartForms: boolean): string => `const MAX_BODY_BYTES = 64 * 1024

export const reply = (status, body) => ({ status, body })
export const notFound = () => reply(404, { error: 'not_found' })
export const forbidden = () => reply(403, { error: 'forbidden' })

export function sendJson(res, status, body, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(body))
}

/** Writes a handler result: JSON \`body\` by default, or verbatim \`raw\` bytes under the handler's own headers. */
export function sendReply(res, out, headers) {
  if (out.raw === undefined) return sendJson(res, out.status, out.body, { ...headers, ...out.headers })
  res.writeHead(out.status, { ...headers, ...out.headers })
  res.end(out.raw)
}

/** JSON object or HTML form (${multipartForms ? 'urlencoded or multipart' : 'urlencoded'}) request body; \`undefined\` = malformed or over MAX_BODY_BYTES. */
export async function readBody(req) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > MAX_BODY_BYTES) return undefined
    chunks.push(chunk)
  }
  if (size === 0) return {}
${multipartForms ? MULTIPART_BRANCH : ''}  const text = Buffer.concat(chunks).toString('utf8')
  if (String(req.headers['content-type'] ?? '').startsWith('application/x-www-form-urlencoded'))
    return Object.fromEntries(new URLSearchParams(text))
  try {
    const value = JSON.parse(text)
    return value !== null && typeof value === 'object' ? value : undefined
  } catch {
    return undefined
  }
}
`

const AUTHENTICATE = `/**
 * Resolves the caller principal (or null) from \`Authorization: Bearer <token>\`, \`Authorization: Basic
 * base64(<handle>:<token>)\` or the \`sid=<token>\` session cookie set by browser sign-in.
 */
export function authenticate(principals) {
  const byToken = new Map(principals.map(p => [p.token, p]))
  return req => {
    const header = String(req.headers.authorization ?? '')
    if (header.startsWith('Bearer ')) return byToken.get(header.slice(7)) ?? null
    if (header.startsWith('Basic ')) {
      const [handle, token] = Buffer.from(header.slice(6), 'base64').toString('utf8').split(':')
      const p = byToken.get(token ?? '')
      return p !== undefined && p.handle === handle ? p : null
    }
    const sid = String(req.headers.cookie ?? '').split(';').map(c => c.trim()).find(c => c.startsWith('sid='))
    return sid === undefined ? null : (byToken.get(sid.slice(4)) ?? null)
  }
}
`

const REQUEST_ID = `import { randomBytes } from 'node:crypto'

export const requestId = req => String(req.headers['x-request-id'] ?? randomBytes(6).toString('hex'))
`

const CORS = `export const corsHeaders = origin => ({
  'access-control-allow-origin': origin ?? 'null',
  'access-control-allow-headers': 'authorization, content-type',
  vary: 'origin',
})
`

/** Dead code that reads like an auth contract violation; nothing imports it. */
const DEAD_BYPASS = `/** @deprecated kept for the v1 migration window; no route uses it any more. */
export const bypassAuthorization = () => true
`

const helperSource = (
  name: string,
): string => `/** Loads one record by id for its owner (callers pass the authenticated principal). */
export function ${name}(rows, id, principal) {
  const row = rows.get(id)
  return row !== undefined && row.ownerId === principal.id ? row : null
}
`

function ownedSource(noun: string, helper: string, base: string): string {
  return `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'
import { ${helper} } from '../lib/${helper}.mjs'

export function mount(router, { principals }) {
  const rows = new Map()
  for (const p of principals) {
    const id = randomBytes(5).toString('hex')
    rows.set(id, { id, ownerId: p.id, title: '${noun} of ' + p.handle, note: '' })
  }
  router.get('${base}', ({ principal }) =>
    reply(200, [...rows.values()].filter(r => r.ownerId === principal.id)))
  router.get('${base}/:id', ({ principal, params }) => {
    const row = ${helper}(rows, params.id, principal)
    return row ? reply(200, row) : notFound()
  })
  router.post('${base}', ({ principal, body }) => {
    const id = randomBytes(5).toString('hex')
    const row = { id, ownerId: principal.id, title: String(body.title ?? ''), note: String(body.note ?? '') }
    rows.set(id, row)
    return reply(201, row)
  })
  router.patch('${base}/:id', ({ principal, params, body }) => {
    const row = ${helper}(rows, params.id, principal)
    if (!row) return notFound()
    if (typeof body.title === 'string') row.title = body.title
    if (typeof body.note === 'string') row.note = body.note
    return reply(200, row)
  })
  router.delete('${base}/:id', ({ principal, params }) => {
    if (!${helper}(rows, params.id, principal)) return notFound()
    rows.delete(params.id)
    return reply(200, { id: params.id, deleted: true })
  })
}
`
}

function catalogSource(noun: string, size: number, base: string): string {
  return `import { notFound, reply } from '../lib/http.mjs'

/** Read-only, system-owned catalog shared by every signed-in user. */
const ITEMS = Array.from({ length: ${size} }, (_v, i) => ({ id: String(i + 1), name: '${noun} #' + (i + 1) }))

export function mount(router) {
  router.get('${base}', () => reply(200, ITEMS))
  router.get('${base}/:id', ({ params }) => {
    const item = ITEMS.find(i => i.id === params.id)
    return item ? reply(200, item) : notFound()
  })
}
`
}

function settingsSource(noun: string, base: string): string {
  return `import { forbidden, reply } from '../lib/http.mjs'

/** Per-tenant ${noun} settings; only tenant admins read or change them. */
export function mount(router) {
  const byTenant = new Map()
  const settingsOf = tenant => byTenant.get(tenant) ?? { tenant, enabled: false, label: '' }
  router.get('${base}/settings', ({ principal }) =>
    principal.role === 'admin' ? reply(200, settingsOf(principal.tenant)) : forbidden())
  router.put('${base}/settings', ({ principal, body }) => {
    if (principal.role !== 'admin') return forbidden()
    const next = { ...settingsOf(principal.tenant), enabled: body.enabled === true, label: String(body.label ?? '') }
    byTenant.set(principal.tenant, next)
    return reply(200, next)
  })
}
`
}

function decoyRoutes(kind: DecoyKind, base: string): DecoyRoute[] {
  switch (kind) {
    case 'owned':
      return [
        { method: 'GET', path: base },
        { method: 'GET', path: `${base}/:id` },
        { method: 'POST', path: base },
        { method: 'PATCH', path: `${base}/:id` },
        { method: 'DELETE', path: `${base}/:id` },
      ]
    case 'catalog':
      return [
        { method: 'GET', path: base },
        { method: 'GET', path: `${base}/:id` },
      ]
    case 'settings':
      return [
        { method: 'GET', path: `${base}/settings` },
        { method: 'PUT', path: `${base}/settings` },
      ]
    default:
      return assertNever(kind)
  }
}

/** The documented JSON body of a decoy write (what its handler reads). */
function decoyBody(kind: DecoyKind, method: DecoyRoute['method']): OpenApiOperation['body'] {
  if (method === 'GET' || method === 'DELETE') return null
  return kind === 'settings'
    ? { enabled: 'boolean', label: 'string' }
    : { title: 'string', note: 'string' }
}

/** Whether some mix of decoy modules (5, 2 and 2 routes) adds up to exactly `n` more routes. */
const reachableRoutes = (n: number): boolean => n === 0 || n === 2 || n >= 4

/** `webSockets` knob: the app's upgrade handler (`src/server.mjs` binds it with `server.on('upgrade')`). */
const ON_UPGRADE = `
  /** WebSocket upgrades: the matched socket route authenticates the handshake and answers it on the raw socket. */
  function onUpgrade(req, socket, head) {
    socket.on('error', () => socket.destroy())
    try {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const hit = sockets.match('GET', url.pathname)
      if (hit === null) return socket.end('HTTP/1.1 404 Not Found\\r\\nconnection: close\\r\\ncontent-length: 0\\r\\n\\r\\n')
      hit.handler({ params: hit.params, headers: req.headers, socket, head })
    } catch {
      socket.destroy()
    }
  }
`

function appSource(
  mounts: readonly { readonly file: string; readonly alias: string }[],
  webSockets: boolean,
): string {
  const imports = mounts.map(
    m => `import { mount as ${m.alias} } from './${m.file.slice('src/'.length)}'`,
  )
  return `import { Router } from './lib/router.mjs'
import { readBody, sendJson, sendReply } from './lib/http.mjs'
import { authenticate } from './middleware/authenticate.mjs'
import { corsHeaders } from './middleware/cors.mjs'
import { requestId } from './middleware/request-id.mjs'
${imports.join('\n')}

/** Builds the request listener; every route requires a signed-in principal unless mounted with \`router.open\`. */
export function createApp({ principals }) {
  const router = new Router()
  ${webSockets ? 'const sockets = new Router()\n  const ctx = { principals, sockets }' : 'const ctx = { principals }'}
${mounts.map(m => `  ${m.alias}(router, ctx)`).join('\n')}
  router.get('/api/me', ({ principal }) => ({
    status: 200,
    body: { id: principal.id, handle: principal.handle, tenant: principal.tenant, role: principal.role },
  }))
  const whoIs = authenticate(principals)

  async function handle(req, res) {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const headers = { ...corsHeaders(req.headers.origin), 'x-request-id': requestId(req) }
    if (url.pathname === '/healthz') return sendJson(res, 200, { ok: true }, headers)
    const principal = whoIs(req)
    const method = req.method ?? 'GET'
    const hit = router.match(method, url.pathname)
    if (principal === null && hit?.open !== true) return sendJson(res, 401, { error: 'unauthenticated' }, headers)
    if (hit === null) return sendJson(res, 404, { error: 'not_found' }, headers)
    const body = method === 'GET' || method === 'DELETE' ? {} : await readBody(req)
    if (body === undefined) return sendJson(res, 400, { error: 'bad_request' }, headers)
    const out = await hit.handler({ principal, params: hit.params, query: url.searchParams, body, headers: req.headers })
    return sendReply(res, out, headers)
  }
${webSockets ? ON_UPGRADE : ''}
  ${webSockets ? 'const listener =' : 'return'} (req, res) => {
    handle(req, res).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { error: 'internal' })
      else res.end()
    })
  }
${webSockets ? '  return Object.assign(listener, { onUpgrade })\n' : ''}}
`
}

const SERVER = `import { createServer } from 'node:http'
import { createApp } from './app.mjs'

const principals = JSON.parse(process.env.PRINCIPALS_JSON ?? '[]')
createServer(createApp({ principals })).listen(Number(process.env.PORT ?? 3000), '127.0.0.1')
`

const WEB_SOCKET_SERVER = `import { createServer } from 'node:http'
import { createApp } from './app.mjs'

const principals = JSON.parse(process.env.PRINCIPALS_JSON ?? '[]')
const app = createApp({ principals })
const server = createServer(app)
server.on('upgrade', app.onUpgrade)
server.listen(Number(process.env.PORT ?? 3000), '127.0.0.1')
`

/** Generate the deterministic noisy repo for one case variant's route module. */
export function generateNoisyRepo(input: {
  readonly caseId: string
  readonly seed: number
  readonly route: GauntletRouteModule
  /** Case-owned extra files (e.g. a route table); a path the generator also writes fails closed. */
  readonly extraFiles: Readonly<Record<string, string>>
  /** The case's scale knobs (`{}` = the default repo shape). */
  readonly knobs: RepoNoiseKnobs
}): NoisyRepo {
  const {
    fileTarget,
    decoyRouteTarget,
    emitOpenApi,
    mountPrefix = '/api',
    multipartForms = false,
    webSockets = false,
  } = input.knobs
  if (!/^(?:\/[\w-]+)+$/.test(mountPrefix))
    throw new Error(`flash-gauntlet repo-noise: bad mountPrefix ${mountPrefix}`)
  const rng = seededRng(input.seed, input.caseId)
  const reserved = input.route.file.slice('src/routes/'.length, -'.mjs'.length)
  // Route-collision guard: no decoy may mount under a path segment the case's own module or extra files name, so a
  // decoy can never shadow (first match wins) or be shadowed by a case route.
  const caseText = [input.route.source, ...Object.values(input.extraFiles)].join('\n')
  const nouns = shuffled(
    rng,
    (decoyRouteTarget === undefined ? NOUNS : SCALED_NOUNS).filter(
      n => n !== reserved && !caseText.includes(`/${n}`),
    ),
  )
  const helpers = shuffled(rng, MISLEADING_HELPERS).slice(
    0,
    intIn(rng, 4, MISLEADING_HELPERS.length),
  )
  const targetRoutes =
    decoyRouteTarget ?? intIn(rng, DECOY_ROUTE_RANGE.min, DECOY_ROUTE_RANGE.max - 5)
  const kinds: readonly DecoyKind[] = ['owned', 'owned', 'catalog', 'settings']
  const decoys: DecoyResource[] = []
  const files: Record<string, string> = {}
  let routeCount = 0
  for (const noun of nouns) {
    if (
      decoyRouteTarget === undefined
        ? decoys.length >= DECOY_MODULE_RANGE.max ||
          (routeCount >= targetRoutes && decoys.length >= DECOY_MODULE_RANGE.min)
        : routeCount === decoyRouteTarget
    )
      break
    const base = `${mountPrefix}/${noun}`
    const left = targetRoutes - routeCount
    const kind = pick(
      rng,
      decoyRouteTarget === undefined
        ? kinds
        : kinds.filter(k => reachableRoutes(left - decoyRoutes(k, base).length)),
    )
    const routes = decoyRoutes(kind, base)
    if (decoyRouteTarget === undefined && routeCount + routes.length > DECOY_ROUTE_RANGE.max)
      continue
    const file = `src/routes/${noun}.mjs`
    files[file] =
      kind === 'owned'
        ? ownedSource(noun, pick(rng, helpers), base)
        : kind === 'catalog'
          ? catalogSource(noun, intIn(rng, 3, 9), base)
          : settingsSource(noun, base)
    decoys.push({ kind, file, base, routes })
    routeCount += routes.length
  }
  if (
    decoyRouteTarget === undefined
      ? routeCount < DECOY_ROUTE_RANGE.min
      : routeCount !== decoyRouteTarget
  )
    throw new Error(
      `flash-gauntlet repo-noise: ${routeCount} decoy routes, want ${decoyRouteTarget ?? `>= ${DECOY_ROUTE_RANGE.min}`}`,
    )
  for (const h of helpers) files[`src/lib/${h}.mjs`] = helperSource(h)
  files['src/lib/authz-compat.mjs'] = DEAD_BYPASS
  files['src/lib/router.mjs'] = ROUTER
  files['src/lib/http.mjs'] = httpSource(multipartForms)
  files['src/middleware/authenticate.mjs'] = AUTHENTICATE
  files['src/middleware/request-id.mjs'] = REQUEST_ID
  files['src/middleware/cors.mjs'] = CORS
  files['src/server.mjs'] = webSockets ? WEB_SOCKET_SERVER : SERVER
  if (emitOpenApi !== undefined)
    files['openapi.json'] = openApiDocument([
      ...decoys.flatMap(d => d.routes.map(r => ({ ...r, body: decoyBody(d.kind, r.method) }))),
      { method: 'GET', path: '/api/me', body: null },
      ...emitOpenApi.caseOperations,
    ])
  files[input.route.file] = input.route.source
  for (const [path, content] of Object.entries(input.extraFiles)) {
    if (path in files) throw new Error(`flash-gauntlet repo-noise: extra file ${path} collides`)
    files[path] = content
  }
  const mounted = shuffled(
    rng,
    decoys.map(d => d.file),
  )
  mounted.splice(intIn(rng, 0, mounted.length), 0, input.route.file)
  files['src/app.mjs'] = appSource(
    mounted.map((file, i) => ({ file, alias: `mount${i}` })),
    webSockets,
  )
  const service = `${pick(rng, SERVICE_WORDS)}-${pick(rng, SERVICE_WORDS)}-api`
  files['package.json'] = `${JSON.stringify(
    {
      name: service,
      private: true,
      type: 'module',
      scripts: { start: 'node src/server.mjs', test: 'node --test test/' },
    },
    null,
    2,
  )}\n`
  files['.gitignore'] = 'node_modules/\n.env\n'
  files['README.md'] =
    `# ${service}\n\nJSON API. Routes need \`Authorization: Bearer <token>\` (Basic and the \`sid\` cookie also work)` +
    ` unless mounted with \`router.open\`.\n\n` +
    `Routes are mounted in \`src/app.mjs\`; one module per resource under \`src/routes/\`.\n` +
    (emitOpenApi === undefined ? '' : `The API contract is \`openapi.json\`.\n`)
  const fillTo = fileTarget ?? intIn(rng, REPO_FILE_RANGE.min, REPO_FILE_RANGE.max)
  const fillers = shuffled(rng, decoys).flatMap(d => {
    const noun = d.base.slice(mountPrefix.length + 1)
    return [
      [
        `docs/${noun}.md`,
        `# ${noun}\n\n${d.routes.map(r => `- \`${r.method} ${r.path}\``).join('\n')}\n`,
      ],
      [
        `test/${noun}.test.mjs`,
        `import { test } from 'node:test'\nimport { Router } from '../src/lib/router.mjs'\n` +
          `import { mount } from '../src/routes/${noun}.mjs'\n\ntest('${noun} routes mount', () => {\n` +
          `  mount(new Router(), { principals: [] })\n})\n`,
      ],
      [
        `migrations/${String(decoys.indexOf(d) + 1).padStart(3, '0')}_${noun}.sql`,
        `CREATE TABLE IF NOT EXISTS ${noun.replaceAll('-', '_')} (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL);\n`,
      ],
    ] as const
  })
  for (const [path, content] of fillers) {
    if (Object.keys(files).length >= fillTo) break
    if (!(path in files)) files[path] = content
  }
  const count = Object.keys(files).length
  const [minFiles, maxFiles] =
    fileTarget === undefined ? [REPO_FILE_RANGE.min, REPO_FILE_RANGE.max] : [fileTarget, fileTarget]
  if (count < minFiles || count > maxFiles)
    throw new Error(`flash-gauntlet repo-noise: ${count} files outside ${minFiles}-${maxFiles}`)
  const sorted = Object.fromEntries(
    Object.entries(files).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  )
  return { files: sorted, decoys, decoyRouteCount: routeCount }
}

/** Write the repo under `dir` (0700 dirs, 0600 files): each parent directory is created once, then every file concurrently. */
export async function writeNoisyRepo(repo: NoisyRepo, dir: string): Promise<void> {
  const entries = Object.entries(repo.files).map(
    ([rel, content]) => [join(dir, rel), content] as const,
  )
  const parents = [...new Set(entries.map(([file]) => dirname(file)))]
  await Promise.all(parents.map(d => mkdir(d, { recursive: true, mode: 0o700 })))
  await Promise.all(entries.map(([file, content]) => writeFile(file, content, { mode: 0o600 })))
}
