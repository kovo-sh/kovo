/**
 * P2 black-box (URL-only) `/surface:ro` harvester.
 *
 * When a scan has no repository (`repo === null`), this module builds an advisory, secret-free surface directory
 * from the live target's own published artifacts, read-only and jailed to `origin` + `allowedOrigins`:
 *   - API descriptions: GET over the shared {@link PHASE0_SEED_PATHS}; a JSON body carrying `openapi`/`swagger` +
 *     `paths` is summarised into `openapi.json` (method, path, operationId, parameter names — never examples).
 *   - GraphQL: a constant read-only introspection selection POSTed to endpoints whose last path segment is `graphql` (seed
 *     paths + bundle literals), parsed by the shared `parseGraphqlIntrospection` into `graphql-schema.json`.
 *   - JS bundles: `<script src>` + asset references from the HTML, drained breadth-first through the shared
 *     `extractAssetReferences`; each bundle yields router paths (`harvestJsRouteTable`), call-argument path literals,
 *     GraphQL operation names and source-map file lists → `js-routes.json` + one `js-bundles/<hash>.json` each.
 * Bodies are read with a hard byte ceiling (truncation is counted, never silent); every artifact passes `redact()`.
 */
import { createHash } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { egressFetchStream } from '../../boundary/egress/gateway.ts'
import { redact } from '../../core/redact/redact-heuristic.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { parseGraphqlIntrospection } from '../surface/graphql-schema-parser.ts'
import {
  extractAssetReferences,
  harvestJsRouteTable,
  PHASE0_SEED_PATHS,
} from '../providers/phase0/js-harvest.ts'

// kovo-cap: physical:BLACKBOX_BODY_READ_GUARD — bytes read from any one harvested response (2 MiB).
const MAX_BODY_BYTES = 2 * 1024 * 1024
// kovo-cap: physical:BLACKBOX_EGRESS_STREAM_BACKSTOP — gateway stream ceiling; sits above the read guard so
// `readBounded` truncates (and counts) before the gateway fails the stream.
const EGRESS_STREAM_BACKSTOP_BYTES = 2 * MAX_BODY_BYTES
// kovo-cap: physical:BLACKBOX_BUNDLE_FANOUT_GUARD — distinct JS bundles fetched per harvest (chunk-chain tarpit guard).
const MAX_BUNDLES = 256

const HTTP_METHODS: ReadonlySet<string> = new Set([
  'get',
  'put',
  'post',
  'delete',
  'options',
  'head',
  'patch',
  'trace',
])
const INTROSPECTION_QUERY = [
  '{__schema{queryType{name} mutationType{name} subscriptionType{name}',
  'types{name kind fields{name args{name type{kind name ofType{kind name}}}}}}}',
].join(' ')

const SURFACE_HARVEST_COUNTERS = {
  documentsProbed: 'blackbox.harvest.documents_probed',
  openapiDocs: 'blackbox.harvest.openapi_docs',
  graphqlSchemas: 'blackbox.harvest.graphql_schemas',
  bundlesFetched: 'blackbox.harvest.bundles_fetched',
  bundlesSkipped: 'blackbox.harvest.bundles_out_of_scope',
  bundleFanoutTruncated: 'blackbox.harvest.bundle_fanout_truncated',
  bodiesTruncated: 'blackbox.harvest.bodies_truncated',
  fetchFailures: 'blackbox.harvest.fetch_failures',
} as const

export type SurfaceHarvestCounter =
  (typeof SURFACE_HARVEST_COUNTERS)[keyof typeof SURFACE_HARVEST_COUNTERS]

export interface HarvestResponse {
  readonly status: number
  readonly headers: Headers
  readonly body: ReadableStream<Uint8Array> | null
}

export type HarvestFetch = (url: string, init: RequestInit) => Promise<HarvestResponse>

export interface SurfaceHarvestOptions {
  readonly origin: string
  /** Additional approved origins (e.g. a same-tenant CDN) that bundles may be fetched from. */
  readonly allowedOrigins?: readonly string[]
  /** Already captured HTML documents (browser / HTTP); the origin root is fetched when none are given. */
  readonly htmlPages?: readonly { readonly url: string; readonly body: string }[]
  readonly scriptUrls?: readonly string[]
  /** Surface directory the advisory artifacts are written to (mounted at `/surface:ro`). */
  readonly outDir: string
  readonly fetchImpl?: HarvestFetch
  readonly signal?: AbortSignal
  readonly onCounter?: (name: SurfaceHarvestCounter, delta: number) => void
}

export interface OpenApiOperationSummary {
  readonly method: string
  readonly path: string
  readonly operationId?: string
  readonly parameters?: readonly string[]
}

export interface BundleSummary {
  readonly url: string
  readonly bytes: number
  readonly truncated: boolean
  readonly routes: readonly string[]
  readonly callPaths: readonly string[]
  readonly graphqlOperations: readonly string[]
  readonly sourceMapSources: readonly string[]
}

export interface SurfaceHarvestResult {
  readonly openapiOperations: readonly OpenApiOperationSummary[]
  readonly graphql: {
    readonly endpoint: string
    readonly queryType: string
    readonly mutationType: string | null
    readonly operations: readonly string[]
  } | null
  readonly jsRoutes: readonly string[]
  readonly apiPrefixes: readonly string[]
  readonly graphqlOperations: readonly string[]
  readonly bundles: readonly BundleSummary[]
  readonly artifacts: readonly string[]
}

interface BodyRead {
  readonly status: number
  readonly headers: Headers
  readonly text: string
  readonly bytes: number
  readonly truncated: boolean
}

async function readBounded(
  res: HarvestResponse,
): Promise<{ text: string; bytes: number; truncated: boolean }> {
  if (!res.body) return { text: '', bytes: 0, truncated: false }
  const reader = res.body.getReader()
  const chunks: Uint8Array[] = []
  let bytes = 0
  let truncated = false
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    const room = MAX_BODY_BYTES - bytes
    if (value.byteLength > room) {
      chunks.push(value.subarray(0, room))
      bytes += room
      truncated = true
      await reader.cancel()
      break
    }
    chunks.push(value)
    bytes += value.byteLength
  }
  return { text: Buffer.concat(chunks).toString('utf8'), bytes, truncated }
}

/** Default dialer: the canonical EgressGateway pinned to the harvest scope (metadata blocked, manual redirects). */
function scopedEgressFetch(scope: ReadonlySet<string>): HarvestFetch {
  const origins = [...scope]
  const policy = {
    allowedOrigins: origins,
    allowedPrivateHosts: origins.map(o => new URL(o).hostname),
    followRedirects: false,
    maxResponseBytes: EGRESS_STREAM_BACKSTOP_BYTES,
  }
  return async (url, init) => {
    const res = await egressFetchStream(url, init, policy)
    return { status: res.status, headers: res.headers, body: res.body }
  }
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text) as unknown
  } catch {
    return null
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

function summariseOpenApi(doc: unknown): OpenApiOperationSummary[] {
  const root = asRecord(doc)
  const paths = asRecord(root?.paths)
  if (!root || !paths || (root.openapi === undefined && root.swagger === undefined)) return []
  const out: OpenApiOperationSummary[] = []
  for (const [path, rawItem] of Object.entries(paths)) {
    const item = asRecord(rawItem)
    if (!item || !path.startsWith('/')) continue
    const shared = Array.isArray(item.parameters) ? item.parameters : []
    for (const [method, rawOp] of Object.entries(item)) {
      const op = asRecord(rawOp)
      if (!op || !HTTP_METHODS.has(method)) continue
      const params = [...shared, ...(Array.isArray(op.parameters) ? op.parameters : [])]
        .map(p => asRecord(p)?.name)
        .filter((n): n is string => typeof n === 'string')
      out.push({
        method: method.toUpperCase(),
        path,
        ...(typeof op.operationId === 'string' ? { operationId: op.operationId } : {}),
        ...(params.length > 0 ? { parameters: [...new Set(params)] } : {}),
      })
    }
  }
  return out
}

/** Absolute-path string literals passed directly as a call argument (fetch / client wrappers, any callee name). */
function callArgumentPaths(code: string): string[] {
  const out = new Set<string>()
  for (const m of code.matchAll(/\(\s*["'`](\/[A-Za-z0-9_\-./:{}$]{1,160})["'`]/g)) {
    const raw = m[1]!
    if (raw.startsWith('//') || raw.includes('${')) continue
    out.add(raw.split('?')[0] || '/')
  }
  return [...out]
}

/** GraphQL documents embedded in bundles: `query|mutation|subscription Name` (GraphQL grammar keywords). */
function graphqlOperationNames(code: string): string[] {
  const out = new Set<string>()
  for (const m of code.matchAll(
    /\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{0,80})\s*[({]/g,
  ))
    out.add(`${m[1]} ${m[2]}`)
  return [...out]
}

function sourceMapRef(code: string, headers: Headers): string | null {
  const header = headers.get('sourcemap') ?? headers.get('x-sourcemap')
  if (header) return header
  const m = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)\s*$/m.exec(code)
  return m && !m[1]!.startsWith('data:') ? m[1]! : null
}

function scriptSources(html: string): string[] {
  const out: string[] = []
  for (const m of html.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)) out.push(m[1]!)
  return [...out, ...extractAssetReferences(html)]
}

function fileHash(value: string): string {
  return createHash('sha256').update(value).digest('hex').slice(0, 16)
}

export async function harvestBlackboxSurface(
  opts: SurfaceHarvestOptions,
): Promise<SurfaceHarvestResult> {
  const origin = new URL(opts.origin).origin
  const scope = new Set([origin, ...(opts.allowedOrigins ?? []).map(o => new URL(o).origin)])
  const fetchImpl = opts.fetchImpl ?? scopedEgressFetch(scope)
  const signal = opts.signal ?? new AbortController().signal
  const count = (name: SurfaceHarvestCounter, delta = 1): void => opts.onCounter?.(name, delta)

  const inScope = (raw: string, base: string): URL | null => {
    let url: URL
    try {
      url = new URL(raw, base)
    } catch {
      return null
    }
    return (url.protocol === 'http:' || url.protocol === 'https:') && scope.has(url.origin)
      ? url
      : null
  }

  const get = async (url: URL, init: RequestInit = {}): Promise<BodyRead | null> => {
    if (signal.aborted) return null
    try {
      const res = await fetchImpl(url.href, { ...init, redirect: 'manual', signal })
      const body = await readBounded(res)
      if (body.truncated) count(SURFACE_HARVEST_COUNTERS.bodiesTruncated)
      return { status: res.status, headers: res.headers, ...body }
    } catch {
      count(SURFACE_HARVEST_COUNTERS.fetchFailures)
      return null
    }
  }

  // 1. API descriptions over the shared seed list.
  const openapiOperations: OpenApiOperationSummary[] = []
  const openapiSources: string[] = []
  const graphqlCandidates = new Set<string>()
  for (const seed of PHASE0_SEED_PATHS) {
    const url = new URL(seed, origin)
    if (url.pathname.split('/').pop() === 'graphql') graphqlCandidates.add(url.pathname)
    const res = await get(url, { headers: { accept: 'application/json' } })
    count(SURFACE_HARVEST_COUNTERS.documentsProbed)
    if (!res || res.status < 200 || res.status >= 300) continue
    const ops = summariseOpenApi(parseJson(res.text))
    if (ops.length === 0) continue
    count(SURFACE_HARVEST_COUNTERS.openapiDocs)
    openapiSources.push(url.pathname)
    const seen = new Set(openapiOperations.map(o => `${o.method} ${o.path}`))
    for (const op of ops) if (!seen.has(`${op.method} ${op.path}`)) openapiOperations.push(op)
  }

  // 2. JS bundles reachable from the HTML (breadth-first, de-duplicated, scope-jailed).
  const pages = opts.htmlPages?.length
    ? opts.htmlPages
    : await (async () => {
        const root = await get(new URL('/', origin))
        return root ? [{ url: `${origin}/`, body: root.text }] : []
      })()
  const queue: URL[] = []
  const queued = new Set<string>()
  const enqueue = (raw: string, base: string): void => {
    const url = inScope(raw, base)
    if (!url) {
      count(SURFACE_HARVEST_COUNTERS.bundlesSkipped)
      return
    }
    url.hash = ''
    if (queued.has(url.href)) return
    if (queued.size >= MAX_BUNDLES) {
      count(SURFACE_HARVEST_COUNTERS.bundleFanoutTruncated)
      return
    }
    queued.add(url.href)
    queue.push(url)
  }
  for (const page of pages) for (const src of scriptSources(page.body)) enqueue(src, page.url)
  for (const src of opts.scriptUrls ?? []) enqueue(src, origin)

  const bundles: BundleSummary[] = []
  const jsRoutes = new Set<string>()
  const callPaths = new Set<string>()
  const gqlOps = new Set<string>()
  for (let i = 0; i < queue.length && !signal.aborted; i += 1) {
    const url = queue[i]!
    if (url.pathname.endsWith('.json')) continue
    const res = await get(url)
    if (!res || res.status < 200 || res.status >= 300) continue
    count(SURFACE_HARVEST_COUNTERS.bundlesFetched)
    for (const ref of extractAssetReferences(res.text))
      if (!ref.endsWith('.json')) enqueue(ref, url.href)
    const routes = harvestJsRouteTable(res.text)
    const calls = callArgumentPaths(res.text)
    const ops = graphqlOperationNames(res.text)
    let sourceMapSources: string[] = []
    const mapRef = sourceMapRef(res.text, res.headers)
    const mapUrl = mapRef ? inScope(mapRef, url.href) : null
    if (mapUrl) {
      const map = await get(mapUrl)
      const sources = asRecord(parseJson(map?.text ?? ''))?.sources
      if (Array.isArray(sources))
        sourceMapSources = sources.filter((s): s is string => typeof s === 'string')
    }
    routes.forEach(r => jsRoutes.add(r))
    calls.forEach(c => callPaths.add(c))
    ops.forEach(o => gqlOps.add(o))
    for (const c of calls) if (c.split('/').pop() === 'graphql') graphqlCandidates.add(c)
    bundles.push({
      url: `${url.origin}${url.pathname}`,
      bytes: res.bytes,
      truncated: res.truncated,
      routes,
      callPaths: calls,
      graphqlOperations: ops,
      sourceMapSources,
    })
  }

  // 3. GraphQL introspection: a constant anonymous `{ __schema { ... } }` selection (no operation variables).
  let graphql: SurfaceHarvestResult['graphql'] = null
  const introspectionBody = JSON.stringify({ query: INTROSPECTION_QUERY })
  for (const path of graphqlCandidates) {
    if (graphql) break
    const res = await get(new URL(path, origin), {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: introspectionBody,
    })
    const schema = asRecord(asRecord(asRecord(parseJson(res?.text ?? ''))?.data)?.__schema)
    if (!res || res.status < 200 || res.status >= 300 || !schema) continue
    const parsed = parseGraphqlIntrospection(schema)
    const roots = [parsed.queryType, parsed.mutationType].filter((t): t is string => Boolean(t))
    const operations = roots.flatMap(root =>
      (parsed.types[root] ?? []).map(f => `${root}.${f.name}`),
    )
    graphql = {
      endpoint: path,
      queryType: parsed.queryType,
      mutationType: parsed.mutationType,
      operations,
    }
    count(SURFACE_HARVEST_COUNTERS.graphqlSchemas)
  }

  const apiPrefixes = [
    ...new Set(
      [...callPaths, ...openapiOperations.map(o => o.path)].map(p => `/${p.split('/')[1] ?? ''}`),
    ),
  ]
    .filter(p => p !== '/')
    .sort()

  // 4. Secret-free advisory artifacts.
  mkdirSync(join(opts.outDir, 'js-bundles'), { recursive: true })
  const artifacts: string[] = []
  const write = (rel: string, value: unknown): void => {
    writeFileSync(join(opts.outDir, rel), `${redact(JSON.stringify(value, null, 2))}\n`, {
      mode: 0o644,
    })
    artifacts.push(rel)
  }
  if (openapiOperations.length > 0)
    write('openapi.json', {
      advisory: true,
      origin,
      sources: openapiSources,
      operations: openapiOperations,
    })
  if (graphql) write('graphql-schema.json', { advisory: true, origin, ...graphql })
  const routeTemplates = [...new Set([...jsRoutes].map(r => normalizeRouteTemplate(r)))].sort()
  write('js-routes.json', {
    advisory: true,
    origin,
    routes: routeTemplates,
    callPaths: [...callPaths].sort(),
    apiPrefixes,
    graphqlOperations: [...gqlOps].sort(),
  })
  for (const bundle of bundles) write(join('js-bundles', `${fileHash(bundle.url)}.json`), bundle)

  return {
    openapiOperations,
    graphql,
    jsRoutes: routeTemplates,
    apiPrefixes,
    graphqlOperations: [...gqlOps].sort(),
    bundles,
    artifacts,
  }
}
