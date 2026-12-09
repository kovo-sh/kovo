/**
 * `$0` black-box response frontier extractor (C39-W0-B): mines one observed HTTP exchange for newly reachable
 * discovery species — endpoints (HTML links / `Location`), API links (HAL `_links`, JSON:API `links`, RFC 8288
 * `Link` headers, JSON path values), form actions, GraphQL `__typename`s, Next.js server-action ids, and JSON
 * resource ids. Pure and deterministic: no I/O, no LLM.
 *
 * Secret-free by construction: URLs are reduced to `origin + route template` (query string, fragment, and opaque
 * id/token segments are dropped via the shared `normalizeRouteTemplate`), and resource id VALUES are emitted only
 * as a one-way digest. Each edge carries `source` (the request's `METHOD template`) so saturation estimators can
 * dedupe identical replays of the same request.
 */
import { createHash } from 'node:crypto'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { withOperationSuffix } from '../../protocol/operation-key.ts'

export type ResponseDiscoveryEdgeKind =
  | 'endpoint'
  | 'api_link'
  | 'form_action'
  | 'graphql_type'
  | 'next_action'
  | 'resource_id'

export interface ResponseDiscoveryEdge {
  readonly kind: ResponseDiscoveryEdgeKind
  /** Stable, secret-free species key (`kind|...`) used for frontier dedupe and coverage estimation. */
  readonly species: string
  /** `METHOD /route/template` of the request whose response yielded this edge. */
  readonly source: string
  /** Target origin for URL-bearing and Server Action edges (`https://app.example`); `null` for other species. */
  readonly origin: string | null
  /**
   * Route template for URL-bearing edges, the response route for resource ids, and `<page>#next-action:<id>` for
   * Server Actions; `null` otherwise.
   */
  readonly pathTemplate: string | null
  /** Upper-case method for form actions (`GET` default per HTML) and Server Actions (`POST`); `null` otherwise. */
  readonly method: string | null
  /** GraphQL type name, Next.js action id, or `jsonKey#digest` for resource ids; `null` for URL edges. */
  readonly label: string | null
}

export interface ResponseExchange {
  /** Absolute request URL; base for resolving relative links. */
  readonly url: string
  readonly method?: string
  readonly status: number
  /** Response headers (any casing). */
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>
  readonly body: string
}

const STATIC_ASSET_EXTS: ReadonlySet<string> = new Set([
  'css',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'svg',
  'ico',
  'webp',
  'avif',
  'woff',
  'woff2',
  'ttf',
  'otf',
  'eot',
  'map',
  'mp4',
  'webm',
  'mp3',
])

const HTML_URL_ATTR_RE = /\b(?:href|src|data-href|data-url)\s*=\s*(["'])([^"'<>\s]+)\1/gi
const FORM_TAG_RE = /<form\b([^>]*)>/gi
const ATTR_RE = /\b([a-z-]+)\s*=\s*(["'])([^"']*)\2/gi
const LINK_HEADER_RE = /<([^>]+)>/g
const NEXT_ACTION_RE =
  /(?:\$ACTION_ID_|createServerReference\)?\(\s*["']|"\$h(?:\$ACTION_ID_)?|next-action["']?\s*[:=]\s*["'])([0-9a-f]{40,42})\b/gi
const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
const LINK_CONTAINER_KEYS: ReadonlySet<string> = new Set(['_links', 'links'])

const headerValues = (headers: ResponseExchange['headers'], name: string): string[] => {
  const out: string[] = []
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== name || value === undefined) continue
    if (typeof value === 'string') out.push(value)
    else out.push(...value)
  }
  return out
}

const digest = (value: string): string =>
  createHash('sha256').update(value).digest('hex').slice(0, 16) // kovo-cap: render:digest-width

const isStaticAsset = (pathname: string): boolean => {
  const last = pathname.slice(pathname.lastIndexOf('/') + 1)
  const dot = last.lastIndexOf('.')
  return dot > 0 && STATIC_ASSET_EXTS.has(last.slice(dot + 1).toLowerCase())
}

interface UrlShape {
  readonly origin: string
  readonly pathTemplate: string
}

/** Resolve `raw` against `base`; only http(s) targets with a non-asset path survive. */
function urlShape(raw: string, base: URL): UrlShape | null {
  const trimmed = raw.trim()
  if (!trimmed || trimmed.startsWith('#')) return null
  let resolved: URL
  try {
    resolved = new URL(trimmed, base)
  } catch {
    return null
  }
  if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return null
  if (isStaticAsset(resolved.pathname)) return null
  return { origin: resolved.origin, pathTemplate: normalizeRouteTemplate(resolved.pathname) }
}

class EdgeSink {
  readonly edges: ResponseDiscoveryEdge[] = []
  private readonly seen = new Set<string>()
  readonly source: string
  constructor(source: string) {
    this.source = source
  }

  add(
    kind: ResponseDiscoveryEdgeKind,
    key: string,
    fields: Omit<ResponseDiscoveryEdge, 'kind' | 'species' | 'source'>,
  ): void {
    const species = `${kind}|${key}`
    if (this.seen.has(species)) return
    this.seen.add(species)
    this.edges.push({ kind, species, source: this.source, ...fields })
  }

  url(kind: ResponseDiscoveryEdgeKind, shape: UrlShape | null, method: string | null = null): void {
    if (!shape) return
    const key = `${method ? `${method} ` : ''}${shape.origin}${shape.pathTemplate}`
    this.add(kind, key, {
      origin: shape.origin,
      pathTemplate: shape.pathTemplate,
      method,
      label: null,
    })
  }
}

function mineHtml(body: string, base: URL, sink: EdgeSink): void {
  for (const m of body.matchAll(HTML_URL_ATTR_RE)) sink.url('endpoint', urlShape(m[2]!, base))
  for (const form of body.matchAll(FORM_TAG_RE)) {
    let action = ''
    let method = 'GET'
    for (const attr of form[1]!.matchAll(ATTR_RE)) {
      const name = attr[1]!.toLowerCase()
      if (name === 'action') action = attr[3]!
      else if (name === 'method' && attr[3]!.trim()) method = attr[3]!.trim().toUpperCase()
    }
    // An empty/missing `action` posts back to the document URL (HTML form submission algorithm).
    sink.url('form_action', urlShape(action || base.href, base), method)
  }
}

const looksLikePathValue = (value: string): boolean =>
  (value.startsWith('/') && !value.startsWith('//') && value.length > 1 && !/\s/.test(value)) ||
  /^https?:\/\//i.test(value)

/** Iterative JSON walk (no recursion, so adversarially deep JSON cannot blow the stack). */
function mineJson(root: unknown, base: URL, responsePath: string, sink: EdgeSink): void {
  const stack: Array<{ readonly value: unknown; readonly key: string; readonly inLinks: boolean }> =
    [{ value: root, key: '', inLinks: false }]
  while (stack.length > 0) {
    const { value, key, inLinks } = stack.pop()!
    if (typeof value === 'string') {
      if (looksLikePathValue(value))
        sink.url(inLinks ? 'api_link' : 'endpoint', urlShape(value, base))
      continue
    }
    if (typeof value === 'number') {
      if (key === 'id' || key.endsWith('Id') || key.endsWith('_id'))
        mineResourceId(key, String(value), responsePath, sink)
      continue
    }
    if (value === null || typeof value !== 'object') continue
    if (Array.isArray(value)) {
      for (const item of value) stack.push({ value: item, key, inLinks })
      continue
    }
    for (const [childKey, child] of Object.entries(value as Record<string, unknown>)) {
      if (childKey === '__typename' && typeof child === 'string' && IDENT_RE.test(child)) {
        sink.add('graphql_type', child, {
          origin: null,
          pathTemplate: null,
          method: null,
          label: child,
        })
        continue
      }
      if (
        typeof child === 'string' &&
        (childKey === 'id' || childKey.endsWith('Id') || childKey.endsWith('_id'))
      ) {
        mineResourceId(childKey, child, responsePath, sink)
        continue
      }
      stack.push({
        value: child,
        key: childKey,
        inLinks: inLinks || LINK_CONTAINER_KEYS.has(childKey),
      })
    }
  }
}

function mineResourceId(key: string, value: string, responsePath: string, sink: EdgeSink): void {
  if (!value) return
  const label = `${key}#${digest(value)}`
  sink.add('resource_id', `${responsePath}|${label}`, {
    origin: null,
    pathTemplate: responsePath,
    method: null,
    label,
  })
}

/**
 * Server Action ids the response reveals, each bound to the page that served it (`POST <page>#next-action:<id>` on the
 * response origin): an action posts back to its own page route, so the edge seeds a keyed coverage surface.
 */
function mineNextActions(body: string, origin: string, responsePath: string, sink: EdgeSink): void {
  for (const m of body.matchAll(NEXT_ACTION_RE)) {
    const id = m[1]!.toLowerCase()
    const pathTemplate = withOperationSuffix(responsePath, `next-action:${id}`)
    sink.add('next_action', id, { origin, pathTemplate, method: 'POST', label: id })
  }
}

function parseJsonBody(body: string, contentType: string): unknown {
  const trimmed = body.trimStart()
  const jsonish = contentType.includes('json') || trimmed.startsWith('{') || trimmed.startsWith('[')
  if (!jsonish) return undefined
  try {
    return JSON.parse(body) as unknown
  } catch {
    return undefined // not JSON despite the hint: the HTML/text miners below still run on the raw body
  }
}

/**
 * Extract every secret-free discovery edge one HTTP exchange reveals. Edges are deduped per exchange by
 * `species`; duplicates across exchanges are the caller's (saturation estimator's) concern.
 */
export function extractResponseDiscoveryEdges(exchange: ResponseExchange): ResponseDiscoveryEdge[] {
  let base: URL
  try {
    base = new URL(exchange.url)
  } catch {
    return []
  }
  const responsePath = normalizeRouteTemplate(base.pathname)
  const method = (exchange.method ?? 'GET').toUpperCase()
  const sink = new EdgeSink(`${method} ${responsePath}`)

  for (const location of headerValues(exchange.headers, 'location'))
    sink.url('endpoint', urlShape(location, base))
  for (const link of headerValues(exchange.headers, 'link')) {
    for (const m of link.matchAll(LINK_HEADER_RE)) sink.url('api_link', urlShape(m[1]!, base))
  }

  const contentType = headerValues(exchange.headers, 'content-type').join(';').toLowerCase()
  const json = parseJsonBody(exchange.body, contentType)
  if (json !== undefined) mineJson(json, base, responsePath, sink)
  else mineHtml(exchange.body, base, sink)
  mineNextActions(exchange.body, base.origin, responsePath, sink)
  return sink.edges
}
