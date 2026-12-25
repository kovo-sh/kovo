/**
 * `$0` black-box response frontier extractor (C39-W0-B): mines one observed HTTP exchange for the discovery
 * species its standards wire signals reveal — endpoints (`Location` header), API links (RFC 8288 `Link` headers,
 * HAL `_links` / JSON:API `links` containers), and GraphQL `__typename`s. No HTML scraping, no framework-specific
 * id sniffing, no key-name heuristics: navigation beyond these wire standards is the LLM's job. Pure and
 * deterministic: no I/O, no LLM.
 *
 * Origin-scoped: only edges on the responding exchange's own origin are emitted.
 * Secret-free by construction: URLs are reduced to `origin + route template` (query string, fragment, and opaque
 * id/token segments are dropped via the shared `normalizeRouteTemplate`). Each edge carries `source`: the request's
 * canonical protocol operation key (`decodeProtocolRequest`), so consumers dedupe identical replays of
 * one operation while distinct operations multiplexed on one endpoint (GraphQL / JSON-RPC / tRPC / Server Actions
 * behind a single `POST /graphql`-style route) count as the independent sources they are.
 */
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'

export type ResponseDiscoveryEdgeKind = 'endpoint' | 'api_link' | 'graphql_type'

export interface ResponseDiscoveryEdge {
  readonly kind: ResponseDiscoveryEdgeKind
  /** Stable, secret-free species key (`kind|...`) used for frontier dedupe. */
  readonly species: string
  /**
   * Canonical operation key (origin excluded, no concrete values) of the request whose response yielded this edge:
   * REST `METHOD /route/template`, multiplexed transports `METHOD /path#<opId>` (`formatOperationKey`).
   */
  readonly source: string
  /** Target origin for URL-bearing edges (always the responding exchange's origin); `null` for GraphQL types. */
  readonly origin: string | null
  /** Route template for URL-bearing edges; `null` for GraphQL types. */
  readonly pathTemplate: string | null
  /** No current species carries a method (a link does not declare one); always `null`. */
  readonly method: string | null
  /** GraphQL type name; `null` for URL edges. */
  readonly label: string | null
}

/** The request half of an exchange: its protocol operation identity keys every edge's `source`. */
export interface ResponseExchangeRequest {
  readonly method: string
  readonly headers: Readonly<Record<string, string>>
  /**
   * Text request body as sent; `null` when the request carried no text body (none, multipart parts, raw bytes). A
   * `null` body still decodes to the coarser endpoint key, which can only under-count sources.
   */
  readonly body: string | null
}

export interface ResponseExchange {
  /** Absolute request URL; base for resolving relative links. */
  readonly url: string
  readonly request: ResponseExchangeRequest
  readonly status: number
  /** Response headers (any casing). */
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>
  readonly body: string
}

const LINK_HEADER_RE = /<([^>]+)>/g
const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
const LINK_CONTAINER_KEYS: Readonly<Record<string, true>> = { _links: true, links: true }

const headerValues = (headers: ResponseExchange['headers'], name: string): string[] => {
  const out: string[] = []
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== name || value === undefined) continue
    if (typeof value === 'string') out.push(value)
    else out.push(...value)
  }
  return out
}

interface UrlShape {
  readonly origin: string
  readonly pathTemplate: string
}

/**
 * Resolve `raw` against `base`; only same-origin http(s) targets survive. A response reveals discovery edges for the
 * origin that served it: off-origin links (preconnect CDNs, IdP redirects, external `links` URLs) are outside the
 * scanned surface, so they never seed coverage obligations.
 */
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
  if (resolved.origin !== base.origin) return null
  return { origin: resolved.origin, pathTemplate: normalizeRouteTemplate(resolved.pathname) }
}

/**
 * The route an RFC 6570 URI template names: path expressions become placeholder segments (`{/id}` -> `/{id}`), and
 * query, fragment, label and path-parameter expressions expand as undefined variables, to nothing.
 */
function expandUriTemplate(template: string): string {
  const [head = '', ...expressions] = template.split('{')
  return expressions.reduce((out, text) => {
    const close = text.indexOf('}')
    if (close < 0) return `${out}{${text}`
    const literal = text.slice(close + 1)
    switch (text[0]) {
      case '/': {
        const names = text.slice(1, close).split(',')
        return `${out}${names.map(name => `/{${name}}`).join('')}${literal}`
      }
      case '?':
      case '&':
      case '#':
      case '.':
      case ';':
        return `${out}${literal}`
      default:
        return `${out}{${text}`
    }
  }, head)
}

/** {@link urlShape} of a HAL `templated` href; `null` when a brace survives, since no single route is named. */
function templatedUrlShape(href: string, base: URL): UrlShape | null {
  const shape = urlShape(expandUriTemplate(href), base)
  return shape?.pathTemplate.includes('%7B') ? null : shape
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

  url(kind: ResponseDiscoveryEdgeKind, shape: UrlShape | null): void {
    if (!shape) return
    this.add(kind, `${shape.origin}${shape.pathTemplate}`, {
      origin: shape.origin,
      pathTemplate: shape.pathTemplate,
      method: null,
      label: null,
    })
  }
}

/**
 * Iterative JSON walk (no recursion, so adversarially deep JSON cannot blow the stack). Link targets per the
 * standards: a HAL `_links` / JSON:API `links` link object's `href`, or a JSON:API string link directly under the
 * container, is an `api_link` (a HAL `templated: true` href is an RFC 6570 URI template, not a URL); other link members (`title`, `name`, `meta`, ...) are not URLs. `__typename`
 * (GraphQL wire standard) names a type.
 */
function mineJson(root: unknown, base: URL, sink: EdgeSink): void {
  interface Frame {
    readonly value: unknown
    /** Inside a link container. */
    readonly inLinks: boolean
    /** This value IS a link container (`_links` / `links`). */
    readonly container: boolean
    /** A string here is a link target URL. */
    readonly linkTarget: boolean
    /** The link object holding this `href` declares it a URI template. */
    readonly templated: boolean
  }
  const stack: Frame[] = [
    { value: root, inLinks: false, container: false, linkTarget: false, templated: false },
  ]
  while (stack.length > 0) {
    const { value, inLinks, container, linkTarget, templated } = stack.pop()!
    if (typeof value === 'string') {
      if (linkTarget)
        sink.url('api_link', templated ? templatedUrlShape(value, base) : urlShape(value, base))
      continue
    }
    if (value === null || typeof value !== 'object') continue
    if (Array.isArray(value)) {
      for (const item of value)
        stack.push({ value: item, inLinks, container: false, linkTarget, templated })
      continue
    }
    const members = value as Record<string, unknown>
    for (const [childKey, child] of Object.entries(members)) {
      if (childKey === '__typename' && typeof child === 'string' && IDENT_RE.test(child)) {
        sink.add('graphql_type', child, {
          origin: null,
          pathTemplate: null,
          method: null,
          label: child,
        })
        continue
      }
      const childContainer = Object.hasOwn(LINK_CONTAINER_KEYS, childKey)
      stack.push({
        value: child,
        inLinks: inLinks || childContainer,
        container: childContainer,
        linkTarget: container || (inLinks && childKey === 'href'),
        templated: !container && childKey === 'href' && members['templated'] === true,
      })
    }
  }
}

function parseJsonBody(body: string, contentType: string): unknown {
  const trimmed = body.trimStart()
  const jsonish = contentType.includes('json') || trimmed.startsWith('{') || trimmed.startsWith('[')
  if (!jsonish) return undefined
  try {
    return JSON.parse(body) as unknown
  } catch {
    return undefined // not JSON despite the hint: only the header wire signals apply
  }
}

/**
 * Extract every secret-free discovery edge one HTTP exchange reveals. Edges are deduped per exchange by
 * `species`; duplicates across exchanges are the caller's concern.
 */
export function extractResponseDiscoveryEdges(exchange: ResponseExchange): ResponseDiscoveryEdge[] {
  let base: URL
  try {
    base = new URL(exchange.url)
  } catch {
    return []
  }
  const { method, headers, body } = exchange.request
  const { operationKey } = decodeProtocolRequest({
    origin: base.origin,
    method,
    path: `${base.pathname}${base.search}`,
    headers,
    ...(body !== null ? { body } : {}),
  })
  const sink = new EdgeSink(operationKey)

  for (const location of headerValues(exchange.headers, 'location'))
    sink.url('endpoint', urlShape(location, base))
  for (const link of headerValues(exchange.headers, 'link')) {
    for (const m of link.matchAll(LINK_HEADER_RE)) sink.url('api_link', urlShape(m[1]!, base))
  }

  const contentType = headerValues(exchange.headers, 'content-type').join(';').toLowerCase()
  const json = parseJsonBody(exchange.body, contentType)
  if (json !== undefined) mineJson(json, base, sink)
  return sink.edges
}
