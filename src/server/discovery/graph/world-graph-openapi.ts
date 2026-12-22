/**
 * Schema-only OpenAPI/Swagger document primitives for repo-declared specs: deployment base-prefix
 * resolution and per-document declared operations (names/keys only — zero raw values, bodies, or secrets).
 */
import type { ParamLocation } from '../../../domain.ts'
import { type BodyParamLocation, bodyParamLocationOfMediaType } from '../../core/http/body-media-location.ts'
import { isHttpOperationMethodKey } from '../../core/http/openapi-document.ts'
// Structural spec test lives in core so remediation can share it without a discovery/graph import.
export { isOpenApiDocument } from '../../core/http/openapi-document.ts'

const MAX_BODY_KEYS_PER_OP = 10

/**
 * A declared parameter name / body key binds verbatim on the wire, so it is kept byte-exact (never truncated or
 * whitespace-folded); a name carrying control characters or edge whitespace cannot be a wire name and is refused whole.
 */
function wireName(value: string): string {
  return value !== '' && value === value.trim() && !/[\u0000-\u001f\u007f]/.test(value) ? value : ''
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null
}

function resolveRef(root: Record<string, unknown>, schema: unknown, depth = 0): Record<string, unknown> | null {
  const rec = asRecord(schema)
  if (!rec) return null
  if (typeof rec.$ref === 'string' && rec.$ref.startsWith('#/') && depth < 4) {
    const parts = rec.$ref.slice(2).split('/').map(p => p.replace(/~1/g, '/').replace(/~0/g, '~'))
    let cur: unknown = root
    for (const part of parts) {
      const obj = asRecord(cur)
      if (!obj || !(part in obj)) return rec
      cur = obj[part]
    }
    return resolveRef(root, cur, depth + 1) ?? rec
  }
  return rec
}

function extractSchemaPropertyKeys(root: Record<string, unknown>, schema: unknown, depth = 0): string[] {
  const rec = resolveRef(root, schema, depth)
  if (!rec) return []
  const keys: string[] = []
  const props = asRecord(rec.properties)
  if (props) {
    for (const key of Object.keys(props)) {
      const clean = wireName(key)
      if (clean && !keys.includes(clean)) keys.push(clean)
      if (keys.length >= MAX_BODY_KEYS_PER_OP) return keys
    }
  }
  for (const combiner of ['allOf', 'oneOf', 'anyOf']) {
    const list = rec[combiner]
    if (!Array.isArray(list) || depth >= 3) continue
    for (const item of list) {
      for (const key of extractSchemaPropertyKeys(root, item, depth + 1)) {
        if (!keys.includes(key)) keys.push(key)
        if (keys.length >= MAX_BODY_KEYS_PER_OP) return keys
      }
    }
  }
  return keys
}

/** Declared request-body keys plus the location their declared media type carries them in. */
interface DeclaredOperationBody {
  readonly keys: readonly string[]
  readonly location: BodyParamLocation
}

/** First declared media type of a Swagger 2 `consumes` list (operation-level, else document-level). */
function swaggerConsumes(root: Record<string, unknown>, op: Record<string, unknown>): string {
  const consumes = Array.isArray(op.consumes) ? op.consumes : root.consumes
  const first = Array.isArray(consumes) ? consumes.find(c => typeof c === 'string') : undefined
  return typeof first === 'string' ? first : 'application/json'
}

function extractOperationBody(root: Record<string, unknown>, op: Record<string, unknown>): DeclaredOperationBody {
  const reqBody = resolveRef(root, op.requestBody)
  const content = asRecord(reqBody?.content)
  if (content) {
    const mediaType = ['application/json', 'application/x-www-form-urlencoded'].find(m => asRecord(content[m]))
      ?? Object.keys(content)[0]
    const keys = mediaType === undefined ? [] : extractSchemaPropertyKeys(root, asRecord(content[mediaType])?.schema)
    if (mediaType !== undefined && keys.length) return { keys, location: bodyParamLocationOfMediaType(mediaType) }
  }
  if (Array.isArray(op.parameters)) {
    for (const item of op.parameters) {
      const rec = resolveRef(root, item)
      if (rec?.in === 'body') {
        const keys = extractSchemaPropertyKeys(root, rec.schema)
        if (keys.length) return { keys, location: bodyParamLocationOfMediaType(swaggerConsumes(root, op)) }
      }
    }
  }
  return { keys: [], location: 'json' }
}

/** Resolution base for relative `servers[].url` values when no deployment origin is known (repo-declared specs). */
const ORIGINLESS_SERVER_BASE = 'http://openapi.invalid/'

const trimBasePrefix = (path: string): string => path.replace(/\/{2,}/g, '/').replace(/\/+$/, '')

/** OpenAPI 3 server URL with every `{name}` replaced by its declared `variables[name].default` (`null` if one lacks it). */
function substituteServerVariables(server: Record<string, unknown>, rawUrl: string): string | null {
  const variables = asRecord(server.variables) ?? {}
  let unresolved = false
  const url = rawUrl.replace(/\{([^{}]*)\}/g, (_m, name: string) => {
    const value = asRecord(variables[name])?.default
    if (typeof value === 'string' || typeof value === 'number') return String(value)
    unresolved = true
    return ''
  })
  return unresolved ? null : url
}

/** Where a document's operations are deployed: the absolute server URL's http(s) origin (if any) and path prefix. */
export interface OpenApiServerMount {
  /** http(s) origin of an absolute `servers[0].url` (variables substituted), `null` for relative / Swagger 2 docs. */
  readonly origin: string | null
  /** Path prefix every documented path is mounted under (`''` when none). */
  readonly basePrefix: string
}

/**
 * Deployment mount of the document's default server: the first OpenAPI 3 `servers[].url` (relative or absolute,
 * server variables substituted with their required `default`), else the Swagger 2 `basePath`. A server URL
 * with a variable lacking a default, or an unparseable URL, yields no mount (`''` prefix, `null` origin).
 */
export function resolveOpenApiServerMount(doc: Record<string, unknown>): OpenApiServerMount {
  if (Array.isArray(doc.servers) && doc.servers.length > 0) {
    const server = asRecord(doc.servers[0])
    const rawUrl = server?.url
    const url = server && typeof rawUrl === 'string' ? substituteServerVariables(server, rawUrl) : null
    if (url !== null && REDACTED_PLACEHOLDER_OPENERS.some(o => url.includes(o))) return redactedServerMount(url)
    if (url === null || !URL.canParse(url, ORIGINLESS_SERVER_BASE)) return { origin: null, basePrefix: '' }
    const parsed = new URL(url, ORIGINLESS_SERVER_BASE)
    const absolute = URL.canParse(url) && (parsed.protocol === 'http:' || parsed.protocol === 'https:')
    return { origin: absolute ? parsed.origin : null, basePrefix: trimBasePrefix(parsed.pathname) }
  }
  const basePrefix = typeof doc.basePath === 'string' && doc.basePath.startsWith('/') ? trimBasePrefix(doc.basePath) : ''
  return { origin: null, basePrefix }
}

/** Openers of the host's redaction placeholders (`[persona:<handle>:secret]`, `[redacted]`) a scrubbed spec may carry. */
const REDACTED_PLACEHOLDER_OPENERS = ['[persona:', '[redacted'] as const

/**
 * Mount of a server URL a redaction placeholder replaced part of: never an origin, and a path prefix only when one
 * placeholder stands in for the whole origin (`[persona:u1:secret]/api/v2`, `https://[redacted]/api/v2`) followed by a
 * clean `/path`; any other shape fails closed to no mount (a placeholder never becomes a path segment).
 */
function redactedServerMount(url: string): OpenApiServerMount {
  const none: OpenApiServerMount = { origin: null, basePrefix: '' }
  const open = url.indexOf('[')
  const close = url.indexOf(']', open)
  if (open !== url.lastIndexOf('[') || close < 0 || url.indexOf(']', close + 1) >= 0) return none
  const before = url.slice(0, open).toLowerCase()
  if (before !== '' && before !== 'http://' && before !== 'https://') return none
  const suffix = url.slice(close + 1)
  if (!suffix.startsWith('/') || suffix.startsWith('//') || !URL.canParse(suffix, ORIGINLESS_SERVER_BASE)) return none
  return { origin: null, basePrefix: trimBasePrefix(new URL(suffix, ORIGINLESS_SERVER_BASE).pathname) }
}

/** Mount a declared `paths` key under `basePrefix` (single slash; keys already carrying the prefix are kept). */
export function joinOpenApiBasePrefix(basePrefix: string, rawPath: string): string {
  const leading = rawPath.startsWith('/') ? rawPath : `/${rawPath}`
  if (!basePrefix || leading === basePrefix || leading.startsWith(`${basePrefix}/`)) return leading
  return `${basePrefix}${leading}`
}

/**
 * The ONE declared `in` -> request-parameter location mapping (OpenAPI 3 + Swagger 2 `formData`); `body` is read
 * through `bodyKeys`. Every ingest path (project spec, repo route IR, runtime-served spec) reads `params` through it.
 */
const DECLARED_PARAM_LOCATIONS: Readonly<Record<string, DeclaredSpecParam['location']>> = Object.freeze({
  path: 'path',
  query: 'query',
  header: 'header',
  cookie: 'cookie',
  formData: 'form',
})

/** One declared non-body parameter with its request location. */
export interface DeclaredSpecParam {
  readonly name: string
  readonly location: Extract<ParamLocation, 'path' | 'query' | 'header' | 'cookie' | 'form'>
}

/** One operation a repo-declared OpenAPI / Swagger document declares (origin-free; raw `paths` key kept). */
export interface DeclaredSpecDocumentOperation {
  readonly rawPath: string
  /** `rawPath` mounted under the document's `servers[].url` path / `basePath` prefix (the deployed route path). */
  readonly routePath: string
  readonly method: string
  /** Declared non-body parameters (`path` / `query` / `header` / `cookie` / Swagger 2 `formData` as `form`). */
  readonly params: readonly DeclaredSpecParam[]
  readonly bodyKeys: readonly string[]
  /** Location the declared request-body media type carries `bodyKeys` in (`json` / `form` / `xml`). */
  readonly bodyLocation: BodyParamLocation
  /** Security requirement scheme names as declared (operation-level, else document-level); `[]` when none. */
  readonly securitySchemes: readonly string[]
}

/**
 * RFC 3986 path characters a declared `paths` key may carry: unreserved, sub-delims, `:` `@` `/`, percent escapes, the
 * OpenAPI `{name}` template braces and the `?` / `#` of a multiplexed key. A structural character class, no vocabulary.
 */
const DECLARED_PATH_KEY_RE = /^\/[A-Za-z0-9\-._~!$&'()*+,;=:@/%{}?#]*$/

/**
 * CE-10: a declared (repo or runtime-served, hence untrusted) `paths` key is a route only when it is a well-formed path
 * template (`DECLARED_PATH_KEY_RE`). A key carrying control characters, whitespace, markup / tag brackets, quotes or
 * non-ASCII is refused whole, never stripped into a route, so a spec key can never render as a host notice line or a
 * synthetic tag in a model-facing surface.
 */
export function isDeclaredRoutePathKey(rawPath: string): boolean {
  return DECLARED_PATH_KEY_RE.test(rawPath)
}

/** Declared operations of ONE parsed OpenAPI / Swagger document (same `$ref` / body-key primitives as the catalog). */
export function declaredSpecDocumentOperations(root: Record<string, unknown>): DeclaredSpecDocumentOperation[] {
  const out: DeclaredSpecDocumentOperation[] = []
  const { basePrefix } = resolveOpenApiServerMount(root)
  for (const [rawPath, rawItem] of Object.entries(asRecord(root.paths) ?? {})) {
    // A Path Item may be a local `$ref` (OpenAPI 3.1 `components/pathItems`): read the operations it points at.
    const pathItem = resolveRef(root, rawItem)
    if (!isDeclaredRoutePathKey(rawPath) || !pathItem) continue
    const routePath = joinOpenApiBasePrefix(basePrefix, rawPath)
    for (const [rawMethod, rawOp] of Object.entries(pathItem)) {
      const method = rawMethod.toUpperCase()
      const op = asRecord(rawOp)
      if (!isHttpOperationMethodKey(rawMethod.toLowerCase()) || !op) continue
      const params: DeclaredSpecParam[] = []
      for (const list of [pathItem.parameters, op.parameters]) {
        for (const item of Array.isArray(list) ? list : []) {
          const rec = resolveRef(root, item)
          const name = typeof rec?.name === 'string' ? wireName(rec.name) : ''
          const location = typeof rec?.in === 'string' && Object.hasOwn(DECLARED_PARAM_LOCATIONS, rec.in)
            ? DECLARED_PARAM_LOCATIONS[rec.in] : undefined
          if (name && location) params.push({ name, location })
        }
      }
      const security = op.security !== undefined ? op.security : root.security
      const securitySchemes = [...new Set((Array.isArray(security) ? security : []).flatMap(s => Object.keys(asRecord(s) ?? {})))]
      const body = extractOperationBody(root, op)
      const bodyFields = { bodyKeys: body.keys, bodyLocation: body.location }
      out.push({ rawPath, routePath, method, params, ...bodyFields, securitySchemes })
    }
  }
  return out
}
