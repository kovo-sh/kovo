/**
 * Schema-only OpenAPI/Swagger document primitives for repo-declared specs: deployment base-prefix
 * resolution and per-document declared operations (names/keys only — zero raw values, bodies, or secrets).
 */

const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])
const MAX_BODY_KEYS_PER_OP = 10

function cleanToken(value: string, max: number): string {
  const flat = value.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim()
  return flat.length <= max ? flat : `${flat.slice(0, Math.max(0, max - 1)).trimEnd()}…`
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
      const clean = cleanToken(key, 40)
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

function extractOperationBodyKeys(root: Record<string, unknown>, op: Record<string, unknown>): string[] {
  const reqBody = resolveRef(root, op.requestBody)
  const content = asRecord(reqBody?.content)
  if (content) {
    const preferred = asRecord(content['application/json'])
      ?? asRecord(content['application/x-www-form-urlencoded'])
      ?? asRecord(Object.values(content)[0])
    const keys = extractSchemaPropertyKeys(root, preferred?.schema)
    if (keys.length) return keys
  }
  if (Array.isArray(op.parameters)) {
    for (const item of op.parameters) {
      const rec = resolveRef(root, item)
      if (rec?.in === 'body') {
        const keys = extractSchemaPropertyKeys(root, rec.schema)
        if (keys.length) return keys
      }
    }
  }
  return []
}

/** Resolution base for relative `servers[].url` values when no deployment origin is known (repo-declared specs). */
const ORIGINLESS_SERVER_BASE = 'http://openapi.invalid/'

const trimBasePrefix = (path: string): string => path.replace(/\/{2,}/g, '/').replace(/\/+$/, '')

/**
 * Deployment path prefix every documented path is mounted under (`''` when none): the path of the first OpenAPI 3
 * `servers[].url` (relative or absolute), else the Swagger 2 `basePath`. Templated (`{var}`) or unparseable server
 * URLs yield no prefix. `origin` is the document's deployment origin when known, `null` for repo-declared documents.
 */
export function resolveOpenApiBasePrefix(doc: Record<string, unknown>, origin: string | null): string {
  if (Array.isArray(doc.servers) && doc.servers.length > 0) {
    const rawUrl = asRecord(doc.servers[0])?.url
    const base = origin !== null && URL.canParse(origin) ? origin : ORIGINLESS_SERVER_BASE
    if (typeof rawUrl !== 'string' || rawUrl.includes('{') || !URL.canParse(rawUrl, base)) return ''
    return trimBasePrefix(new URL(rawUrl, base).pathname)
  }
  return typeof doc.basePath === 'string' && doc.basePath.startsWith('/') ? trimBasePrefix(doc.basePath) : ''
}

/** Mount a declared `paths` key under `basePrefix` (single slash; keys already carrying the prefix are kept). */
export function joinOpenApiBasePrefix(basePrefix: string, rawPath: string): string {
  const leading = rawPath.startsWith('/') ? rawPath : `/${rawPath}`
  if (!basePrefix || leading === basePrefix || leading.startsWith(`${basePrefix}/`)) return leading
  return `${basePrefix}${leading}`
}

/** One operation a repo-declared OpenAPI / Swagger document declares (origin-free; raw `paths` key kept). */
export interface DeclaredSpecDocumentOperation {
  readonly rawPath: string
  /** `rawPath` mounted under the document's `servers[].url` path / `basePath` prefix (the deployed route path). */
  readonly routePath: string
  readonly method: string
  /** Declared non-body parameters with their `in` location as written (`path` / `query` / `header` / `cookie`). */
  readonly params: readonly { readonly name: string; readonly location: string }[]
  readonly bodyKeys: readonly string[]
  /** Security requirement scheme names as declared (operation-level, else document-level); `[]` when none. */
  readonly securitySchemes: readonly string[]
}

/** Structural OpenAPI / Swagger document test: a string `openapi` / `swagger` version plus a `paths` object. */
export function isOpenApiDocument(doc: unknown): doc is Record<string, unknown> {
  const root = asRecord(doc)
  return !!root && (typeof root.openapi === 'string' || typeof root.swagger === 'string') && !!asRecord(root.paths)
}

/** Declared operations of ONE parsed OpenAPI / Swagger document (same `$ref` / body-key primitives as the catalog). */
export function declaredSpecDocumentOperations(root: Record<string, unknown>): DeclaredSpecDocumentOperation[] {
  const out: DeclaredSpecDocumentOperation[] = []
  const basePrefix = resolveOpenApiBasePrefix(root, null)
  for (const [rawPath, rawItem] of Object.entries(asRecord(root.paths) ?? {})) {
    const pathItem = asRecord(rawItem)
    if (!rawPath.startsWith('/') || !pathItem) continue
    const routePath = joinOpenApiBasePrefix(basePrefix, rawPath)
    for (const [rawMethod, rawOp] of Object.entries(pathItem)) {
      const method = rawMethod.toUpperCase()
      const op = asRecord(rawOp)
      if (!HTTP_METHODS.has(method) || !op) continue
      const params: { name: string; location: string }[] = []
      for (const list of [pathItem.parameters, op.parameters]) {
        for (const item of Array.isArray(list) ? list : []) {
          const rec = resolveRef(root, item)
          const name = typeof rec?.name === 'string' ? cleanToken(rec.name, 40) : ''
          if (name && typeof rec?.in === 'string' && rec.in !== 'body') params.push({ name, location: rec.in })
        }
      }
      const security = op.security !== undefined ? op.security : root.security
      const securitySchemes = [...new Set((Array.isArray(security) ? security : []).flatMap(s => Object.keys(asRecord(s) ?? {})))]
      out.push({ rawPath, routePath, method, params, bodyKeys: extractOperationBodyKeys(root, op), securitySchemes })
    }
  }
  return out
}
