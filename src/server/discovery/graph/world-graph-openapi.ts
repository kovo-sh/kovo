/**
 * Schema-only OpenAPI/Swagger document primitives for repo-declared specs: deployment base-prefix
 * resolution and per-document declared operations (names/keys only — zero raw values, bodies, or secrets).
 */
import { posix } from 'node:path'
import type { ParamLocation } from '../../../domain.ts'
import { type BodyParamLocation, bodyParamLocationOfMediaType } from '../../core/http/body-media-location.ts'
import { isHttpOperationMethodKey } from '../../core/http/openapi-document.ts'
// Structural spec test lives in core so remediation can share it without a discovery/graph import.
export { isOpenApiDocument } from '../../core/http/openapi-document.ts'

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

/** Where a document's relative-file `$ref`s are read from. */
export type SpecDocumentSource =
  /** One document with no repo around it (served body, stored reference): a file `$ref` never resolves. */
  | { readonly kind: 'single_document' }
  /** A repo file at `path`; `load` parses the referenced repo-relative file (`null`: refused or unparseable). */
  | {
    readonly kind: 'repo_file'
    readonly path: string
    readonly load: (path: string) => unknown
  }

/** One parsed document `$ref` pointers are read against. */
interface SpecDocument {
  readonly root: unknown
  readonly source: SpecDocumentSource
}

/** A schema object together with the document its own `$ref`s are relative to. */
interface Located {
  readonly doc: SpecDocument
  readonly node: Record<string, unknown>
}

/** `$ref` resolution of one declared document: follows references and records each distinct one that resolves to nothing. */
class RefResolver {
  readonly unresolved = new Set<string>()

  /** `value` with its `$ref` chain followed; a reference that resolves to nothing yields the object holding it. */
  resolve(doc: SpecDocument, value: unknown, depth = 0): Located | null {
    const node = asRecord(value)
    if (!node) return null
    if (typeof node.$ref !== 'string') return { doc, node }
    const target = depth < 4 ? followRef(doc, node.$ref) : null
    const resolved = target && this.resolve(target.doc, target.value, depth + 1)
    if (resolved) return resolved
    this.unresolved.add(`${doc.source.kind === 'repo_file' ? doc.source.path : ''}\n${node.$ref}`)
    return { doc, node }
  }
}

function percentDecoded(text: string): string | null {
  try { return decodeURIComponent(text) } catch (error) {
    if (error instanceof URIError) return null
    throw error
  }
}

/** RFC 6901 token unescape (`~1` before `~0`). */
const pointerKey = (token: string): string => token.replaceAll('~1', '/').replaceAll('~0', '~')

/** Target of one `$ref` (`#/pointer`, `file`, `file#/pointer`), or `null` when its document or pointer does not exist. */
function followRef(doc: SpecDocument, ref: string): { readonly doc: SpecDocument; readonly value: unknown } | null {
  const hash = ref.indexOf('#')
  const file = hash < 0 ? ref : ref.slice(0, hash)
  const target = file === '' ? doc : referencedDocument(doc.source, file)
  const pointer = hash < 0 ? '' : ref.slice(hash + 1)
  if (!target || (pointer !== '' && !pointer.startsWith('/'))) return null
  let value = target.root
  for (const raw of pointer.split('/').slice(1)) {
    const holder = asRecord(value)
    const verbatim = pointerKey(raw)
    // A pointer in a URI fragment is percent-encoded (`#/~1users~1%7Bid%7D`); a key spelled verbatim wins.
    const key = holder && !Object.hasOwn(holder, verbatim)
      ? pointerKey(percentDecoded(raw) ?? raw)
      : verbatim
    if (!holder || !Object.hasOwn(holder, key)) return null
    value = holder[key]
  }
  return { doc: target, value }
}

/** The repo document a relative-file reference names; a URL, an absolute path or one escaping the repo root never resolves. */
function referencedDocument(source: SpecDocumentSource, file: string): SpecDocument | null {
  const relative = percentDecoded(file)
  if (source.kind === 'single_document' || relative === null || relative.startsWith('/') || URL.canParse(file)) return null
  const path = posix.join(posix.dirname(source.path), relative)
  if (path === '..' || path.startsWith('../')) return null
  const root = source.load(path)
  return root === null ? null : { root, source: { ...source, path } }
}

function extractSchemaPropertyKeys(refs: RefResolver, doc: SpecDocument, schema: unknown, depth = 0): string[] {
  const at = refs.resolve(doc, schema)
  if (!at) return []
  const keys = new Set<string>()
  const props = asRecord(at.node.properties)
  if (props) {
    for (const key of Object.keys(props)) {
      const clean = wireName(key)
      if (clean) keys.add(clean)
    }
  }
  for (const combiner of ['allOf', 'oneOf', 'anyOf']) {
    const list = at.node[combiner]
    if (!Array.isArray(list) || depth >= 3) continue
    for (const item of list) {
      for (const key of extractSchemaPropertyKeys(refs, at.doc, item, depth + 1)) keys.add(key)
    }
  }
  return [...keys]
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

/** Request body of `op`, which `doc` declares; `root` is the entry document (its `consumes` is the default). */
function extractOperationBody(
  refs: RefResolver,
  root: Record<string, unknown>,
  doc: SpecDocument,
  op: Record<string, unknown>,
): DeclaredOperationBody {
  const reqBody = refs.resolve(doc, op.requestBody)
  const content = asRecord(reqBody?.node.content)
  if (reqBody && content) {
    const mediaType = ['application/json', 'application/x-www-form-urlencoded'].find(m => asRecord(content[m]))
      ?? Object.keys(content)[0]
    const media = mediaType === undefined ? null : asRecord(content[mediaType])
    const keys = extractSchemaPropertyKeys(refs, reqBody.doc, media?.schema)
    if (mediaType !== undefined && keys.length) return { keys, location: bodyParamLocationOfMediaType(mediaType) }
  }
  if (Array.isArray(op.parameters)) {
    for (const item of op.parameters) {
      const param = refs.resolve(doc, item)
      if (param?.node.in === 'body') {
        const keys = extractSchemaPropertyKeys(refs, param.doc, param.node.schema)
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

/** Where one declared server deploys operations: its absolute URL's http(s) origin (if any) and path prefix. */
export interface OpenApiServerMount {
  /** http(s) origin of an absolute `servers[].url` (variables substituted), `null` for relative / Swagger 2 docs. */
  readonly origin: string | null
  /** Path prefix every documented path is mounted under (`''` when none). */
  readonly basePrefix: string
}

/** Mount of a node whose servers resolve to nothing: the server root, on whatever origin the document attaches to. */
const ROOT_MOUNT: OpenApiServerMount = { origin: null, basePrefix: '' }

/**
 * Mount of one `servers[]` entry (relative or absolute, variables substituted with their required `default`). `null` when
 * it names no http(s) mount: a variable without a default, an unparseable URL, another scheme, a placeholder in the host.
 */
function serverMount(value: unknown): OpenApiServerMount | null {
  const server = asRecord(value)
  const rawUrl = server?.url
  const url = server && typeof rawUrl === 'string' ? substituteServerVariables(server, rawUrl) : null
  if (url === null) return null
  if (REDACTED_PLACEHOLDER_OPENERS.some(o => url.includes(o))) return redactedServerMount(url)
  if (!URL.canParse(url, ORIGINLESS_SERVER_BASE)) return null
  const parsed = new URL(url, ORIGINLESS_SERVER_BASE)
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null
  return { origin: URL.canParse(url) ? parsed.origin : null, basePrefix: trimBasePrefix(parsed.pathname) }
}

/** Every distinct mount a node's own `servers` declares, in declared order (`null`: it declares none that resolves). */
function declaredServerMounts(node: Record<string, unknown>): readonly OpenApiServerMount[] | null {
  const mounts = new Map<string, OpenApiServerMount>()
  for (const server of Array.isArray(node.servers) ? node.servers : []) {
    const mount = serverMount(server)
    const key = mount && `${mount.origin ?? ''} ${mount.basePrefix}`
    if (mount && key !== null && !mounts.has(key)) mounts.set(key, mount)
  }
  return mounts.size > 0 ? [...mounts.values()] : null
}

/**
 * Deployment mounts of the document, default server first and never empty: every OpenAPI 3 `servers[]` entry that
 * resolves, else the Swagger 2 `basePath`, else the server root.
 */
export function resolveOpenApiServerMounts(doc: Record<string, unknown>): readonly OpenApiServerMount[] {
  const declared = declaredServerMounts(doc)
  if (declared) return declared
  if (Array.isArray(doc.servers) && doc.servers.length > 0) return [ROOT_MOUNT]
  const { basePath } = doc
  return [typeof basePath === 'string' && basePath.startsWith('/') ? { origin: null, basePrefix: trimBasePrefix(basePath) } : ROOT_MOUNT]
}

/** Mounts attached to concrete origins; `rebound`: every server named an out-of-scope origin, so the default one moved. */
export interface PlacedServerMounts {
  readonly placed: readonly { readonly origin: string; readonly basePrefix: string }[]
  readonly rebound: boolean
}

/**
 * The ONE server-to-origin rule of every declared-spec ingest path. A server naming an origin `inScope` admits attaches
 * there; a relative one attaches to every target. An out-of-scope origin never receives a row: when no server attaches,
 * the default server's path prefix alone is kept, on every target (a spec's placeholder / production host).
 */
export function placeServerMounts(
  mounts: readonly OpenApiServerMount[],
  targets: readonly string[],
  inScope: (origin: string) => boolean,
): PlacedServerMounts {
  const onTargets = (basePrefix: string) => targets.map(origin => ({ origin, basePrefix }))
  const placed = mounts.flatMap(({ origin, basePrefix }) => {
    if (origin === null) return onTargets(basePrefix)
    return inScope(origin) ? [{ origin, basePrefix }] : []
  })
  const fallback = mounts[0]
  if (placed.length > 0 || fallback === undefined) return { placed, rebound: false }
  return { placed: onTargets(fallback.basePrefix), rebound: fallback.origin !== null }
}

declare const placedDeclaredRouteBrand: unique symbol

/** One declared operation on one origin it is deployed on; minted only by {@link placeDeclaredRoute}. */
export type PlacedDeclaredRoute = {
  readonly origin: string
  readonly routePath: string
} & { readonly [placedDeclaredRouteBrand]: true }

/** Distinct deployed routes of one declared operation under {@link placeServerMounts}. */
export function placeDeclaredRoute(
  op: { readonly rawPath: string; readonly mounts: readonly OpenApiServerMount[] },
  targets: readonly string[],
  inScope: (origin: string) => boolean,
): { readonly routes: readonly PlacedDeclaredRoute[]; readonly rebound: boolean } {
  const { placed, rebound } = placeServerMounts(op.mounts, targets, inScope)
  const routes = new Map(placed.map(({ origin, basePrefix }) => {
    const routePath = joinOpenApiBasePrefix(basePrefix, op.rawPath)
    return [`${origin} ${routePath}`, { origin, routePath } as PlacedDeclaredRoute]
  }))
  return { routes: [...routes.values()], rebound }
}

/** Openers of the host's redaction placeholders (`[persona:<handle>:secret]`, `[redacted]`) a scrubbed spec may carry. */
const REDACTED_PLACEHOLDER_OPENERS = ['[persona:', '[redacted'] as const

/**
 * Mount of a server URL a redaction placeholder replaced part of: never an origin, and a path prefix only when one
 * placeholder stands in for the whole origin (`[persona:u1:secret]/api/v2`, `https://[redacted]/api/v2`) followed by a
 * clean `/path`; any other shape fails closed to no mount (a placeholder never becomes a path segment).
 */
function redactedServerMount(url: string): OpenApiServerMount | null {
  const open = url.indexOf('[')
  const close = url.indexOf(']', open)
  if (open !== url.lastIndexOf('[') || close < 0 || url.indexOf(']', close + 1) >= 0) return null
  const before = url.slice(0, open).toLowerCase()
  if (before !== '' && before !== 'http://' && before !== 'https://') return null
  const suffix = url.slice(close + 1)
  if (!suffix.startsWith('/') || suffix.startsWith('//') || !URL.canParse(suffix, ORIGINLESS_SERVER_BASE)) return null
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

/** One security scheme a requirement names, with the OAuth scopes / roles it asks for (`[]`: none listed). */
export interface DeclaredSchemeUse {
  readonly scheme: string
  readonly scopes: readonly string[]
}

/** One Security Requirement Object: every scheme in it must be satisfied together (AND). */
export type DeclaredAuthAlternative = readonly [DeclaredSchemeUse, ...DeclaredSchemeUse[]]

/** What a document states about an operation's authentication (a declaration to test, never proof of enforcement). */
export type DeclaredSecurity =
  /** Neither the operation nor its document states a readable `security`. */
  | { readonly kind: 'undeclared' }
  /** An explicit `security: []` (or only `{}`): the operation is declared public. */
  | { readonly kind: 'anonymous_only' }
  /** Any one alternative suffices (OR); `allowsAnonymous`: a `{}` entry makes authentication optional. */
  | {
    readonly kind: 'required'
    readonly alternatives: readonly [DeclaredAuthAlternative, ...DeclaredAuthAlternative[]]
    readonly allowsAnonymous: boolean
  }

/** Read one `security` value. A value or entry of the wrong type states nothing, so it never reads as anonymous access. */
function declaredSecurityOf(security: unknown): DeclaredSecurity {
  if (!Array.isArray(security)) return { kind: 'undeclared' }
  if (security.length === 0) return { kind: 'anonymous_only' }
  const alternatives: DeclaredAuthAlternative[] = []
  let allowsAnonymous = false
  for (const entry of security) {
    const requirement = asRecord(entry)
    if (requirement === null) continue
    const [first, ...rest] = Object.entries(requirement).map(([scheme, scopes]): DeclaredSchemeUse => ({
      scheme,
      scopes: Array.isArray(scopes) ? scopes.filter((s): s is string => typeof s === 'string') : [],
    }))
    if (first === undefined) allowsAnonymous = true
    else alternatives.push([first, ...rest])
  }
  const [first, ...rest] = alternatives
  if (first !== undefined) return { kind: 'required', alternatives: [first, ...rest], allowsAnonymous }
  return allowsAnonymous ? { kind: 'anonymous_only' } : { kind: 'undeclared' }
}

/** One operation a repo-declared OpenAPI / Swagger document declares (origin-free; raw `paths` key kept). */
export interface DeclaredSpecDocumentOperation {
  readonly rawPath: string
  /** `rawPath` under the default (first) mount's path prefix. */
  readonly routePath: string
  /** Effective servers, default first, never empty: the operation's own, else its path item's, else the document's. */
  readonly mounts: readonly OpenApiServerMount[]
  readonly method: string
  /** Declared non-body parameters (`path` / `query` / `header` / `cookie` / Swagger 2 `formData` as `form`). */
  readonly params: readonly DeclaredSpecParam[]
  readonly bodyKeys: readonly string[]
  /** Location the declared request-body media type carries `bodyKeys` in (`json` / `form` / `xml`). */
  readonly bodyLocation: BodyParamLocation
  /** Declared security (the operation's own `security` when it has one, else the document's). */
  readonly security: DeclaredSecurity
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

/** Declared operations of one document, and how many of the `$ref`s they reach resolve to nothing. */
export interface DeclaredSpecDocumentRead {
  readonly operations: readonly DeclaredSpecDocumentOperation[]
  /** Distinct unresolvable `$ref`s: each may hide a path item, parameter or body the document declares. */
  readonly unresolvedPathRefs: number
}

/** Declared operations of ONE parsed document with no repo around it (same reader as {@link readDeclaredSpecDocument}). */
export function declaredSpecDocumentOperations(root: Record<string, unknown>): readonly DeclaredSpecDocumentOperation[] {
  return readDeclaredSpecDocument(root, { kind: 'single_document' }).operations
}

/** Read one OpenAPI / Swagger document, following the local and relative-file `$ref`s `source` can resolve. */
export function readDeclaredSpecDocument(
  root: Record<string, unknown>,
  source: SpecDocumentSource,
): DeclaredSpecDocumentRead {
  const out: DeclaredSpecDocumentOperation[] = []
  const refs = new RefResolver()
  const documentMounts = resolveOpenApiServerMounts(root)
  // `paths` itself may be split out (`paths: { $ref: ./paths.yaml }`).
  const paths = refs.resolve({ root, source }, root.paths)
  for (const [rawPath, rawItem] of Object.entries(paths?.node ?? {})) {
    if (!paths || !isDeclaredRoutePathKey(rawPath)) continue
    // A Path Item may be a `$ref` (OpenAPI 3.1 `components/pathItems`, or its own file): read what it points at.
    const item = refs.resolve(paths.doc, rawItem)
    if (!item) continue
    const { doc, node: pathItem } = item
    const pathMounts = declaredServerMounts(pathItem) ?? documentMounts
    for (const [rawMethod, rawOp] of Object.entries(pathItem)) {
      const method = rawMethod.toUpperCase()
      if (!isHttpOperationMethodKey(rawMethod.toLowerCase())) continue
      // Splitting tools also reference single operations (`get: { $ref: ./get-user.yaml }`).
      const at = refs.resolve(doc, rawOp)
      if (!at) continue
      const op = at.node
      const mounts = declaredServerMounts(op) ?? pathMounts
      const routePath = joinOpenApiBasePrefix(mounts[0]?.basePrefix ?? '', rawPath)
      const params: DeclaredSpecParam[] = []
      for (const scope of [item, at]) {
        const list = scope.node.parameters
        for (const entry of Array.isArray(list) ? list : []) {
          const rec = refs.resolve(scope.doc, entry)?.node
          const name = typeof rec?.name === 'string' ? wireName(rec.name) : ''
          const location = typeof rec?.in === 'string' && Object.hasOwn(DECLARED_PARAM_LOCATIONS, rec.in)
            ? DECLARED_PARAM_LOCATIONS[rec.in] : undefined
          if (name && location) params.push({ name, location })
        }
      }
      const security = declaredSecurityOf(op.security !== undefined ? op.security : root.security)
      const body = extractOperationBody(refs, root, at.doc, op)
      const bodyFields = { bodyKeys: body.keys, bodyLocation: body.location }
      out.push({ rawPath, routePath, mounts, method, params, ...bodyFields, security })
    }
  }
  return { operations: out, unresolvedPathRefs: refs.unresolved.size }
}
