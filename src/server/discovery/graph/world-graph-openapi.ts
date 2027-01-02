/**
 * Schema-only OpenAPI/Swagger document primitives for repo-declared specs: deployment base-prefix
 * resolution and per-document declared operations (names/keys only — zero raw values, bodies, or secrets).
 */
import type { ParamLocation } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isHttpOperationMethodKey } from '../../core/http/openapi-document.ts'
import { bodyMayMissKeys, type DeclaredOperationBodyMedia, declaredOperationBodies } from './world-graph-openapi-body.ts'
import {
  asRecord, type DeclaredParamRead, type Located, RefResolver, type Resolution, type SpecDocumentSource, wireName,
} from './world-graph-openapi-refs.ts'
export type { DeclaredParamRead } from './world-graph-openapi-refs.ts'
// Structural spec test lives in core so remediation can share it without a discovery/graph import.
export { isOpenApiDocument } from '../../core/http/openapi-document.ts'

/** Resolution base for relative `servers[].url` values when no deployment origin is known (repo-declared specs). */
const ORIGINLESS_SERVER_BASE = 'http://openapi.invalid/'

const trimBasePrefix = (path: string): string => path.replace(/\/{2,}/g, '/').replace(/\/+$/, '')

/** OpenAPI 3 server URL with every `{name}` replaced by its declared `variables[name].default`; one without stays `{name}`. */
function substituteServerVariables(server: Record<string, unknown>, rawUrl: string): { readonly url: string; readonly missing: boolean } {
  const variables = asRecord(server.variables) ?? {}
  let missing = false
  const url = rawUrl.replace(/\{([^{}]*)\}/g, (whole, name: string) => {
    const value = asRecord(variables[name])?.default
    if (typeof value === 'string' || typeof value === 'number') return String(value)
    missing = true
    return whole
  })
  return { url, missing }
}

/**
 * Where one declared server deploys operations; `basePrefix` is the path prefix of every documented path (`''` when none).
 * `absolute`: an http(s) URL (variables substituted). `relative`: the serving origin, also Swagger 2 `basePath`.
 * `unknown_host`: an absolute URL whose host was not readable, so it may or may not be a target.
 */
export type OpenApiServerMount =
  | { readonly kind: 'absolute'; readonly origin: string; readonly basePrefix: string }
  | { readonly kind: 'relative'; readonly basePrefix: string }
  | { readonly kind: 'unknown_host'; readonly basePrefix: string }

/** Mount of a node whose servers resolve to nothing: the server root, on whatever origin the document attaches to. */
const ROOT_MOUNT: OpenApiServerMount = { kind: 'relative', basePrefix: '' }

/** Why a declared server's mount was not fully read. */
export type ServerMountGap =
  | 'variable_without_default'
  | 'unparseable_url'
  | 'non_http_scheme'
  | 'redacted_shape'
  | 'not_a_server_object'

/** One `servers[]` entry: its mount, only its path prefix (the host is unknown), or nothing. */
export type ServerMountReading =
  | { readonly kind: 'mounted'; readonly mount: OpenApiServerMount }
  | { readonly kind: 'prefix_only'; readonly basePrefix: string; readonly gap: ServerMountGap }
  | { readonly kind: 'unresolved'; readonly gap: ServerMountGap }

const unresolvedServer = (gap: ServerMountGap): ServerMountReading => ({ kind: 'unresolved', gap })

/** Read one `servers[]` entry (relative or absolute, variables substituted with their required `default`). */
function readServerMount(value: unknown): ServerMountReading {
  const server = asRecord(value)
  const rawUrl = server?.url
  if (!server || typeof rawUrl !== 'string') return unresolvedServer('not_a_server_object')
  const { url, missing } = substituteServerVariables(server, rawUrl)
  if (REDACTED_PLACEHOLDER_OPENERS.some(o => url.includes(o))) {
    const basePrefix = missing ? null : redactedServerPrefix(url)
    return basePrefix === null ? unresolvedServer('redacted_shape') : { kind: 'prefix_only', basePrefix, gap: 'redacted_shape' }
  }
  if (missing) {
    const basePrefix = unknownHostPrefix(url)
    const gap = 'variable_without_default'
    return basePrefix === null ? unresolvedServer(gap) : { kind: 'prefix_only', basePrefix, gap }
  }
  if (!URL.canParse(url, ORIGINLESS_SERVER_BASE)) return unresolvedServer('unparseable_url')
  const parsed = new URL(url, ORIGINLESS_SERVER_BASE)
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return unresolvedServer('non_http_scheme')
  const basePrefix = trimBasePrefix(parsed.pathname)
  if (!URL.canParse(url)) return { kind: 'mounted', mount: { kind: 'relative', basePrefix } }
  return { kind: 'mounted', mount: { kind: 'absolute', origin: parsed.origin, basePrefix } }
}

/**
 * Path prefix of an http(s) URL whose host alone holds variables without a default (`https://{region}.example.com/api`).
 * `null` when one may carry path text: it sits in the path, or ends the authority right after a name (`example.com{base}`).
 */
function unknownHostPrefix(url: string): string | null {
  // @syntactic-regex: rfc RFC 3986 §3 — scheme, authority and rest of an OpenAPI server URL template
  const parts = /^(?:https?:)?\/\/([^/?#]+)([^{}]*)$/i.exec(url)
  // @syntactic-regex: rfc RFC 3986 §3.2.2 — a host ending in a template variable glued to a name
  if (!parts || /[^.:-]\{[^{}]*\}$/.test(parts[1] ?? '')) return null
  return trimBasePrefix(new URL(`${ORIGINLESS_SERVER_BASE.slice(0, -1)}${parts[2] ?? ''}`).pathname)
}

/** The servers a node declares itself; `mounts` holds every distinct one that was read, in declared order. */
type DeclaredServers =
  | { readonly kind: 'undeclared' }
  | { readonly kind: 'declared'; readonly mounts: readonly OpenApiServerMount[]; readonly gaps: readonly ServerMountGap[] }

function declaredServers(node: Record<string, unknown>): DeclaredServers {
  if (!Array.isArray(node.servers) || node.servers.length === 0) return { kind: 'undeclared' }
  const mounts = new Map<string, OpenApiServerMount>()
  const gaps: ServerMountGap[] = []
  const add = (mount: OpenApiServerMount): void => {
    const key = `${mount.kind === 'absolute' ? mount.origin : mount.kind} ${mount.basePrefix}`
    if (!mounts.has(key)) mounts.set(key, mount)
  }
  for (const server of node.servers) {
    const reading = readServerMount(server)
    switch (reading.kind) {
      case 'mounted': add(reading.mount); break
      case 'prefix_only': add({ kind: 'unknown_host', basePrefix: reading.basePrefix }); gaps.push(reading.gap); break
      case 'unresolved': gaps.push(reading.gap); break
      default: assertNever(reading, 'ServerMountReading.kind')
    }
  }
  return { kind: 'declared', mounts: [...mounts.values()], gaps }
}

/** Effective mounts of a node (default first, never empty) and why any server it declares was not fully read. */
export interface ResolvedServerMounts {
  readonly mounts: readonly OpenApiServerMount[]
  readonly gaps: readonly ServerMountGap[]
}

/** A node's own servers, else `inherited`; servers that all read to nothing also inherit, and keep their gaps. */
function serverMountsOf(node: Record<string, unknown>, inherited: readonly OpenApiServerMount[]): ResolvedServerMounts {
  const own = declaredServers(node)
  if (own.kind === 'undeclared') return { mounts: inherited, gaps: [] }
  return { mounts: own.mounts.length > 0 ? own.mounts : inherited, gaps: own.gaps }
}

/**
 * Deployment mounts of the document: every OpenAPI 3 `servers[]` entry that was read, else the server root when it
 * declares servers, else the Swagger 2 `basePath`, else the server root.
 */
export function resolveOpenApiServerMounts(doc: Record<string, unknown>): ResolvedServerMounts {
  const { basePath } = doc
  const swagger2 = !(Array.isArray(doc.servers) && doc.servers.length > 0) && typeof basePath === 'string' && basePath.startsWith('/')
  return serverMountsOf(doc, [swagger2 ? { kind: 'relative', basePrefix: trimBasePrefix(basePath) } : ROOT_MOUNT])
}

/** Mounts attached to concrete origins; `rebound`: no server is known to attach, so an out-of-scope one moved. */
export interface PlacedServerMounts {
  readonly placed: readonly { readonly origin: string; readonly basePrefix: string }[]
  readonly rebound: boolean
}

/**
 * The ONE server-to-origin rule of every declared-spec ingest path. A server naming an origin `inScope` admits attaches
 * there; a relative one attaches to every target. An out-of-scope origin never receives a row: when no server is known to
 * attach, the first absolute server's path prefix alone is kept, on every target (a spec's placeholder / production host).
 * An unknown host may be any target, so its prefix is kept on each, but it never counts as a server known to attach.
 */
export function placeServerMounts(
  mounts: readonly OpenApiServerMount[],
  targets: readonly string[],
  inScope: (origin: string) => boolean,
): PlacedServerMounts {
  const attaches = (m: OpenApiServerMount): boolean => m.kind === 'relative' || (m.kind === 'absolute' && inScope(m.origin))
  const moved = mounts.some(attaches) ? undefined : mounts.find(m => m.kind === 'absolute')
  const placed = mounts.flatMap(mount => {
    const { basePrefix } = mount
    if (mount.kind === 'absolute' && mount !== moved) return inScope(mount.origin) ? [{ origin: mount.origin, basePrefix }] : []
    return targets.map(origin => ({ origin, basePrefix }))
  })
  return { placed, rebound: moved !== undefined }
}

/**
 * The path a `paths` key declares under its server: OpenAPI appends the key to the server URL. Only a key that already
 * carries the whole prefix stands as it is. A partial overlap (`/x/items` + `/items/{id}`) is a real repeated segment, so
 * this never folds one as `joinMountPath` does for candidates the live target still has to answer.
 */
function declaredRoutePath(basePrefix: string, rawPath: string): string {
  const key = rawPath.startsWith('/') ? rawPath : `/${rawPath}`
  return key === basePrefix || key.startsWith(`${basePrefix}/`) ? key : `${basePrefix}${key}`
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
    const routePath = declaredRoutePath(basePrefix, op.rawPath)
    return [`${origin} ${routePath}`, { origin, routePath } as PlacedDeclaredRoute]
  }))
  return { routes: [...routes.values()], rebound }
}

/** Openers of the host's redaction placeholders (`[persona:<handle>:secret]`, `[redacted]`) a scrubbed spec may carry. */
const REDACTED_PLACEHOLDER_OPENERS = ['[persona:', '[redacted'] as const

/**
 * Path prefix of a server URL a redaction placeholder replaced part of: never an origin, and a prefix only when one
 * placeholder stands in for the whole origin (`[persona:u1:secret]/api/v2`, `https://[redacted]/api/v2`) followed by a
 * clean `/path`; any other shape fails closed to `null` (a placeholder never becomes a path segment).
 */
function redactedServerPrefix(url: string): string | null {
  const open = url.indexOf('[')
  const close = url.indexOf(']', open)
  if (open !== url.lastIndexOf('[') || close < 0 || url.indexOf(']', close + 1) >= 0) return null
  const before = url.slice(0, open).toLowerCase()
  if (before !== '' && before !== 'http://' && before !== 'https://') return null
  const suffix = url.slice(close + 1)
  if (!suffix.startsWith('/') || suffix.startsWith('//') || !URL.canParse(suffix, ORIGINLESS_SERVER_BASE)) return null
  return trimBasePrefix(new URL(suffix, ORIGINLESS_SERVER_BASE).pathname)
}

/**
 * The ONE declared `in` -> request-parameter location mapping (OpenAPI 3 + Swagger 2 `formData`); `body` is read
 * through `bodies`. Every ingest path (project spec, repo route IR, runtime-served spec) reads `params` through it.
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
  /** Declared request bodies: one entry per media type and shape (`[]` when the operation declares none). */
  readonly bodies: readonly DeclaredOperationBodyMedia[]
  /** Whether `params` and `bodies` name every input it declares. */
  readonly paramRead: DeclaredParamRead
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

/** A `paths` member that names no route: a `^x-` specification extension, or the `$ref` of a split-out object. */
const isPathsAnnotationKey = (key: string): boolean => key === '$ref' || key.startsWith('x-')

/** What a declared-spec read could not resolve (counts and codes only). */
export interface DeclaredSpecReadGaps {
  /** Distinct unresolvable `$ref`s, per document: each may hide a path item, parameter or body the document declares. */
  readonly unresolvedPathRefs: number
  /** Operations whose request body may declare more keys than were read. */
  readonly incompleteBodies: number
  /** Distinct reasons a declared server was not fully read: its paths may be mounted at the wrong origin or prefix. */
  readonly serverMountGaps: readonly ServerMountGap[]
  /** `paths` keys refused as malformed routes (`isDeclaredRoutePathKey`): each hides the operations under it. */
  readonly refusedPathKeys: number
}

/** Declared operations of one document, and what it declares that nothing resolved. */
export interface DeclaredSpecDocumentRead extends DeclaredSpecReadGaps {
  readonly operations: readonly DeclaredSpecDocumentOperation[]
}

/** What an operation's own parameter replaces on its path item: the same `in` + `name`, or the one Swagger 2 body. */
function parameterIdentity(entry: Resolution): string | null {
  if (entry.kind === 'not_an_object') return null
  const { node } = entry
  if (node.in === 'body') return 'body'
  return typeof node.in === 'string' && typeof node.name === 'string' ? `${node.in}:${node.name}` : null
}

/**
 * The ONE parameter list of an operation: its path item's, minus those the operation declares itself, then its own. Each
 * is resolved and keeps the document that declares it, so a schema `$ref` inside it reads against the right file. An entry
 * that is no parameter object stays in the list: the operation declares something there nobody read.
 */
function effectiveParameters(refs: RefResolver, pathItem: Located, operation: Located): readonly Resolution[] {
  const declaredBy = ({ doc, node }: Located): Resolution[] => {
    const entries: readonly unknown[] = Array.isArray(node.parameters) ? node.parameters : [node.parameters ?? []].flat()
    return entries.map(entry => refs.resolve(doc, entry))
  }
  const own = declaredBy(operation)
  const replaced = new Set(own.map(parameterIdentity))
  const inherited = declaredBy(pathItem).filter(p => {
    const identity = parameterIdentity(p)
    return identity === null || !replaced.has(identity)
  })
  return [...inherited, ...own]
}

/** The slot of one non-body parameter; `null` when it has no usable name or location. */
function specParamOf({ node }: Located): DeclaredSpecParam | null {
  const name = typeof node.name === 'string' ? wireName(node.name) : ''
  const location = typeof node.in === 'string' && Object.hasOwn(DECLARED_PARAM_LOCATIONS, node.in)
    ? DECLARED_PARAM_LOCATIONS[node.in] : undefined
  return name && location ? { name, location } : null
}

/**
 * Every input the operation at `at` declares, its path item `item` included. The names and `paramRead` come from this one
 * read: each step that meets something it cannot name says `partial` itself, so nothing judges a finished list afterwards.
 */
function readOperationInputs(
  refs: RefResolver,
  root: Record<string, unknown>,
  item: Exclude<Resolution, { kind: 'not_an_object' }>,
  at: Exclude<Resolution, { kind: 'not_an_object' }>,
): Pick<DeclaredSpecDocumentOperation, 'params' | 'bodies' | 'paramRead'> {
  const params: DeclaredSpecParam[] = []
  const bodyParameters: Located[] = []
  let isWhole = item.kind === 'resolved' && at.kind === 'resolved'
  for (const entry of effectiveParameters(refs, item, at)) {
    if (entry.kind !== 'resolved') isWhole = false
    if (entry.kind === 'not_an_object') continue
    if (entry.node.in === 'body') {
      bodyParameters.push(entry)
      continue
    }
    const param = specParamOf(entry)
    if (param) params.push(param)
    else isWhole = false
  }
  const { bodies, read } = declaredOperationBodies(refs, root, at, bodyParameters)
  return { params, bodies, paramRead: isWhole ? read : 'partial' }
}

/** Read one OpenAPI / Swagger document, following the local and relative-file `$ref`s `source` can resolve. */
export function readDeclaredSpecDocument(
  root: Record<string, unknown>,
  source: SpecDocumentSource,
): DeclaredSpecDocumentRead {
  const out: DeclaredSpecDocumentOperation[] = []
  const refs = new RefResolver()
  const document = resolveOpenApiServerMounts(root)
  const serverMountGaps = new Set(document.gaps)
  let incompleteBodies = 0
  let refusedPathKeys = 0
  // `paths` itself may be split out (`paths: { $ref: ./paths.yaml }`).
  const paths = refs.resolve({ root, source }, root.paths)
  for (const [rawPath, rawItem] of Object.entries(paths.kind === 'not_an_object' ? {} : paths.node)) {
    if (paths.kind === 'not_an_object' || isPathsAnnotationKey(rawPath)) continue
    if (!isDeclaredRoutePathKey(rawPath)) {
      refusedPathKeys += 1
      continue
    }
    // A Path Item may be a `$ref` (OpenAPI 3.1 `components/pathItems`, or its own file): read what it points at.
    const item = refs.resolve(paths.doc, rawItem)
    if (item.kind === 'not_an_object') continue
    const { doc, node: pathItem } = item
    const path = serverMountsOf(pathItem, document.mounts)
    for (const gap of path.gaps) serverMountGaps.add(gap)
    for (const [rawMethod, rawOp] of Object.entries(pathItem)) {
      const method = rawMethod.toUpperCase()
      if (!isHttpOperationMethodKey(rawMethod.toLowerCase())) continue
      // Splitting tools also reference single operations (`get: { $ref: ./get-user.yaml }`).
      const at = refs.resolve(doc, rawOp)
      if (at.kind === 'not_an_object') continue
      const op = at.node
      const { mounts, gaps } = serverMountsOf(op, path.mounts)
      for (const gap of gaps) serverMountGaps.add(gap)
      const routePath = declaredRoutePath(mounts[0]?.basePrefix ?? '', rawPath)
      const security = declaredSecurityOf(op.security !== undefined ? op.security : root.security)
      const inputs = readOperationInputs(refs, root, item, at)
      if (inputs.bodies.some(body => bodyMayMissKeys(body.shape))) incompleteBodies += 1
      out.push({ rawPath, routePath, mounts, method, ...inputs, security })
    }
  }
  const gaps = { unresolvedPathRefs: refs.unresolved.size, incompleteBodies, serverMountGaps: [...serverMountGaps], refusedPathKeys }
  return { operations: out, ...gaps }
}
