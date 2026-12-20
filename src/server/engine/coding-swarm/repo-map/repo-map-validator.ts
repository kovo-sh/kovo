/**
 * Host validation of the Turn-0 repo map (`kovo-repo-map/v1`): the model's JSON is untrusted text, so every citation is
 * jailed and checked before anything reaches the plane.
 *
 *   - `validateRepoMapArtifact`: `null` when the document is not a `kovo-repo-map/v1` object with `routes` /
 *     `authFiles` / `highValue` arrays; otherwise every `RepoMapRef` must name a repo-relative path (no absolute path,
 *     no `..`, never a secret path: `isSecretWorkspacePath`) listed in `repo-files.txt` at a 1-based line within the
 *     file's line count. An invalid ref is dropped (a route / auth file / high-value row whose own anchor fails is
 *     dropped whole; an invalid guard or `principalFrom` ref alone); every drop counts in `refsDropped` and is listed
 *     with its reason in `droppedRefs`. Enum fields
 *     outside their closed set read `unknown`; a route without string `method` / `path` or boolean `stateChanging`
 *     drops (fail closed, never guessed). A document left with zero routes once jailed is `empty_routes` (an empty
 *     `routes: []` skeleton never publishes as a map).
 *   - `computeRepoMapCoverageGaps`: deterministic set differences over `METHOD /shape` keys (`normalizeRouteShape`
 *     folds every template parameter syntax to `{id}`), never an LLM judgment.
 */
import { normalizeRouteShape } from '../../../core/coverage/obligation-priority.ts'
import { isSecretWorkspacePath } from '../../../core/fs/secret-workspace-path.ts'
import {
  REPO_MAP_PRINCIPAL_SCOPE_SET,
  REPO_MAP_SCHEMA,
  REPO_MAP_TENANCY_MODEL_SET,
  type RepoMapArtifact,
  type RepoMapAuthFile,
  type RepoMapCoverageGaps,
  type RepoMapHighValue,
  type RepoMapRef,
  type RepoMapRoute,
  type RepoMapTenancy,
} from './repo-map-types.ts'

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

const stringOr = (v: unknown, fallback: string): string => (typeof v === 'string' ? v : fallback)

/** `v` when it is a member of the closed set, else `fallback` (never a guessed member). */
function oneOf<T extends string>(v: unknown, allowed: Readonly<Record<T, true>>, fallback: T): T {
  return typeof v === 'string' && Object.hasOwn(allowed, v) ? (v as T) : fallback
}

/** A repo-relative, non-secret path: never absolute (POSIX or drive-letter), never a `\` separator, never `..`. */
function isJailedRepoPath(file: string): boolean {
  if (file === '' || file.startsWith('/') || file.includes('\\')) return false
  if (file.length > 1 && file.charAt(1) === ':') return false
  return !isSecretWorkspacePath(file)
}

/**
 * One ref the jail dropped, as the model wrote it (the Turn-0 repair notice lists these so the model fixes its paths /
 * lines): `not_in_repo_files` (absolute, `..`, secret, or not listed in `repo-files.txt`), `line_out_of_range` (outside
 * `1..lineCount`), or `malformed` (no string `file` / integer `line`, or a route row missing `method` / `path` /
 * `stateChanging`).
 */
export type RepoMapDroppedRef =
  | { readonly reason: 'malformed' }
  | { readonly reason: 'not_in_repo_files'; readonly file: string; readonly line: number }
  | {
      readonly reason: 'line_out_of_range'
      readonly file: string
      readonly line: number
      readonly lineCount: number | null
    }

interface RefChecker {
  /** The jailed ref, or `null` (recorded as one drop). */
  ref(raw: unknown): RepoMapRef | null
  /** Record one malformed row as dropped. */
  drop(): null
  readonly dropped: readonly RepoMapDroppedRef[]
}

function refChecker(
  repoFiles: ReadonlySet<string>,
  lineCount: (rel: string) => number | null,
): RefChecker {
  const dropped: RepoMapDroppedRef[] = []
  const check = (raw: unknown): RepoMapRef | RepoMapDroppedRef => {
    if (!isRecord(raw)) return { reason: 'malformed' }
    const { file, line } = raw
    if (typeof file !== 'string' || typeof line !== 'number' || !Number.isInteger(line))
      return { reason: 'malformed' }
    if (!isJailedRepoPath(file) || !repoFiles.has(file))
      return { reason: 'not_in_repo_files', file, line }
    const lines = lineCount(file)
    return lines !== null && line >= 1 && line <= lines
      ? { file, line }
      : { reason: 'line_out_of_range', file, line, lineCount: lines }
  }
  return {
    ref(raw) {
      const r = check(raw)
      if ('reason' in r) {
        dropped.push(r)
        return null
      }
      return r
    },
    drop() {
      dropped.push({ reason: 'malformed' })
      return null
    },
    dropped,
  }
}

const refsOf = (raw: unknown, c: RefChecker): RepoMapRef[] =>
  Array.isArray(raw) ? raw.flatMap(r => c.ref(r) ?? []) : []

function routeOf(raw: unknown, c: RefChecker): RepoMapRoute | null {
  if (!isRecord(raw)) return c.drop()
  const { method, path, stateChanging } = raw
  if (typeof method !== 'string' || method === '' || typeof path !== 'string' || path === '')
    return c.drop()
  if (typeof stateChanging !== 'boolean') return c.drop()
  const handler = c.ref(raw.handler)
  if (handler === null) return null
  return {
    method: method.toUpperCase(),
    path,
    handler,
    guards: refsOf(raw.guards, c),
    stateChanging,
    principalScope: oneOf(raw.principalScope, REPO_MAP_PRINCIPAL_SCOPE_SET, 'unknown'),
  }
}

function authFileOf(raw: unknown, c: RefChecker): RepoMapAuthFile | null {
  const at = c.ref(isRecord(raw) ? raw.at : null)
  if (at === null || !isRecord(raw)) return null
  return { at, kind: stringOr(raw.kind, 'other'), note: stringOr(raw.note, '') }
}

function highValueOf(raw: unknown, c: RefChecker): RepoMapHighValue | null {
  const at = c.ref(isRecord(raw) ? raw.at : null)
  if (at === null || !isRecord(raw)) return null
  return { route: stringOr(raw.route, ''), why: stringOr(raw.why, ''), at }
}

function tenancyOf(raw: unknown, c: RefChecker): RepoMapTenancy {
  const t = isRecord(raw) ? raw : {}
  return {
    model: oneOf(t.model, REPO_MAP_TENANCY_MODEL_SET, 'unknown'),
    tenantKey: typeof t.tenantKey === 'string' && t.tenantKey !== '' ? t.tenantKey : null,
    principalFrom: refsOf(t.principalFrom, c),
    roles: Array.isArray(t.roles) ? t.roles.filter((r): r is string => typeof r === 'string') : [],
  }
}

/** A `kovo-repo-map/v1` document's jailed artifact: `valid` (>= 1 route) or `empty_routes` (0 routes, never published). */
type RepoMapValidation = {
  readonly kind: 'valid' | 'empty_routes'
  readonly artifact: RepoMapArtifact
  readonly refsDropped: number
  /** Every dropped ref in document order (`refsDropped === droppedRefs.length`). */
  readonly droppedRefs: readonly RepoMapDroppedRef[]
}

/**
 * Validate one untrusted repo-map document against the run's admitted repo files. `null` = not a `kovo-repo-map/v1`
 * document at all; otherwise the jailed artifact, the number of refs dropped (`repo_map.ref_dropped`) and whether any
 * route survived (`empty_routes`: `routes: []`, or every route row dropped).
 */
export function validateRepoMapArtifact(
  raw: unknown,
  repoFiles: ReadonlySet<string>,
  lineCount: (rel: string) => number | null,
): RepoMapValidation | null {
  if (!isRecord(raw) || raw.schema !== REPO_MAP_SCHEMA) return null
  const { routes, authFiles, highValue } = raw
  if (!Array.isArray(routes) || !Array.isArray(authFiles) || !Array.isArray(highValue)) return null
  const c = refChecker(repoFiles, lineCount)
  const artifact: RepoMapArtifact = {
    schema: REPO_MAP_SCHEMA,
    routes: routes.flatMap(r => routeOf(r, c) ?? []),
    authFiles: authFiles.flatMap(a => authFileOf(a, c) ?? []),
    tenancy: tenancyOf(raw.tenancy, c),
    highValue: highValue.flatMap(h => highValueOf(h, c) ?? []),
  }
  const kind = artifact.routes.length === 0 ? 'empty_routes' : 'valid'
  return { kind, artifact, refsDropped: c.dropped.length, droppedRefs: c.dropped }
}

/** The `METHOD /shape` key of one `METHOD /path` route string (`null` when it has no method / path pair). */
function repoMapRouteKey(methodAndPath: string): string | null {
  const at = methodAndPath.indexOf(' ')
  if (at <= 0) return null
  const path = methodAndPath.slice(at + 1).trim()
  if (path === '') return null
  return `${methodAndPath.slice(0, at).toUpperCase()} ${normalizeRouteShape(path)}`
}

const keySet = (routes: readonly string[]): Set<string> =>
  new Set(routes.flatMap(r => repoMapRouteKey(r) ?? []))

const countMissing = (from: ReadonlySet<string>, inSet: ReadonlySet<string>): number =>
  [...from].filter(k => !inSet.has(k)).length

/**
 * Deterministic route-set gaps over distinct `METHOD /shape` keys: `openapiRoutes` and `observedTemplates` are
 * `METHOD /path` strings (declared `openapi-routes.jsonl` rows, observed runtime templates).
 */
export function computeRepoMapCoverageGaps(
  artifact: RepoMapArtifact,
  openapiRoutes: readonly string[],
  observedTemplates: readonly string[],
): RepoMapCoverageGaps {
  const mapped = keySet(artifact.routes.map(r => `${r.method} ${r.path}`))
  const spec = keySet(openapiRoutes)
  const observed = keySet(observedTemplates)
  return {
    sourceOnly: countMissing(mapped, spec),
    specOnly: countMissing(spec, mapped),
    unobserved: countMissing(mapped, observed),
  }
}
