/**
 * Host-attested disposable-object custody for local-lab `shared_explore` hops on unforkable databases.
 *
 * A shared explore hop must never destroy seeded `S_0` world state, but an object the run itself created over the wire
 * (a `POST` whose response the host recorded) is disposable: deleting or patching it cannot erase a seeded row. The
 * ledger records, per normalized origin:
 * - baseline IDs (monotone taint): seeded PKs / markers and every ID observed by a `GET`/`HEAD` `2xx` read before the
 *   run created it. A baseline ID is never disposable, even if a later create response echoes it;
 * - tainted collections: a read whose IDs the host could not see (a cut or undecodable body, a rounded big-integer ID)
 *   may have shown any row of its path, so a `200` / `202` there may name an existing row (find-or-create) and binds only
 *   an echoed round mint;
 * - created objects: `<collectionPath>/<resourceId>` bound only from a host-recorded create exchange.
 *
 * `lookup` fails closed (`not_disposable`) on any ambiguity: non-canonical paths, worker globs, nested concrete IDs
 * below the created object, and any baseline-tainted target ID.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { isConcreteApprovalIdSegment } from '../../../domain.ts'
import { normalizeOriginKey } from '../../approval-pattern.ts'
import { canonicalPathAndQuery } from '../../core/scope/policy.ts'

/** Host attestation stamped on a state-change approval context: is the target a run-created disposable object? */
export type DisposableTargetAttestation =
  | {
      readonly kind: 'disposable_run_created'
      readonly collectionPath: string
      readonly resourceId: string
      readonly createdByExchangeId: string
    }
  | { readonly kind: 'not_disposable' }

export const NOT_DISPOSABLE_TARGET: DisposableTargetAttestation = Object.freeze({
  kind: 'not_disposable',
})

/** Per-run custody port: a run either tracks disposable objects through one ledger or tracks none. */
export type RunDisposableObjectPort =
  | { readonly kind: 'tracked'; readonly ledger: RunDisposableObjectLedger }
  | { readonly kind: 'untracked' }

export const UNTRACKED_DISPOSABLE_OBJECTS: RunDisposableObjectPort = Object.freeze({
  kind: 'untracked',
})

/**
 * What the host could read of one response's object IDs. `inexactIds` = a self-ID number beyond the exact integer range
 * (its decoded value may name another row).
 */
export type ResponseIdReading =
  | { readonly kind: 'empty' }
  | { readonly kind: 'decoded'; readonly json: unknown; readonly inexactIds: boolean }
  | { readonly kind: 'opaque_binary' }
  | { readonly kind: 'unobserved'; readonly why: 'truncated' | 'undecodable' }

export interface DisposableReadExchange {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly response: ResponseIdReading
}

export interface DisposableCreateExchange {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly locationHeader: string | null
  readonly response: ResponseIdReading
  readonly exchangeId: string
  /** Host-minted canary values of the sending round (`victimCanary`). */
  readonly roundMints: readonly string[]
}

interface CreatedObject {
  readonly collectionPath: string
  readonly resourceId: string
  readonly createdByExchangeId: string
}

interface OriginCustody {
  readonly baselineIds: Set<string>
  /**
   * Every segment of a path that was read, of any shape (monotone): the last may be a row's ID, or only a word. Not the
   * ID of an object the run had created: tables count alike, so the next collection may hand out the same number.
   */
  readonly readSegments: Set<string>
  /** Every path that was read, and each path above it (monotone): what stood there before a create is not the run's. */
  readonly readPaths: Set<string>
  /** Collection paths read without seeing every ID (monotone). */
  readonly taintedCollections: Set<string>
  /** Keyed by `<collectionPath>/<resourceId>`. */
  readonly created: Map<string, CreatedObject>
}

/**
 * Primary self-ID keys of a JSON object (own properties only). Foreign keys (`ownerId`, `tenantId`, `orgId`, ...)
 * never name the object itself, so they never bind a created object.
 */
function isSelfIdKey(key: string): boolean {
  switch (key) {
    case 'id':
    case '_id':
    case 'uid':
    case 'uuid':
    case 'guid':
    case 'pk':
      return true
    default:
      return false
  }
}

/**
 * An ID under a self-ID key needs no familiar shape (`eb47467206` and a slug name an object as a UUID does), only to be
 * one path segment as it stands: anything else could name another path.
 */
function idValue(value: unknown): string | null {
  if (typeof value === 'string') {
    const segments = pathnameSegments(`/${value}`)
    return segments?.length === 1 && segments[0] === value ? value : null
  }
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return String(value)
  return null
}

function isJsonRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** Whatever `obj` holds under its own self-ID keys. */
const ownSelfIdFields = (obj: Record<string, unknown>): unknown[] =>
  Object.keys(obj)
    .filter(isSelfIdKey)
    .map(key => obj[key])

/** Self-ID values held directly by `obj` (own properties). */
const ownSelfIds = (obj: Record<string, unknown>): string[] =>
  ownSelfIdFields(obj).flatMap(value => idValue(value) ?? [])

/** Breadth-first walk over every JSON object in `root`, one object depth at a time (arrays are transparent). */
function objectLayers(root: unknown): Record<string, unknown>[][] {
  const layers: Record<string, unknown>[][] = []
  const seen = new Set<unknown>()
  let frontier: unknown[] = [root]
  while (frontier.length > 0) {
    const layer: Record<string, unknown>[] = []
    const next: unknown[] = []
    const visit = (value: unknown) => {
      if (typeof value !== 'object' || value === null || seen.has(value)) return
      seen.add(value)
      if (Array.isArray(value)) {
        value.forEach(visit)
        return
      }
      layer.push(value as Record<string, unknown>)
      next.push(...Object.values(value))
    }
    frontier.forEach(visit)
    if (layer.length > 0) layers.push(layer)
    frontier = next
  }
  return layers
}

/** Every self-ID value at any object depth (read taint). */
function allSelfIds(root: unknown): string[] {
  return objectLayers(root).flatMap(layer => layer.flatMap(ownSelfIds))
}

/**
 * Every object ID a decoded response served, verbatim and of any shape (a slug is an ID too): for exact comparison only.
 * A number the decode may have rounded names no object.
 */
export function servedObjectIdsOf(json: unknown): string[] {
  const fields = objectLayers(json).flatMap(layer => layer.flatMap(ownSelfIdFields))
  return fields.flatMap(value => {
    if (typeof value === 'string') return value === '' ? [] : [value]
    return Number.isSafeInteger(value) ? [String(value)] : []
  })
}

/** Does `obj` itself hold a self-ID number the JSON decode may have rounded? */
function holdsInexactSelfId(obj: Record<string, unknown>): boolean {
  return Object.entries(obj).some(
    ([key, v]) =>
      isSelfIdKey(key) && typeof v === 'number' && Math.abs(v) > Number.MAX_SAFE_INTEGER,
  )
}

/** The reading of a decoded response body, noting any self-ID number the JSON decode may have rounded. */
export function decodedIdReading(json: unknown): ResponseIdReading {
  const inexactIds = objectLayers(json).some(layer => layer.some(holdsInexactSelfId))
  return { kind: 'decoded', json, inexactIds }
}

/** The self-IDs a reading shows, and whether it may have shown others the host cannot name. */
function observedIds(response: ResponseIdReading): { ids: string[]; complete: boolean } {
  switch (response.kind) {
    case 'decoded':
      return { ids: allSelfIds(response.json), complete: !response.inexactIds }
    case 'empty':
    case 'opaque_binary':
      return { ids: [], complete: true }
    case 'unobserved':
      return { ids: [], complete: false }
    default:
      return assertNever(response, 'ResponseIdReading')
  }
}

/**
 * Every name `obj` gives itself: one object may hold a row number and a public ID side by side. `uid` is often the
 * owner's user ID, so it names the object only when no other key does.
 */
function ownNames(obj: Record<string, unknown>): string[] {
  const { uid, ...rest } = obj
  const names = ownSelfIds(rest)
  return names.length > 0 ? names : ownSelfIds({ uid })
}

/**
 * The created object's names: the self-IDs at the SHALLOWEST object depth holding any; the walk stops there. Fails
 * closed (none) when several objects at that depth hold different IDs (`{ item: {id}, owner: {id} }` is ambiguous). A
 * rounded ID counts as an ID the host cannot name: it stops the walk at its depth, and says nothing about a shallower
 * one.
 */
function shallowestSelfIds(root: unknown): string[] {
  for (const layer of objectLayers(root)) {
    if (layer.some(holdsInexactSelfId)) return []
    const holders = layer.filter(obj => ownSelfIds(obj).length > 0)
    if (holders.length === 0) continue
    if (holders.length === 1) return ownNames(holders[0]!)
    const ids = new Set(holders.flatMap(ownSelfIds))
    return ids.size === 1 ? [...ids] : []
  }
  return []
}

function pathnameSegments(pathAndQuery: string): string[] | null {
  const canonical = canonicalPathAndQuery(pathAndQuery)
  if (canonical === null) return null
  const cut = canonical.indexOf('?')
  const pathname = cut >= 0 ? canonical.slice(0, cut) : canonical
  const segments = pathname.split('/').filter(Boolean)
  if (segments.some(seg => seg.includes('*'))) return null
  return segments
}

const joinPath = (segments: readonly string[]) => `/${segments.join('/')}`

function isSuccessfulRead(method: string, status: number): boolean {
  const verb = method.toUpperCase()
  return (verb === 'GET' || verb === 'HEAD') && status >= 200 && status < 300
}

function isJsonCreateStatus(status: number): boolean {
  return status === 200 || status === 201 || status === 202
}

/** `200` / `202` never say a row was created: a find-or-create answers them with an existing one. */
function mayNameExistingRow(status: number): boolean {
  return status === 200 || status === 202
}

function isRedirectCreateStatus(status: number): boolean {
  return status === 302 || status === 303
}

/** Run-scoped ledger of host-attested, run-created disposable objects; disposed with the run. */
export class RunDisposableObjectLedger {
  readonly #origins = new Map<string, OriginCustody>()

  #custody(origin: string): OriginCustody {
    const key = normalizeOriginKey(origin)
    let custody = this.#origins.get(key)
    if (!custody) {
      custody = {
        ...{ baselineIds: new Set(), readSegments: new Set(), readPaths: new Set() },
        ...{ taintedCollections: new Set(), created: new Map() },
      }
      this.#origins.set(key, custody)
    }
    return custody
  }

  /**
   * Monotonically taints seeded PKs / markers on `origin`: a baseline ID is never disposable. IDs arrive in their exact
   * wire / SQL spelling (a decoded double would fold two distinct big-integer PKs into one key).
   */
  seedBaseline(origin: string, ids: Iterable<string>): void {
    const custody = this.#custody(origin)
    for (const id of ids) custody.baselineIds.add(id)
  }

  /**
   * A `GET`/`HEAD` `2xx` read taints every concrete path ID segment and every self-ID in the response as baseline,
   * except IDs the run already created on this origin (reading back a created object keeps it disposable). A response
   * whose IDs the host could not all see taints the read path as a collection.
   */
  recordReadExchange(exchange: DisposableReadExchange): void {
    if (!isSuccessfulRead(exchange.method, exchange.status)) return
    const custody = this.#custody(exchange.origin)
    const createdIds = new Set([...custody.created.values()].map(c => c.resourceId))
    const segments = pathnameSegments(exchange.pathAndQuery) ?? []
    const observed = observedIds(exchange.response)
    if (!observed.complete) custody.taintedCollections.add(joinPath(segments))
    for (const id of [...segments.filter(isConcreteApprovalIdSegment), ...observed.ids]) {
      if (!createdIds.has(id)) custody.baselineIds.add(id)
    }
    segments.forEach((segment, i) => {
      if (!createdIds.has(segment)) custody.readSegments.add(segment)
      custody.readPaths.add(joinPath(segments.slice(0, i + 1)))
    })
  }

  /**
   * Binds the object a `POST` created: a same-origin `Location` `<collection>/<id>` under the `POST` path, the
   * shallowest unambiguous response self-IDs, and any round mint echoed as a response self-ID. Never binds a
   * baseline-tainted ID, nor (round mints aside) a `200` / `202` answer in a tainted collection.
   */
  recordCreateExchange(exchange: DisposableCreateExchange): void {
    if (exchange.method.toUpperCase() !== 'POST') return
    const jsonStatus = isJsonCreateStatus(exchange.status)
    if (!jsonStatus && !isRedirectCreateStatus(exchange.status)) return
    const postSegments = pathnameSegments(exchange.pathAndQuery)
    if (postSegments === null) return
    const custody = this.#custody(exchange.origin)
    const bind = (collectionSegments: readonly string[], resourceId: string) => {
      // A parent ID named by the POST route itself (`POST /api/items/7/archive`) is never the created object.
      if (custody.baselineIds.has(resourceId) || postSegments.includes(resourceId)) return
      if (custody.readSegments.has(resourceId)) return
      const collectionPath = joinPath(collectionSegments)
      if (custody.readPaths.has(`${collectionPath}/${resourceId}`)) return
      const unseen =
        mayNameExistingRow(exchange.status) && custody.taintedCollections.has(collectionPath)
      if (unseen && !exchange.roundMints.includes(resourceId)) return
      custody.created.set(`${collectionPath}/${resourceId}`, {
        collectionPath,
        resourceId,
        createdByExchangeId: exchange.exchangeId,
      })
    }
    const located = this.#locatedObject(exchange, postSegments)
    if (located) bind(located.collection, located.resourceId)
    if (!jsonStatus || exchange.response.kind !== 'decoded') return
    const { json } = exchange.response
    for (const selfId of shallowestSelfIds(json)) bind(postSegments, selfId)
    if (exchange.roundMints.length === 0) return
    const echoed = new Set(allSelfIds(json))
    for (const mint of exchange.roundMints) {
      if (echoed.has(mint) && isConcreteApprovalIdSegment(mint)) bind(postSegments, mint)
    }
  }

  #locatedObject(
    exchange: DisposableCreateExchange,
    postSegments: readonly string[],
  ): { collection: string[]; resourceId: string } | null {
    if (exchange.locationHeader === null) return null
    let url: URL
    try {
      url = new URL(exchange.locationHeader, exchange.origin)
    } catch {
      return null
    }
    if (normalizeOriginKey(url.origin) !== normalizeOriginKey(exchange.origin)) return null
    const segments = pathnameSegments(`${url.pathname}${url.search}`)
    if (segments === null || segments.length <= postSegments.length) return null
    const resourceId = segments.at(-1)!
    // A `201` names what it created; a redirect may lead to any page.
    if (exchange.status !== 201 && !isConcreteApprovalIdSegment(resourceId)) return null
    const collection = segments.slice(0, -1)
    if (!postSegments.every((seg, i) => collection[i] === seg)) return null
    return { collection, resourceId }
  }

  /**
   * Attests `pathAndQuery` targets a run-created object: `<collectionPath>/<resourceId>` followed only by non-ID
   * action segments, with the resource ID not baseline-tainted. Anything else is {@link NOT_DISPOSABLE_TARGET}.
   */
  lookup(origin: string, pathAndQuery: string): DisposableTargetAttestation {
    const segments = pathnameSegments(pathAndQuery)
    if (segments === null) return NOT_DISPOSABLE_TARGET
    const custody = this.#origins.get(normalizeOriginKey(origin))
    if (!custody) return NOT_DISPOSABLE_TARGET
    for (let end = segments.length; end >= 1; end -= 1) {
      const created = custody.created.get(joinPath(segments.slice(0, end)))
      if (!created) continue
      const trailing = segments.slice(end)
      if (custody.baselineIds.has(created.resourceId)) return NOT_DISPOSABLE_TARGET
      if (trailing.some(seg => isConcreteApprovalIdSegment(seg) || custody.baselineIds.has(seg)))
        return NOT_DISPOSABLE_TARGET
      return { kind: 'disposable_run_created', ...created }
    }
    return NOT_DISPOSABLE_TARGET
  }
}
