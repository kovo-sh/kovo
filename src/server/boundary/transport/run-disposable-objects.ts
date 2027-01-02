/**
 * Host-attested disposable-object custody for local-lab `shared_explore` hops on unforkable databases.
 *
 * A shared explore hop must never destroy seeded `S_0` world state, but an object the run itself created over the wire
 * (a `POST` whose response the host recorded) is disposable: deleting or patching it cannot erase a seeded row. The
 * ledger records, per normalized origin:
 * - baseline IDs (monotone taint): seeded PKs / markers and every ID observed by a `GET`/`HEAD` `2xx` read before the
 *   run created it. A baseline ID is never disposable, even if a later create response echoes it;
 * - tainted collections: a read whose IDs the host could not see (a cut or undecodable body, a rounded big-integer ID)
 *   may have shown any row of its path, so any answer there but a `201` may name an existing row (find-or-create) and
 *   binds only an echoed round mint;
 * - created objects: `<collectionPath>/<resourceId>` bound only from a host-recorded create exchange. One row may answer
 *   under several names (a row number, a public ID, its `Location`): they bind together or, if one was known, not at all.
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
  /** Every name bound for the same row, `resourceId` included: a baseline hit on one refuses them all. */
  readonly names: readonly string[]
}

interface ObjectAddress {
  readonly collection: readonly string[]
  readonly resourceId: string
}

/** One row a create answer may have created. All its names are judged together, never one by one. */
interface CreateClaim {
  /** What the row is called, verbatim (also a name no path can carry). */
  readonly names: readonly string[]
  /** Where the row can be written to. */
  readonly addresses: readonly ObjectAddress[]
  /** Every self-ID shown beside those names: perhaps another name of the row, perhaps its owner's. */
  readonly shown: readonly string[]
  /** A self-ID beside those names was rounded, so the host cannot tell which row it names. */
  readonly rounded: boolean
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
function isOnePathSegment(id: string): boolean {
  const segments = pathnameSegments(`/${id}`)
  return segments?.length === 1 && segments[0] === id
}

/** Whatever `obj` holds under its own self-ID keys. */
const ownSelfIdFields = (obj: Record<string, unknown>): unknown[] =>
  Object.keys(obj)
    .filter(isSelfIdKey)
    .map(key => obj[key])

/**
 * Self-IDs held directly by `obj`, verbatim and of any shape (a slug is an ID too). A number the decode may have rounded
 * names no object.
 */
const ownSelfIds = (obj: Record<string, unknown>): string[] =>
  ownSelfIdFields(obj).flatMap(value => {
    if (typeof value === 'string') return value === '' ? [] : [value]
    return Number.isSafeInteger(value) ? [String(value)] : []
  })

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

/** Every object ID a decoded response served, at any depth and verbatim: for exact comparison only. */
export function servedObjectIdsOf(json: unknown): string[] {
  return objectLayers(json).flatMap(layer => layer.flatMap(ownSelfIds))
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
      return { ids: servedObjectIdsOf(response.json), complete: !response.inexactIds }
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

interface AnsweredObject extends Pick<CreateClaim, 'names' | 'shown' | 'rounded'> {
  /** The one JSON object holding the names, when there is only one. */
  readonly holder: Record<string, unknown> | null
}

const NO_ANSWERED_OBJECT: AnsweredObject = { names: [], shown: [], rounded: false, holder: null }

/**
 * The created object: the self-IDs at the SHALLOWEST object depth holding any; the walk stops there. It has no names
 * when several objects at that depth hold different IDs (`{ item: {id}, owner: {id} }` is ambiguous). A rounded ID counts
 * as an ID the host cannot name: it stops the walk at its depth, and says nothing about a shallower one.
 */
function answeredObject(root: unknown): AnsweredObject {
  for (const layer of objectLayers(root)) {
    const shown = layer.flatMap(ownSelfIds)
    if (layer.some(holdsInexactSelfId)) return { names: [], shown, rounded: true, holder: null }
    if (shown.length === 0) continue
    const holders = layer.filter(obj => ownSelfIds(obj).length > 0)
    if (holders.length === 1) {
      const holder = holders[0]!
      return { names: ownNames(holder), shown, rounded: false, holder }
    }
    const ids = [...new Set(shown)]
    return { names: ids.length === 1 ? ids : [], shown, rounded: false, holder: null }
  }
  return NO_ANSWERED_OBJECT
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

/** Only a `201` says a row was created: a find-or-create answers `200` / `202`, or redirects, to an existing one. */
function mayNameExistingRow(status: number): boolean {
  return status !== 201
}

function isRedirectCreateStatus(status: number): boolean {
  return status === 302 || status === 303
}

const createdIdsOf = (custody: OriginCustody): ReadonlySet<string> =>
  new Set([...custody.created.values()].map(c => c.resourceId))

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
    const createdIds = createdIdsOf(custody)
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
   * shallowest unambiguous response self-IDs, and any round mint echoed as a response self-ID. The `Location` and the
   * body name one row, so they make one claim (see {@link RunDisposableObjectLedger.#settle}).
   */
  recordCreateExchange(exchange: DisposableCreateExchange): void {
    if (exchange.method.toUpperCase() !== 'POST') return
    const jsonStatus = isJsonCreateStatus(exchange.status)
    if (!jsonStatus && !isRedirectCreateStatus(exchange.status)) return
    const postSegments = pathnameSegments(exchange.pathAndQuery)
    if (postSegments === null) return
    const json = exchange.response.kind === 'decoded' ? exchange.response.json : undefined
    const answer = answeredObject(json)
    const { holder, ...claim } = answer
    const underPost = (ids: readonly string[]): ObjectAddress[] =>
      ids.filter(isOnePathSegment).map(resourceId => ({ collection: postSegments, resourceId }))
    const target = this.#locatedObject(exchange, postSegments)
    // `Location: /items/9/edit` beside `{ id: 9 }` is a page of the object, not another name of it.
    const located = target && !answer.names.some(n => target.collection.includes(n)) ? [target] : []
    const locatedNames = located.map(at => at.resourceId)
    this.#settle(exchange, postSegments, {
      ...claim,
      names: [...answer.names, ...locatedNames],
      addresses: [...located, ...(jsonStatus ? underPost(answer.names) : [])],
    })
    const mints = exchange.roundMints.filter(isConcreteApprovalIdSegment)
    if (!jsonStatus || mints.length === 0) return
    for (const obj of objectLayers(json).flat()) {
      const shown = ownSelfIds(obj)
      const echoed = mints.filter(mint => shown.includes(mint))
      this.#settle(exchange, postSegments, {
        names: [...ownNames(obj), ...echoed, ...(obj === holder ? locatedNames : [])],
        addresses: underPost(echoed),
        ...{ shown, rounded: holdsInexactSelfId(obj) },
      })
    }
  }

  /**
   * Binds every address of one claimed row, or none. A name the host knew before, or one the POST route itself holds
   * (`POST /api/items/7/archive`), means the row stood there already: its other names are then baseline too, so a later
   * answer showing only those cannot bind it either. Only a `201` or an echoed round mint says the row is new; without
   * one, any known or rounded ID shown beside the names refuses the row as well (`uid` may be its public ID). In a
   * tainted collection, any answer but a `201` binds round mints only.
   */
  #settle(
    exchange: DisposableCreateExchange,
    postSegments: readonly string[],
    claim: CreateClaim,
  ): void {
    const { names, addresses } = claim
    if (addresses.length === 0) return
    const custody = this.#custody(exchange.origin)
    const isMint = (id: string) => exchange.roundMints.includes(id)
    const saysNew = !mayNameExistingRow(exchange.status) || names.some(isMint)
    const known = (id: string) => custody.baselineIds.has(id) || custody.readSegments.has(id)
    const stoodBefore =
      names.some(id => known(id) || postSegments.includes(id)) ||
      addresses.some(at => custody.readPaths.has(joinPath([...at.collection, at.resourceId]))) ||
      (!saysNew && (claim.rounded || claim.shown.some(known)))
    if (stoodBefore) {
      const createdIds = createdIdsOf(custody)
      for (const id of names) {
        if (!createdIds.has(id) && !postSegments.includes(id)) custody.baselineIds.add(id)
      }
      return
    }
    const unseen =
      mayNameExistingRow(exchange.status) &&
      addresses.some(at => custody.taintedCollections.has(joinPath(at.collection)))
    const bound = addresses.filter(at => !unseen || isMint(at.resourceId))
    const boundNames = bound.map(at => at.resourceId)
    for (const { collection, resourceId } of bound) {
      custody.created.set(joinPath([...collection, resourceId]), {
        ...{ collectionPath: joinPath(collection), resourceId },
        ...{ createdByExchangeId: exchange.exchangeId, names: boundNames },
      })
    }
  }

  #locatedObject(
    exchange: DisposableCreateExchange,
    postSegments: readonly string[],
  ): ObjectAddress | null {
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
   * action segments, with no name of the object baseline-tainted. Anything else is {@link NOT_DISPOSABLE_TARGET}.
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
      const { names, ...target } = created
      if (names.some(name => custody.baselineIds.has(name))) return NOT_DISPOSABLE_TARGET
      if (trailing.some(seg => isConcreteApprovalIdSegment(seg) || custody.baselineIds.has(seg)))
        return NOT_DISPOSABLE_TARGET
      return { kind: 'disposable_run_created', ...target }
    }
    return NOT_DISPOSABLE_TARGET
  }
}
