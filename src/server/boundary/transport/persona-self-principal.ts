/**
 * Run-scoped self-principal ledger of every shared persona session: the server-minted principal ids each persona's own
 * responses attest, so the broker can tell a shared persona mutating ITS OWN principal (a password / key / MFA / email
 * rotation, deactivation or role change bricks or skews the session for every worker for the rest of the run) from one
 * mutating another principal (IDOR / BFLA evidence, admitted). No route vocabulary decides what a credential is: the
 * attested own principal id in the path is the whole signal, so any naming scheme or language is covered.
 *
 * Attestation is differential and framework-agnostic: an id becomes persona P's own principal id only when P and at
 * least one other persona `GET` the exact same path + query, each gets a `2xx` JSON object, and their top-level `id`
 * values differ (the endpoint answers relative to the CALLER, e.g. a current-identity read). An id the request itself
 * names (path segment or query value) is the requested resource, never the caller, so it is never learned. A value two
 * personas share is not caller-relative and is never learned either.
 *
 * Scope: an integer id is a per-table sequence value (row `2` exists in every collection). Once a read-back attests
 * the record's own collection (a read of a path naming the id whose top-level scalars agree with the caller-relative
 * read on every shared key, at least one of them persona-distinguishing) it only matches there, in a collection the
 * identity record's own top-level links name it in, or under a self-read parent. Until then it matches in every
 * collection except one the persona's OWN read of row `N` refutes: a record contradicting the identity on a
 * persona-distinguishing key and agreeing on none is another table's row (`/projects/1` of admin `1`), so its writes
 * reach the app. Links and self-read parents are never refuted. A non-integer (collection-unique) id matches anywhere.
 * The persona's own `POST` answered `201` with a new record of integer id `N` (not named by the request, not echoing
 * the identity) refutes the posted collection too: row `N` there was just created, so it is never the principal.
 */
import {
  type SharedPrincipalAddress,
  UNADDRESSED_SHARED_PRINCIPAL,
} from './broker-session-generations.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import { decodeURIComponentSafe } from '../../core/url/decode-uri-component.ts'
import type { CustodyHost } from './persona-custody-host.ts'

/**
 * The strict RFC 9110 §9.2.1 safe-method set of the persona principal shields (this own-principal mutation fence and
 * the admin-lane isolation veto): every other method is state-changing. `QUERY` is deliberately EXCLUDED (unlike
 * `core/http/method-semantics.ts` `isSafeMethod`): a body-carrying `QUERY` stays fenced.
 */
// @syntactic-regex: rfc RFC 9110 §9.2.1 safe methods — strict GET / HEAD / OPTIONS / TRACE
export const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE'])

/** One shared-persona exchange as the ledger sees it (a subset of the custody's `CustodyExchange`). */
export interface SelfPrincipalExchange {
  readonly runKey: string
  readonly handle: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly method: string
  readonly status: number
}

/** Every path segment (raw + decoded) and query value the request names. */
export function namedValues(pathAndQuery: string): Set<string> {
  const qi = pathAndQuery.indexOf('?')
  const path = qi >= 0 ? pathAndQuery.slice(0, qi) : pathAndQuery
  const out = new Set<string>()
  for (const seg of path.split('/')) if (seg) out.add(seg).add(decodeURIComponentSafe(seg))
  if (qi >= 0) for (const [, v] of new URLSearchParams(pathAndQuery.slice(qi + 1))) out.add(v)
  return out
}

declare const wireIdBrand: unique symbol

/**
 * A record id as a path names it: a string's decoded text or a number's exact {@link numeralText}, so `7.0` is `7` and a
 * 64-bit id past 2^53 is never rounded to a neighbouring principal's. Minted only by {@link recordOf}.
 */
type WireIdSpelling = string & { readonly [wireIdBrand]: true }

/**
 * A `2xx` JSON object read: its top-level scalar `id` plus every top-level scalar it attests, as JSON text (a number
 * is its exact {@link numeralText}).
 */
interface RecordRead {
  readonly id: WireIdSpelling
  /** The id verbatim as the body spelled it (`7.0` where `id` is `7`): a client may copy it into a path as is. */
  readonly verbatimId: string
  readonly scalars: ReadonlyMap<string, string>
}

/** One differentially attested own principal id and the collections its record is attested to live in. */
interface OwnPrincipal {
  /** The texts a path may name the id by: the id itself and every verbatim spelling its caller-relative reads gave. */
  readonly spellings: Set<string>
  /** The caller-relative read's top-level scalars (the record's identity for read-back matching). */
  readonly scalars: ReadonlyMap<string, string>
  /** Non-`id` keys of `scalars` whose value no peer persona's caller-relative read of the same path shares. */
  readonly distinguishing: Set<string>
  /** Read-back attested path prefixes (decoded, `/`-joined) directly followed by the id: the only narrowing scope. */
  readonly recordCollections: Set<string>
  /** Collections the persona's own read of row `id` refutes as another table (consulted only before a read-back). */
  readonly foreignCollections: Set<string>
  /** Collections a top-level link of the caller-relative read names the id in (always covered, never narrowing). */
  readonly linkedCollections: Set<string>
  /** Parent paths of the caller-relative reads that attested the id (e.g. `/api/users` for `/api/users/me`). */
  readonly selfReadParents: Set<string>
  /** Self-read parents already lazily read back at `<parent>/<id>` ({@link PersonaSelfPrincipalLedger.selfReadBackPath}). */
  readonly readBackTried: Set<string>
}

/**
 * The JSON object a body holds, every string / number leaf wire-spelled (`spelledJsonReading`); `null` for any other
 * body. A truncated, malformed or repeated-key body attests no single identifier, so nothing is learned from it.
 */
function jsonObject(body: string, mediaType: string): Record<string, unknown> | null {
  if (!/json/i.test(mediaType) || !body.trimStart().startsWith('{')) return null
  const parsed = parseWireJsonText(body)
  return parsed.kind === 'unique' ? plainObject(spelledJsonReading(parsed)) : null
}

const plainObject = (value: unknown): Record<string, unknown> | null =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null

/**
 * The text of a JSON numeral, with every spelling of one integer (`7.0`, `7e0`, `0.7E1`) read as its plain decimal digits
 * (`7`): a server that stores ids as doubles spells them so, while paths name the plain integer. Works on the digits, never
 * through a double, so nothing is rounded. A fraction, or a number past the double range, stays verbatim.
 */
function numeralText(numeral: string): string {
  if (!Number.isFinite(Number(numeral))) return numeral
  const [mantissa = '', exponent = '0'] = numeral.toLowerCase().split('e')
  const sign = mantissa.startsWith('-') ? '-' : ''
  const [whole = '', fraction = ''] = mantissa.slice(sign.length).split('.')
  const digits = whole + fraction
  let [start, end] = [0, digits.length]
  while (start < end && digits[start] === '0') start += 1
  while (end > start && digits[end - 1] === '0') end -= 1
  if (start === end) return '0'
  const point = whole.length + Number(exponent)
  return end > point ? numeral : sign + digits.slice(start, end).padEnd(point - start, '0')
}

/** The JSON text of a wire-spelled scalar: a number is its {@link numeralText}, so `1` and `"1"` stay distinct. */
function scalarText(leaf: unknown): string {
  const spelled = typeof leaf === 'string' ? readSpelledLeaf(leaf) : null
  return spelled?.valueType === 'json_number'
    ? numeralText(spelled.spelling)
    : JSON.stringify(spelled === null ? leaf : spelled.spelling)
}

/** The top-level `id` + scalars of a wire-spelled JSON object (`null` = no attested identifier). */
function recordOf(spelled: Record<string, unknown> | null): RecordRead | null {
  if (spelled === null) return null
  const leaf = typeof spelled.id === 'string' ? readSpelledLeaf(spelled.id) : null
  if (leaf === null || leaf.spelling === '') return null
  const verbatimId = leaf.spelling
  const id = (
    leaf.valueType === 'json_number' ? numeralText(verbatimId) : verbatimId
  ) as WireIdSpelling
  const scalars = new Map<string, string>()
  for (const [k, v] of Object.entries(spelled))
    if (v === null || typeof v !== 'object') scalars.set(k, scalarText(v))
  return { id, verbatimId, scalars }
}

/** Whether a request naming the values `named` ({@link namedValues}) asked for `record` itself. */
export function namesRecord(named: ReadonlySet<string>, record: RecordRead): boolean {
  return named.has(record.id) || named.has(record.verbatimId)
}

/**
 * The record a JSON body answers: the object itself, or the one object it wraps when that is its only member
 * (`{ "res": { "id": 1 } }`, `{ "data": { ... } }`). Beside other members an inner object may be anything the record
 * refers to (the user's team), so its id is never read. The ledger below learns from top-level records only.
 */
export function readRecord(body: string, mediaType: string): RecordRead | null {
  const parsed = jsonObject(body, mediaType)
  const own = recordOf(parsed)
  if (own !== null || parsed === null) return own
  const members = Object.values(parsed)
  return members.length === 1 ? recordOf(plainObject(members[0])) : null
}

/** The path prefix directly preceding every segment of `path` that is one of an id's `spellings` (`/` = the root). */
function collectionsNaming(path: string, spellings: ReadonlySet<string>): string[] {
  const out: string[] = []
  let prefix = ''
  for (const raw of path.split('/')) {
    if (!raw) continue
    const seg = decodeURIComponentSafe(raw)
    if (spellings.has(raw) || spellings.has(seg)) out.push(prefix || '/')
    prefix += `/${seg}`
  }
  return out
}

/** The decoded path of a request (query dropped; `/` = the root), or its parent with `parent`. */
function decodedPath(pathAndQuery: string, parent: boolean): string {
  const qi = pathAndQuery.indexOf('?')
  const segs = (qi >= 0 ? pathAndQuery.slice(0, qi) : pathAndQuery).split('/').filter(Boolean)
  if (parent) segs.pop()
  return `/${segs.map(decodeURIComponentSafe).join('/')}`
}

/** Collections the record's own top-level link values (absolute URL or rooted path) name its id in. */
function linkedCollections(record: RecordRead): string[] {
  const out: string[] = []
  const spellings = new Set([record.id, record.verbatimId])
  for (const encoded of record.scalars.values()) {
    const value: unknown = JSON.parse(encoded)
    if (typeof value !== 'string') continue
    const url = value.startsWith('/') ? URL.parse(value, 'http://link.invalid') : URL.parse(value)
    if (url?.protocol === 'http:' || url?.protocol === 'https:')
      out.push(...collectionsNaming(url.pathname, spellings))
  }
  return out
}

/**
 * Same record: every top-level scalar the read-back shares with the caller-relative read agrees, and at least one shared
 * key distinguishes the persona from its peers (a lookalike row sharing only common values never qualifies). Keys
 * only one side carries (computed fields of a current-identity read, extra columns of the record read) are neither
 * evidence for nor against.
 */
function readBackOf(own: OwnPrincipal, read: ReadonlyMap<string, string>): boolean {
  let distinguished = false
  for (const [k, v] of own.scalars) {
    const seen = read.get(k)
    if (seen === undefined) continue
    if (seen !== v) return false
    if (own.distinguishing.has(k)) distinguished = true
  }
  return distinguished
}

/**
 * Another table's row: the read contradicts the identity on a persona-distinguishing key and agrees on none (a row
 * sharing no distinguishing key, or agreeing on one, is no evidence either way).
 */
function foreignRowOf(own: OwnPrincipal, read: ReadonlyMap<string, string>): boolean {
  let contradicted = false
  for (const k of own.distinguishing) {
    const seen = read.get(k)
    if (seen === undefined) continue
    if (seen === own.scalars.get(k)) return false
    contradicted = true
  }
  return contradicted
}

/** Non-`id` keys of `own` whose value differs from every peer reader's value for that key. */
function distinguishingKeys(
  own: ReadonlyMap<string, string>,
  peers: readonly RecordRead[],
): Set<string> {
  const out = new Set<string>()
  for (const [k, v] of own) if (k !== 'id' && peers.every(p => p.scalars.get(k) !== v)) out.add(k)
  return out
}

/** A decimal integer id is a per-table sequence value: `2` names a different row in every collection. */
function collectionLocalId(id: WireIdSpelling): boolean {
  for (const c of id) if (c < '0' || c > '9') return false
  return id.length > 0
}

/**
 * Whether a path naming the own id in `named` collections targets the principal's record. A non-integer id (UUID,
 * prefixed, opaque) is unique across collections and matches anywhere. An integer id is collection-local: an attested
 * record collection, a linked collection or a self-read parent always matches; once a read-back attests the record
 * collection nothing else does; until then every collection matches except a refuted one (no evidence to scope by,
 * so the shared session stays protected; row `1` of a refuted collection is another table's row and is admitted).
 */
function targetsOwnRecord(
  id: WireIdSpelling,
  own: OwnPrincipal,
  named: readonly string[],
): boolean {
  if (!collectionLocalId(id)) return true
  const covered = [own.recordCollections, own.linkedCollections, own.selfReadParents]
  if (named.some(c => covered.some(scope => scope.has(c)))) return true
  if (own.recordCollections.size > 0) return false
  return named.some(c => !own.foreignCollections.has(c))
}

/** Whether `ancestor` is `path` itself or one of its parent paths (`/` is every path's ancestor). */
function ancestorOrSelf(ancestor: string, path: string): boolean {
  return ancestor === '/' || path === ancestor || path.startsWith(`${ancestor}/`)
}

/** The persona's own `POST` `201` creations of integer id `id`: posted collection -> created record scalars. */
function createdRows(
  created: ReadonlyMap<
    string,
    ReadonlyMap<string, ReadonlyMap<string, ReadonlyMap<string, string>>>
  >,
  selfKey: string,
  id: string,
): Iterable<[string, ReadonlyMap<string, string>]> {
  return created.get(selfKey)?.get(id) ?? []
}

/** A created row refutes its collection unless it reads back as the identity record (a `201` echoing the caller). */
function refuteCreated(
  own: OwnPrincipal,
  collection: string,
  row: ReadonlyMap<string, string>,
): void {
  if (!readBackOf(own, row)) own.foreignCollections.add(collection)
}

/** Leading tag of every own-principal refusal message. */
const OWN_PRINCIPAL_REFUSAL_TAG = 'OWN_PRINCIPAL_MUTATION_REFUSED'

export class PersonaSelfPrincipalLedger {
  /** `runKey\0origin\0pathAndQuery` -> persona handle -> the record that persona's `2xx` GET returned. */
  private readonly byPath = new Map<string, Map<string, RecordRead>>()
  /** `runKey\0handle` -> differentially attested own principal id -> its attested record scope. */
  private readonly selfIds = new Map<string, Map<WireIdSpelling, OwnPrincipal>>()
  /** `runKey\0handle` -> integer id -> posted collection -> the record the persona's own `POST` `201` created. */
  private readonly created = new Map<
    string,
    Map<string, Map<string, ReadonlyMap<string, string>>>
  >()
  private createdCount = 0
  private omitted = 0

  /** Whether another path / creation may be held; `false` emits the truncation telemetry (nothing is learned). */
  private withinBudget(held: number, host: Pick<CustodyHost, 'event'>): boolean {
    if (held < PERSONA_SESSION_KEEPER_LIMITS.maxTemplates) return true
    this.omitted += 1
    host.event('broker.persona_self_principal_truncated', 'Self-principal path budget reached.', {
      maxTemplates: PERSONA_SESSION_KEEPER_LIMITS.maxTemplates,
      omitted: this.omitted,
    })
    return false
  }

  /**
   * Record a persona's (any session) `2xx` GET; learn caller-relative ids once a peer persona read the same path. A
   * `POST` answered `201` with a new record refutes the posted collection for that integer id ({@link observeCreated}).
   */
  observe(
    x: SelfPrincipalExchange,
    response: { readonly body: string; readonly mediaType: string },
    host: Pick<CustodyHost, 'event'>,
  ): void {
    const method = x.method.toUpperCase()
    const created = method === 'POST' && x.status === 201
    if ((method !== 'GET' && !created) || x.status < 200 || x.status >= 300) return
    const record = recordOf(jsonObject(response.body, response.mediaType))
    if (record === null) return
    if (created) return this.observeCreated(x, record, host)
    if (namesRecord(namedValues(x.pathAndQuery), record)) return this.observeRecordRead(x, record)
    const key = `${x.runKey}\0${x.origin}\0${x.pathAndQuery}`
    let readers = this.byPath.get(key)
    if (!readers) {
      if (!this.withinBudget(this.byPath.size, host)) return
      readers = new Map()
      this.byPath.set(key, readers)
    }
    readers.set(x.handle, record)
    if (readers.size < 2) return
    const holders = new Map<string, number>()
    for (const r of readers.values()) holders.set(r.id, (holders.get(r.id) ?? 0) + 1)
    for (const [handle, r] of readers) {
      if (holders.get(r.id) !== 1) continue
      const selfKey = `${x.runKey}\0${handle}`
      const principals = this.selfIds.get(selfKey) ?? new Map<WireIdSpelling, OwnPrincipal>()
      const peers = [...readers].filter(([h]) => h !== handle).map(([, p]) => p)
      const known = principals.get(r.id)
      const own = known ?? {
        spellings: new Set<string>([r.id]),
        scalars: r.scalars,
        distinguishing: distinguishingKeys(r.scalars, peers),
        recordCollections: new Set<string>(),
        foreignCollections: new Set<string>(),
        linkedCollections: new Set<string>(),
        selfReadParents: new Set<string>(),
        readBackTried: new Set<string>(),
      }
      if (!known)
        for (const [c, row] of createdRows(this.created, selfKey, r.id)) refuteCreated(own, c, row)
      // A later peer sharing a once-distinguishing value demotes it (conservative: fewer read-backs qualify).
      if (known) {
        const still = distinguishingKeys(own.scalars, peers)
        for (const k of [...own.distinguishing]) if (!still.has(k)) own.distinguishing.delete(k)
      }
      own.spellings.add(r.verbatimId)
      own.selfReadParents.add(decodedPath(x.pathAndQuery, true))
      for (const c of linkedCollections(r)) own.linkedCollections.add(c)
      principals.set(r.id, own)
      this.selfIds.set(selfKey, principals)
    }
  }

  /**
   * The persona's own `POST` answered `201`: the integer-id record it returns is a NEW row of the posted collection, so
   * that collection is foreign for the id (held until the id is attested, applied to an attested one now). A record
   * the request names (a parent echo) or a non-integer id (unique across collections) teaches nothing.
   */
  private observeCreated(
    x: SelfPrincipalExchange,
    record: RecordRead,
    host: Pick<CustodyHost, 'event'>,
  ): void {
    if (!collectionLocalId(record.id) || namesRecord(namedValues(x.pathAndQuery), record)) return
    const selfKey = `${x.runKey}\0${x.handle}`
    const collection = decodedPath(x.pathAndQuery, false)
    const byId =
      this.created.get(selfKey) ?? new Map<string, Map<string, ReadonlyMap<string, string>>>()
    const rows = byId.get(record.id) ?? new Map<string, ReadonlyMap<string, string>>()
    if (!rows.has(collection)) {
      if (!this.withinBudget(this.createdCount, host)) return
      this.createdCount += 1
    }
    rows.set(collection, record.scalars)
    byId.set(record.id, rows)
    this.created.set(selfKey, byId)
    const own = this.selfIds.get(selfKey)?.get(record.id)
    if (own) refuteCreated(own, collection, record.scalars)
  }

  /**
   * A read of a path naming an attested own id that returns that same record attests the record's collection; the
   * persona's OWN read returning another table's row there refutes it (a peer's view may be masked, so never does).
   */
  private observeRecordRead(x: SelfPrincipalExchange, record: RecordRead): void {
    const qi = x.pathAndQuery.indexOf('?')
    const path = qi >= 0 ? x.pathAndQuery.slice(0, qi) : x.pathAndQuery
    const prefix = `${x.runKey}\0`
    for (const [selfKey, principals] of this.selfIds) {
      if (!selfKey.startsWith(prefix)) continue
      const own = principals.get(record.id)
      if (!own) continue
      const scope = readBackOf(own, record.scalars)
        ? own.recordCollections
        : selfKey === `${prefix}${x.handle}` && foreignRowOf(own, record.scalars)
          ? own.foreignCollections
          : null
      if (scope) for (const c of collectionsNaming(path, own.spellings)) scope.add(c)
    }
  }

  /**
   * Denial reason when any session of a persona sends a state-changing request naming the persona's OWN attested id
   * as a path segment of a collection its record may live in (`null` = admitted: another principal, a narrowed-away or
   * refuted collection's row, a safe method, or no attestation).
   */
  ownPrincipalMutationDenial(
    runKey: string,
    handle: string,
    method: string,
    pathname: string,
  ): string | null {
    if (SAFE_METHODS.has(method.toUpperCase())) return null
    const id = this.ownPrincipalNamedBy(`${runKey}\0${handle}`, pathname)
    if (id !== null)
      return (
        `${OWN_PRINCIPAL_REFUSAL_TAG}: ${method.toUpperCase()} ${pathname} mutates persona "${handle}"'s OWN principal (principal id ` +
        `${id}, attested by its own responses). Every session of the persona (shared, \`kovo-run --prove\` round ` +
        'and isolated `session` labels alike) logs into that ONE account, so a credential, email, role or status ' +
        'change there would brick or skew it for every worker for the rest of the run. Target another principal id ' +
        'for IDOR / BFLA evidence.'
      )
    return null
  }

  /**
   * The ONE lazy read-back path (`<selfReadParent>/<id>`) to `GET` as the persona before its own-principal veto refuses
   * a state-changing `pathname` that names an integer own id still unscoped (no attested record collection) in a
   * collection no link or self-read parent covers, or `null`. A self-read parent qualifies once per id, and only when it
   * is not an ancestor of a named collection (`/api` of `/api/me` would read `/api/<id>`, the namespace, not a table):
   * a sibling collection such as `/api/users` of `/api/users/me` holds the identity record itself. The read rides the
   * broker as any persona `GET` does ({@link observe}); a read-back attesting the record scopes the id before the veto is
   * judged, anything else leaves the veto standing. `untry`: the app was not asked, so the next write names it again.
   */
  selfReadBackPath(
    runKey: string,
    handle: string,
    method: string,
    pathname: string,
  ): { readonly path: string; readonly untry: () => void } | null {
    if (SAFE_METHODS.has(method.toUpperCase())) return null
    for (const [id, own] of this.selfIds.get(`${runKey}\0${handle}`) ?? []) {
      const named = collectionsNaming(pathname, own.spellings)
      if (named.length === 0 || own.recordCollections.size > 0 || !collectionLocalId(id)) continue
      if (!targetsOwnRecord(id, own, named)) continue
      if (named.some(c => own.linkedCollections.has(c) || own.selfReadParents.has(c))) continue
      for (const parent of own.selfReadParents) {
        if (own.readBackTried.has(parent) || named.some(c => ancestorOrSelf(parent, c))) continue
        own.readBackTried.add(parent)
        const path = `${parent.split('/').map(encodeURIComponent).join('/')}/${id}`
        return { path, untry: () => void own.readBackTried.delete(parent) }
      }
    }
    return null
  }

  /**
   * The first persona of `among` whose attested own principal id of run `runKey` `pathname` names in a collection its
   * record may live in: a hop reaches that persona's account whatever credential it carries. A path may name several
   * personas, so a caller protecting some of them passes them here and never filters the answer.
   */
  sharedPrincipalAddressedBy(
    runKey: string,
    pathname: string,
    among: ReadonlySet<string> | 'any_persona',
  ): SharedPrincipalAddress {
    const prefix = `${runKey}\0`
    for (const selfKey of this.selfIds.keys()) {
      if (!selfKey.startsWith(prefix)) continue
      const handle = selfKey.slice(prefix.length)
      if (among !== 'any_persona' && !among.has(handle)) continue
      if (this.ownPrincipalNamedBy(selfKey, pathname) !== null) return { kind: 'addressed', handle }
    }
    return UNADDRESSED_SHARED_PRINCIPAL
  }

  /** The attested own principal id of `selfKey` that `pathname` names in a collection its record may live in. */
  private ownPrincipalNamedBy(selfKey: string, pathname: string): WireIdSpelling | null {
    for (const [id, own] of this.selfIds.get(selfKey) ?? []) {
      const named = collectionsNaming(pathname, own.spellings)
      if (named.length > 0 && targetsOwnRecord(id, own, named)) return id
    }
    return null
  }

  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const store of [this.byPath, this.selfIds])
      for (const key of [...store.keys()]) if (key.startsWith(prefix)) store.delete(key)
    for (const [key, byId] of [...this.created]) {
      if (!key.startsWith(prefix)) continue
      for (const rows of byId.values()) this.createdCount -= rows.size
      this.created.delete(key)
    }
  }
}
