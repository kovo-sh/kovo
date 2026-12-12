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
 * Scope: an integer id is a per-table sequence value (row `2` exists in every collection), so it only narrows to the
 * collections its own record is attested to live in by a read-back: a read of a path naming the id that returns EVERY
 * top-level scalar of the caller-relative read, including one no peer persona shares. A top-level link naming the id
 * is never narrowing evidence (a related org / team row can carry the same integer), only extra coverage. Until a
 * read-back exists the integer id matches anywhere, exactly like a non-integer (collection-unique) id.
 */
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import { decodeURIComponentSafe } from '../../core/dedup/dedupe.ts'
import type { CustodyHost } from './persona-custody-host.ts'

/** One shared-persona exchange as the ledger sees it (a subset of the custody's `CustodyExchange`). */
export interface SelfPrincipalExchange {
  readonly runKey: string
  readonly handle: string
  readonly origin: string
  readonly pathAndQuery: string
  readonly method: string
  readonly status: number
}

/** RFC 9110 safe methods never rotate a credential. */
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE'])

/** Every path segment (raw + decoded) and query value the request names. */
function namedValues(pathAndQuery: string): Set<string> {
  const qi = pathAndQuery.indexOf('?')
  const path = qi >= 0 ? pathAndQuery.slice(0, qi) : pathAndQuery
  const out = new Set<string>()
  for (const seg of path.split('/')) if (seg) out.add(seg).add(decodeURIComponentSafe(seg))
  if (qi >= 0) for (const [, v] of new URLSearchParams(pathAndQuery.slice(qi + 1))) out.add(v)
  return out
}

/** A `2xx` JSON object read: its top-level scalar `id` plus every top-level scalar (JSON-encoded) it attests. */
interface RecordRead {
  readonly id: string
  readonly scalars: ReadonlyMap<string, string>
}

/** One differentially attested own principal id and the collections its record is attested to live in. */
interface OwnPrincipal {
  /** The caller-relative read's top-level scalars (the record's identity for read-back matching). */
  readonly scalars: ReadonlyMap<string, string>
  /** Non-`id` keys of `scalars` whose value no peer persona's caller-relative read of the same path shares. */
  readonly distinguishing: Set<string>
  /** Read-back attested path prefixes (decoded, `/`-joined) directly followed by the id: the only narrowing scope. */
  readonly recordCollections: Set<string>
  /** Collections a top-level link of the caller-relative read names the id in (always covered, never narrowing). */
  readonly linkedCollections: Set<string>
  /** Parent paths of the caller-relative reads that attested the id (e.g. `/api/users` for `/api/users/me`). */
  readonly selfReadParents: Set<string>
}

/** The top-level `id` + scalars of a JSON object body (`null` = no attested identifier). */
function readRecord(body: string, mediaType: string): RecordRead | null {
  if (!/json/i.test(mediaType) || !body.trimStart().startsWith('{')) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    // A truncated / non-JSON body attests no identifier; nothing is learned from it.
    return null
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
  const id = (parsed as Record<string, unknown>).id
  const value =
    typeof id === 'string' ? id : typeof id === 'number' && Number.isFinite(id) ? String(id) : ''
  if (value.length === 0) return null
  const scalars = new Map<string, string>()
  for (const [k, v] of Object.entries(parsed))
    if (v === null || typeof v !== 'object') scalars.set(k, JSON.stringify(v))
  return { id: value, scalars }
}

/** The path prefix directly preceding every segment of `path` that names `id` (`/` = the root). */
function collectionsNaming(path: string, id: string): string[] {
  const out: string[] = []
  let prefix = ''
  for (const raw of path.split('/')) {
    if (!raw) continue
    const seg = decodeURIComponentSafe(raw)
    if (raw === id || seg === id) out.push(prefix || '/')
    prefix += `/${seg}`
  }
  return out
}

/** The decoded parent path of a request path (query dropped; `/` = the root). */
function parentPath(pathAndQuery: string): string {
  const qi = pathAndQuery.indexOf('?')
  const segs = (qi >= 0 ? pathAndQuery.slice(0, qi) : pathAndQuery).split('/').filter(Boolean)
  segs.pop()
  return `/${segs.map(decodeURIComponentSafe).join('/')}`
}

/** Collections the record's own top-level link values (absolute URL or rooted path) name its id in. */
function linkedCollections(record: RecordRead): string[] {
  const out: string[] = []
  for (const encoded of record.scalars.values()) {
    const value: unknown = JSON.parse(encoded)
    if (typeof value !== 'string') continue
    const url = value.startsWith('/') ? URL.parse(value, 'http://link.invalid') : URL.parse(value)
    if (url?.protocol === 'http:' || url?.protocol === 'https:')
      out.push(...collectionsNaming(url.pathname, record.id))
  }
  return out
}

/**
 * Same record: the read-back carries every top-level scalar of the caller-relative read identically, and at least one
 * of them distinguishes the persona from its peers (a lookalike row sharing only common values never qualifies).
 */
function readBackOf(own: OwnPrincipal, read: ReadonlyMap<string, string>): boolean {
  if (own.distinguishing.size === 0) return false
  for (const [k, v] of own.scalars) if (read.get(k) !== v) return false
  return true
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
function collectionLocalId(id: string): boolean {
  for (const c of id) if (c < '0' || c > '9') return false
  return id.length > 0
}

/**
 * Whether a path naming the own id in `named` collections targets the principal's record. A non-integer id (UUID,
 * prefixed, opaque) is unique across collections and matches anywhere. An integer id is collection-local, so once
 * a read-back attests the record's own collection it only matches there, in a linked collection or under a self-read
 * parent (every carrier of the id stays covered); until then it matches anywhere (no evidence to scope by, so the
 * shared session stays protected).
 */
function targetsOwnRecord(id: string, own: OwnPrincipal, named: readonly string[]): boolean {
  if (!collectionLocalId(id) || own.recordCollections.size === 0) return true
  const covered = [own.recordCollections, own.linkedCollections, own.selfReadParents]
  return named.some(c => covered.some(scope => scope.has(c)))
}

export class PersonaSelfPrincipalLedger {
  /** `runKey\0origin\0pathAndQuery` -> persona handle -> the record that persona's `2xx` GET returned. */
  private readonly byPath = new Map<string, Map<string, RecordRead>>()
  /** `runKey\0handle` -> differentially attested own principal id -> its attested record scope. */
  private readonly selfIds = new Map<string, Map<string, OwnPrincipal>>()
  private omitted = 0

  /** Record a persona's (any session) `2xx` GET; learn caller-relative ids once a peer persona read the same path. */
  observe(
    x: SelfPrincipalExchange,
    response: { readonly body: string; readonly mediaType: string },
    host: Pick<CustodyHost, 'event'>,
  ): void {
    if (x.method.toUpperCase() !== 'GET' || x.status < 200 || x.status >= 300) return
    const record = readRecord(response.body, response.mediaType)
    if (record === null) return
    if (namedValues(x.pathAndQuery).has(record.id)) return this.observeRecordRead(x, record)
    const key = `${x.runKey}\0${x.origin}\0${x.pathAndQuery}`
    let readers = this.byPath.get(key)
    if (!readers) {
      if (this.byPath.size >= PERSONA_SESSION_KEEPER_LIMITS.maxTemplates) {
        this.omitted += 1
        host.event(
          'broker.persona_self_principal_truncated',
          'Self-principal path budget reached.',
          { maxTemplates: PERSONA_SESSION_KEEPER_LIMITS.maxTemplates, omitted: this.omitted },
        )
        return
      }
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
      const principals = this.selfIds.get(selfKey) ?? new Map<string, OwnPrincipal>()
      const peers = [...readers].filter(([h]) => h !== handle).map(([, p]) => p)
      const known = principals.get(r.id)
      const own = known ?? {
        scalars: r.scalars,
        distinguishing: distinguishingKeys(r.scalars, peers),
        recordCollections: new Set<string>(),
        linkedCollections: new Set<string>(),
        selfReadParents: new Set<string>(),
      }
      // A later peer sharing a once-distinguishing value demotes it (conservative: fewer read-backs qualify).
      if (known) {
        const still = distinguishingKeys(own.scalars, peers)
        for (const k of [...own.distinguishing]) if (!still.has(k)) own.distinguishing.delete(k)
      }
      own.selfReadParents.add(parentPath(x.pathAndQuery))
      for (const c of linkedCollections(r)) own.linkedCollections.add(c)
      principals.set(r.id, own)
      this.selfIds.set(selfKey, principals)
    }
  }

  /** A read of a path naming an attested own id that returns that same record attests the record's collection. */
  private observeRecordRead(x: SelfPrincipalExchange, record: RecordRead): void {
    const qi = x.pathAndQuery.indexOf('?')
    const path = qi >= 0 ? x.pathAndQuery.slice(0, qi) : x.pathAndQuery
    const prefix = `${x.runKey}\0`
    for (const [selfKey, principals] of this.selfIds) {
      if (!selfKey.startsWith(prefix)) continue
      const own = principals.get(record.id)
      if (!own || !readBackOf(own, record.scalars)) continue
      for (const c of collectionsNaming(path, record.id)) own.recordCollections.add(c)
    }
  }

  /**
   * Denial reason when any session of a persona sends a state-changing request naming the persona's OWN attested id
   * as a path segment of its own record's collection (`null` = admitted: another principal or another collection's
   * row, a safe method, or no attestation).
   */
  ownPrincipalMutationDenial(
    runKey: string,
    handle: string,
    method: string,
    pathname: string,
  ): string | null {
    if (SAFE_METHODS.has(method.toUpperCase())) return null
    const principals = this.selfIds.get(`${runKey}\0${handle}`)
    if (!principals) return null
    for (const [id, own] of principals) {
      const named = collectionsNaming(pathname, id)
      if (named.length === 0 || !targetsOwnRecord(id, own, named)) continue
      return (
        `Refused: ${method.toUpperCase()} ${pathname} mutates persona "${handle}"'s OWN principal (principal id ` +
        `${id}, attested by its own responses). Every session of the persona (shared, \`kovo-run --prove\` round ` +
        'and isolated `session` labels alike) logs into that ONE account, so a credential, email, role or status ' +
        'change there would brick or skew it for every worker for the rest of the run. Target another principal id ' +
        'for IDOR / BFLA evidence.'
      )
    }
    return null
  }

  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const store of [this.byPath, this.selfIds])
      for (const key of [...store.keys()]) if (key.startsWith(prefix)) store.delete(key)
  }
}
