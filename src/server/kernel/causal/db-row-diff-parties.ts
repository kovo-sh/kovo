/**
 * DJ-DBDIFF S9: the DB row-diff stage's ONE canonical party identity (`layer: kernel`; pure, sync, zero-I/O, zero-LLM,
 * zero route / table / column vocabulary). Every guard that asks "does this value, cell or exchange name a party?"
 * (`contrastNeutral`, `actorLinked`, `runQuietVeto`, `actorReadsRow`, `candidateDischarges`) reads the same
 * `PartyIdentities`, so no two guards drift on what an identity is:
 *  - `ids`: folded high-entropy ids (`isValidBaselineObjectId` checked before folding): the party's principal / tenant,
 *    the keys of the `s0` rows it holds, the peer's own-row key, and every high-entropy response leaf the application
 *    issued to it on the sealed run (an id minted for the party that it never sent);
 *  - `names`: its normalized principal and tenant handles;
 *  - `mailboxes` (veto-widening): every mailbox its `s0` text cells or served responses carry (`null`: one of its
 *    exchanges is not whole, so any mailbox may be its own: fail closed);
 *  - `ownMailboxes` (exemption-narrowing): ONLY the mailboxes its host-attested `s0` cells carry (empty when one of its
 *    exchanges is not whole). A response never attests a mailbox as the party's: it may echo a mailbox the party sent
 *    (a share by e-mail) or list another user's (a directory read).
 * The keys of a party's rows at low entropy (a serial `users.id = 42`) are no wire identity: a request's `{"status": 1}`
 * names nobody. A database cell naming one is judged by its catalog type (`db-row-actor-link.ts`).
 * A sender is a party only when it rides exactly one party's principal or tenant; a credentialed exchange with no
 * attested tenant, or one matching two parties, is `tenantless` (it may be any party's co-tenant).
 */
import { BROKER_OWNED_HEADERS, isSessionCaptureHeader } from '../../core/http/credential-headers.ts'
import {
  setCookieAttributes,
  setCookieEntries,
  setCookieExpiresAt,
} from '../../core/http/html-wire-codec.ts'
import type { DbRowObservation, HostDbRowSnapshotFact } from '../../host-db-snapshot-log.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { isMaskedWireValue } from '../support/request-credentials.ts'
import {
  foldSealedOutcome,
  outcomeIsRedirect,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { uniformSpanBits } from '../support/uniform-span-bits.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { extractMailboxes } from '../support/wire-identity-floor.ts'
import { bodyText, isCleanClientRejection } from './adapters/authz-causal-bridge-helpers.ts'
import { distinctValuePlanes, requestValuePlane, type WirePlaneValue } from './wire-value-planes.ts'

export const norm = (s: string): string => s.trim().toLowerCase()

/**
 * An object id spelling folded the way a lenient server lookup may resolve it: case-folded, every character that is not
 * a letter or digit dropped (a case-insensitive collation, a separator-less UUID). A high-entropy key never collides
 * under the fold by chance, so the fold only ever widens a veto (fail closed), never a credit.
 */
export function foldedId(s: string): string {
  const t = s.toLowerCase()
  let out = ''
  // `t[start..i)` is the open run of kept characters (`-1`: none): whole runs are copied, never single characters.
  let start = -1
  for (let i = 0; i < t.length;) {
    const c = t.charCodeAt(i)
    const ch = c < 128 ? null : String.fromCodePoint(t.codePointAt(i)!)
    const kept =
      ch === null ? (c >= 97 && c <= 122) || (c >= 48 && c <= 57) : ch !== ch.toUpperCase()
    if (kept && start < 0) start = i
    if (!kept && start >= 0) {
      out += t.slice(start, i)
      start = -1
    }
    i += ch === null ? 1 : ch.length
  }
  return start < 0 ? out : out + t.slice(start)
}

/** `v` is one decimal literal (`-1.50`), one number: its digits on either side of the point are no tokens of their own. */
export function isDecimalLiteral(v: string): boolean {
  const [whole, fraction, ...more] = (v.startsWith('-') ? v.slice(1) : v).split('.')
  const digits = (s: string | undefined): boolean =>
    s !== undefined && s !== '' && [...s].every(ch => ch >= '0' && ch <= '9')
  return digits(whole) && digits(fraction) && more.length === 0
}

/** Maximal letter / digit runs of `v`, case-folded (`foldedId` drops every other character); a decimal literal is one. */
function tokensOf(v: string): readonly string[] {
  if (isDecimalLiteral(v)) return [v]
  const out: string[] = []
  let run = ''
  for (const ch of v) {
    const kept = foldedId(ch)
    if (kept !== '') {
      run += kept
    } else if (run !== '') {
      out.push(run)
      run = ''
    }
  }
  return run === '' ? out : [...out, run]
}

/** The entropy a 96-bit object id (24 hex digits) carries, one bit short as every uniform draw is. */
const DELIMITER_FREE_BITS = 95
/** Letters and digits: the alphabet a folded id is laid out in when it is not hex. */
const ALPHANUMERIC = 36
/** The shortest all-digit id `isValidBaselineObjectId` admits (a snowflake). */
const SNOWFLAKE_DIGITS = 15

/**
 * A folded id long enough that no longer id contains it by chance (a UUID, a canary, an object id, a snowflake): it is
 * found anywhere, with no delimiter around it. A shorter handle (`office-1`) is only ever matched by its whole runs, or it
 * would be found inside its neighbour's (`office-10`).
 */
function delimiterFree(folded: string): boolean {
  const all = (alphabet: string): boolean => [...folded].every(ch => alphabet.includes(ch))
  if (all('0123456789')) return folded.length >= SNOWFLAKE_DIGITS
  const bits = uniformSpanBits(all(HEX) ? HEX.length : ALPHANUMERIC, folded.length)
  return bits !== null && bits >= DELIMITER_FREE_BITS
}

/**
 * `value` carries `token`: a high-entropy id (`delimiterFree`) anywhere under the fold (a separator-less or case-variant
 * spelling, fail closed), any other token only as one whole folded run or as its own whole letter / digit runs in one
 * contiguous stretch of `value`'s runs (`1` never inside `v1`, `12`, `1a` or the decimal `1.50`; QA c60-9315b78f21:
 * `org-1` in `org-1`, `/org_1/` or `org1`, never in `org-10` or `xorg-1`).
 */
export function carriesToken(value: string, token: string): boolean {
  const t = foldedId(token)
  // Every spelling below holds the folded token, so a value without it is refused before it is split.
  if (t === '' || !foldedId(value).includes(t)) return false
  if (isValidBaselineObjectId(token) && delimiterFree(t)) return true
  const [want, runs] = [tokensOf(token), tokensOf(value)]
  if (runs.includes(t)) return true
  for (let i = 0; i + want.length <= runs.length; i++)
    if (want.every((w, j) => runs[i + j] === w)) return true
  return false
}

/** The shortest id `isValidBaselineObjectId` admits: what is left beside an id may be a joined id from here on. */
const SHORTEST_OBJECT_ID = 8
const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'

/**
 * `rest`, what one run holds beside an id whose nearest character is `edge`, only lengthens the id's own word or counter
 * (the `0` of `office-10` beside `office-1`, the `back` of `backoffice-1`): the run spells a neighbour, not the id.
 */
const lengthens = (rest: string, edge: string): boolean =>
  rest !== '' &&
  rest.length < SHORTEST_OBJECT_ID &&
  [...rest].every(ch => isDigit(ch) === isDigit(edge))

/**
 * `value` carries the folded object id `id` in any spelling, joined to another id with no delimiter included (fail
 * closed: for vetoes alone). Only a word-and-counter handle (`office-1`: letters and digits meet once) has neighbours that
 * contain it (`lengthens`); an id that is `delimiterFree`, that mixes letters and digits any further, or that is grouped
 * letters or digits alone (`1234-5678`, whose joined twin's first group is as short as a counter) is found anywhere.
 */
function carriesFoldedId(value: string, folded: string, id: string): boolean {
  if (id === '' || !folded.includes(id)) return false
  const turns = [...id].filter((ch, i) => i > 0 && isDigit(ch) !== isDigit(id[i - 1]!)).length
  if (turns !== 1 || delimiterFree(id)) return true
  const runs = tokensOf(value)
  const text = runs.join('')
  const edges = [0]
  for (const run of runs) edges.push(edges.at(-1)! + run.length)
  for (let at = text.indexOf(id); at >= 0; at = text.indexOf(id, at + 1)) {
    const end = at + id.length
    const before = text.slice(
      edges.findLast(e => e <= at),
      at,
    )
    const after = text.slice(
      end,
      edges.find(e => e >= end),
    )
    if (!lengthens(before, id[0]!) && !lengthens(after, id.at(-1)!)) return true
  }
  return false
}

/** `value` carries the object id `token` in any spelling (`carriesFoldedId`); a token that is no object id never. */
export const carriesObjectId = (value: string, token: string): boolean =>
  isValidBaselineObjectId(token) && carriesFoldedId(value, foldedId(value), foldedId(token))

/** A host persona's normalized custody (a row owner, the probe's actor, a discharging peer). */
export interface Owner {
  readonly principal: string
  readonly tenant: string
}
/** A party of the judged bracket; the discharging peer carries the key of the own row its `peerOwn` ran on. */
export type Party =
  | { readonly role: 'owner'; readonly principal: string; readonly tenant: string }
  | { readonly role: 'actor'; readonly principal: string; readonly tenant: string }
  | {
      readonly role: 'peer'
      readonly principal: string
      readonly tenant: string
      readonly ownPk: string
    }
export type PartyRole = Party['role']
export interface PartyIdentities {
  readonly ids: readonly string[]
  readonly names: ReadonlySet<string>
  /** Veto-widening: owned `s0` cells and served response mailboxes (`null`: a lossy wire, any mailbox). */
  readonly mailboxes: ReadonlySet<string> | null
  /** Exemption-narrowing: ONLY the host-attested `s0` cells this party holds (empty on a lossy wire). */
  readonly ownMailboxes: ReadonlySet<string>
}
export type Sender =
  | { readonly kind: 'party'; readonly party: Party }
  | { readonly kind: 'tenantless' }
  | { readonly kind: 'credential_free' }
  | { readonly kind: 'stranger' }

/**
 * P2-2A2 (`P0-05`): how a party is matched. `principal_or_tenant` (cross-tenant brackets): its principal OR tenant, a
 * cross-namespace match only widening a veto (fail closed). `principal_only` (`intra_tenant_role`): its principal alone,
 * so a same-tenant actor and owner never collapse into one party (nor a sender of their shared tenant into `tenantless`).
 */
export type PartyMatchScope = 'principal_or_tenant' | 'principal_only'

/** `row` is held by `who` under `scope` (`PartyMatchScope`). */
export const holds = (
  row: DbRowObservation,
  who: Owner,
  scope: PartyMatchScope = 'principal_or_tenant',
): boolean =>
  row.owner.kind === 'owned' &&
  (norm(row.owner.principal) === who.principal ||
    (scope === 'principal_or_tenant' && norm(row.owner.tenant) === who.tenant))

/**
 * Who sent `arm` among `parties` under `scope` (module doc). Under `principal_only` a sender of a party's tenant with no
 * attested principal may be any of its co-tenant parties: `tenantless` (fail closed), never a `stranger`.
 */
export function senderOf(
  arm: CustodyArm,
  parties: readonly Party[],
  scope: PartyMatchScope = 'principal_or_tenant',
): Sender {
  const f = arm.fact
  if (f.isAnonymous) return { kind: 'credential_free' }
  if (f.tenant === null) return { kind: 'tenantless' }
  const [principal, tenant] = [
    f.canonicalActor === null ? null : norm(f.canonicalActor),
    norm(f.tenant),
  ]
  const byTenant = (p: Party): boolean => scope === 'principal_or_tenant' && p.tenant === tenant
  const hits = parties.filter(p => p.principal === principal || byTenant(p))
  if (hits.length === 0)
    return principal === null && parties.some(p => p.tenant === tenant)
      ? { kind: 'tenantless' }
      : { kind: 'stranger' }
  return hits.length === 1 ? { kind: 'party', party: hits[0]! } : { kind: 'tenantless' }
}

/** The same decoded operation on the same origin (bound through the one evidence-binding layer). */
export const sameOperation = (a: CustodyArm, b: CustodyArm): boolean =>
  bindEvidence([
    operationRequirement(a.fact, b.fact),
    { dimension: 'origin', claim: a.fact.origin, citation: b.fact.origin },
  ]).bound

/** The request headers a replay may not vary: every name outside session capture and broker custody (lowercased). */
function shapingHeaders(arm: CustodyArm): ReadonlyMap<string, string> | null {
  const out = new Map<string, string>()
  for (const [name, value] of Object.entries(arm.fact.requestHeaders)) {
    const lower = name.trim().toLowerCase()
    if (isSessionCaptureHeader(lower) || BROKER_OWNED_HEADERS.has(lower)) continue
    // Two spellings of one header name never fold to a single reading (fail closed).
    if (out.has(lower)) return null
    out.set(lower, value)
  }
  return out
}

/** The sorted request `Cookie` names `arm` carried (`null`: the header plane is not observed). */
function cookieNames(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const lines = p.view.wireHeaders(arm.ref, 'request', 'cookie')
  if ('kind' in lines) return null
  const names = lines.flatMap(l =>
    p.view
      .read(l)
      .split(';')
      .map(pair => pair.split('=')[0]!.trim())
      .filter(name => name.length > 0),
  )
  return JSON.stringify(names.sort())
}

/**
 * Whether the answer mints no credential (the contract of `adapters/temporal-revocation-adapter.ts` `mintsNoCredential`):
 * its sealed header plane records no `Set-Cookie` (a cookie only broker custody saw rotate, such as `csrftoken`, never
 * refuses), or it only sends back cookies `arm` itself sent, each under its own name with its value unchanged (a rolling
 * session's new expiry). For a recorded line, broker custody decides by value HMAC when it sealed any `Set-Cookie`, one
 * for every line; else the sealed `Cookie` and `Set-Cookie` values do. A cleared, renamed, changed, masked or unread
 * cookie is no such answer, nor is a line whose comma may fold a second cookie. Without custody an `Expires` that decides
 * the expiry is silent too: the kernel has no clock, and a deletion may resend the value it drops (a redeemed invite).
 */
function mintsNoCredential(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const wire = p.view.wireHeaders(arm.ref, 'response', 'set-cookie')
  if ('kind' in wire) return false
  if (wire.length === 0) return true
  const entries = wire.flatMap(l => setCookieEntries(p.view.read(l)))
  if (entries.some(segments => segments.length !== 1)) return false
  const lines = entries.flat()
  const sealed = arm.fact.wireAuthCustody?.setCookieTransitions ?? []
  if (sealed.length > 0) {
    const held = arm.fact.wireAuthCustody?.wireCredentialAtoms ?? []
    return (
      sealed.length >= lines.length &&
      sealed.every(
        t =>
          t.kind === 'minted' &&
          held.some(
            a => a.carrier === 'cookie' && a.name === t.name && a.valueHmac === t.valueHmac,
          ),
      )
    )
  }
  const cookies = p.view.wireHeaders(arm.ref, 'request', 'cookie')
  if ('kind' in cookies || lines.length === 0) return false
  const sent = new Set(cookies.flatMap(c => p.view.read(c).split(';')).map(pair => pair.trim()))
  return lines.every(line => {
    const cookie = setCookieAttributes(line)
    if (cookie === null || cookie.value === '' || isMaskedWireValue(cookie.value)) return false
    // Only a positive `Max-Age` moves with the clock; a deletion and a fixed date read the same at any time.
    const expiry = setCookieExpiresAt(cookie, 0)
    if (expiry !== undefined && expiry === setCookieExpiresAt(cookie, 1)) return false
    return sent.has(`${cookie.name}=${cookie.value}`)
  })
}

/**
 * How a re-send's response may settle, minting no credential (`mintsNoCredential`): `in_place` (a byte replay: a sealed
 * non-redirect) or `as_of` (a rotated re-send: redirects only where `of` redirected too).
 */
export type ReplaySettle = 'in_place' | 'as_of'

function settles(p: FactEvidenceProjection, arm: CustodyArm, of: CustodyArm, how: ReplaySettle) {
  const outcome = foldSealedOutcome(p.view, arm.ref)
  if (outcome.kind === 'unsealed') return false
  if (!mintsNoCredential(p, arm)) return false
  if (!outcomeIsRedirect(outcome.outcome)) return true
  if (how === 'in_place') return false
  const ref = foldSealedOutcome(p.view, of.ref)
  return ref.kind !== 'unsealed' && outcomeIsRedirect(ref.outcome)
}

/**
 * `arm` re-sends `of`'s request shape: `of`'s own principal and sealed tenant (never a co-tenant) sent its operation on
 * the exact origin and method, with a whole request body on both sides, equal values on every request header outside
 * session capture and broker custody and the same request cookie names, settling `how`. Returns both requests'
 * path-and-query and whole bodies (`arm`'s first) for the caller's byte judgment; `null`: the shape differs.
 */
export function replayRequests(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  of: CustodyArm,
  how: ReplaySettle,
): {
  readonly path: readonly [string, string]
  readonly body: readonly [string, string]
} | null {
  const [a, b] = [arm.fact, of.fact]
  if (a.exchangeId === b.exchangeId) return null
  if (a.canonicalActor === null || b.canonicalActor === null) return null
  if (norm(a.canonicalActor) !== norm(b.canonicalActor)) return null
  if (a.tenant === null || b.tenant === null || norm(a.tenant) !== norm(b.tenant)) return null
  if (!settles(p, arm, of, how)) return null
  const cookies = cookieNames(p, arm)
  if (cookies === null || cookies !== cookieNames(p, of)) return null
  const sameTarget = sameOperation(arm, of) && a.origin === b.origin && a.method === b.method
  if (!sameTarget) return null
  const [bodyA, bodyB] = [bodyText(p, arm, 'request'), bodyText(p, of, 'request')]
  if (bodyA === null || bodyB === null) return null
  const [ha, hb] = [shapingHeaders(arm), shapingHeaders(of)]
  const headersEqual =
    ha !== null &&
    hb !== null &&
    ha.size === hb.size &&
    [...ha].every(([name, value]) => hb.get(name) === value)
  return headersEqual ? { path: [a.pathAndQuery, b.pathAndQuery], body: [bodyA, bodyB] } : null
}

/**
 * `arm` is a byte-exact replay of `of`: it re-sends `of`'s request shape (`replayRequests`) on the exact
 * path-and-query with a byte-equal request body, answered with no redirect and no minted credential. It is the judged claim
 * itself, never a grant: a follow / join smuggled in a body field, a shaping header or a cookie differs.
 */
export function byteReplay(p: FactEvidenceProjection, arm: CustodyArm, of: CustodyArm): boolean {
  const r = replayRequests(p, arm, of, 'in_place')
  return r !== null && r.path[0] === r.path[1] && r.body[0] === r.body[1]
}

/**
 * `arm`'s whole sealed wire, request and response value leaves (`null`: a side is not whole). A value a page repeats
 * is listed once (`distinctValuePlanes`): every reader asks whether some leaf carries a value, never how many do.
 */
export function wholeWire(arm: CustodyArm): {
  readonly request: readonly WirePlaneValue[]
  readonly response: readonly WirePlaneValue[]
} | null {
  const view = sealFactCustodyView([arm.fact])
  if (view === null) return null
  const { request, response } = distinctValuePlanes(view, arm.fact)
  if (request.kind !== 'complete' || response.kind !== 'complete') return null
  return { request: request.values, response: response.values }
}

/** One arm's whole wire beside every value of either side under the fold (`foldedId`). */
interface ArmWire {
  readonly request: readonly WirePlaneValue[]
  readonly response: readonly WirePlaneValue[]
  readonly folded: readonly string[]
}
/** Reads an arm's `ArmWire` (`null`: a side is not whole), each arm decoded and folded once per reader. */
export type WireReader = (arm: CustodyArm) => ArmWire | null

/** `arm`'s `ArmWire`, decoded and folded afresh. */
function armWire(arm: CustodyArm): ArmWire | null {
  const w = wholeWire(arm)
  return w && { ...w, folded: [...w.request, ...w.response].map(v => foldedId(v.value)) }
}

/**
 * A fresh `WireReader` for a step that reads arms more than once. Its memo lives only as long as the one evaluation
 * step that made it (never module state), and a sealed arm never changes, so it reads exactly what `armWire` reads.
 */
export function wireReader(): WireReader {
  const known = new Map<CustodyArm, ArmWire | null>()
  return arm => {
    const seen = known.get(arm)
    if (seen !== undefined) return seen
    const wire = armWire(arm)
    known.set(arm, wire)
    return wire
  }
}

/** Which of a fixed set of folded ids folded texts contain. */
interface IdFinder {
  readonly anyIn: (text: string) => boolean
  readonly allIn: (texts: readonly string[]) => ReadonlySet<string>
}

/** The code units one id is indexed on: 8 shifts by 4 bits fill the 32-bit rolling hash, so older ones fall out. */
const GRAM = 8
const rolled = (h: number, c: number): number => (h << 4) ^ c

/**
 * An `IdFinder` over `ids`, exactly `text.includes(id)` per id in one pass of `text`: each id is indexed by the hash of
 * its first `GRAM` code units, a hash met in `text` is only a candidate and `startsWith` decides. A shorter id, or a
 * lone one, is looked up directly.
 */
function idFinder(ids: readonly string[]): IdFinder {
  const distinct = [...new Set(ids)]
  const indexed = (id: string): boolean => distinct.length > 1 && id.length >= GRAM
  const direct = distinct.filter(id => !indexed(id))
  const byHash = new Map<number, string[]>()
  for (const id of distinct) {
    if (!indexed(id)) continue
    let h = 0
    for (let i = 0; i < GRAM; i += 1) h = rolled(h, id.charCodeAt(i))
    const same = byHash.get(h)
    if (same === undefined) byHash.set(h, [id])
    else same.push(id)
  }
  // A one-byte-per-slot sieve (>= 16 slots per hash) in front of the map: most positions of a text stop here.
  const bits = Math.max(8, 36 - Math.clz32(byHash.size))
  const slot = (h: number): number => Math.imul(h, 0x9e3779b1) >>> (32 - bits)
  const sieve = new Uint8Array(2 ** bits)
  for (const h of byHash.keys()) sieve[slot(h)] = 1
  /** Visits every id `text` contains (repeats included) until `visit` returns `true`. */
  const scan = (text: string, visit: (id: string) => boolean): boolean => {
    for (const id of direct) if (text.includes(id) && visit(id)) return true
    if (byHash.size === 0) return false
    let h = 0
    for (let i = 0; i < text.length; i += 1) {
      h = rolled(h, text.charCodeAt(i))
      if (i < GRAM - 1 || sieve[slot(h)] === 0) continue
      const at = i - GRAM + 1
      for (const id of byHash.get(h) ?? []) if (text.startsWith(id, at) && visit(id)) return true
    }
    return false
  }
  return {
    anyIn: text => scan(text, () => true),
    allIn: texts => {
      const found = new Set<string>()
      const keep = (id: string): boolean => {
        found.add(id)
        return false
      }
      for (const text of texts) scan(text, keep)
      return found
    },
  }
}

/**
 * For each folded token, the arms of `run` that carry it: whose request or response contains it in any spelling, or
 * whose wire is not whole (it may). One pass over the run, whatever the number of tokens.
 */
export function carriersOf(
  run: readonly CustodyArm[],
  tokens: readonly string[],
  read: WireReader,
): ReadonlyMap<string, readonly CustodyArm[]> {
  const out = new Map<string, CustodyArm[]>(tokens.map(t => [t, []]))
  if (out.size === 0) return out
  const finder = idFinder([...out.keys()])
  for (const y of run) {
    const w = read(y)
    const on = w === null ? out.keys() : finder.allIn(w.folded)
    for (const t of on) out.get(t)!.push(y)
  }
  return out
}

/**
 * The request leaves a write's content rides (`null`: not whole): path, query, body and non-credential shaping header
 * values; never a cookie or session / broker-custodied header (the sender's own credential).
 */
export function contentLeaves(arm: CustodyArm): readonly string[] | null {
  const view = sealFactCustodyView([arm.fact])
  const request = view === null ? null : requestValuePlane(view, arm.fact)
  if (request?.kind !== 'complete') return null
  return request.values
    .filter(v => {
      if (v.plane === 'cookie') return false
      if (v.plane !== 'request_header') return true
      const lower = v.key.trim().toLowerCase()
      return !isSessionCaptureHeader(lower) && !BROKER_OWNED_HEADERS.has(lower)
    })
    .map(v => v.value)
}

const nameHit = (names: ReadonlySet<string>, folded: string): boolean =>
  folded !== '' && [...names].some(n => foldedId(n) === folded)
const localPart = (m: string): string => m.slice(0, m.indexOf('@'))
/** `m` is one of `who`'s mailboxes (`null`: any), or its local part is one of `who`'s names. */
const ownsMailbox = (who: PartyIdentities, m: string): boolean =>
  who.mailboxes === null || who.mailboxes.has(m) || nameHit(who.names, foldedId(localPart(m)))

/**
 * `value` identifies `who` on any plane: it carries one of `who`'s ids (`carriesFoldedId`), folds to one of its names, or
 * carries one of its mailboxes. A serial row key identifies no one here (module doc).
 */
export function identifies(who: PartyIdentities, value: string): boolean {
  const f = foldedId(value)
  if (who.ids.some(id => carriesFoldedId(value, f, id)) || nameHit(who.names, f)) return true
  return extractMailboxes(value).some(m => ownsMailbox(who, m))
}

// ---- G1: the ONE canary entropy judge (read and write stages, the owner create, the identity harvest) ----

const HEX = '0123456789abcdef'
/** The host's 16-byte draw: 32 hex chars are `127` honest bits (`uniformSpanBits`), so the bar is 127. */
const CANARY_FLOOR_BITS = 127
/** A uniform draw of the bar's length spans many code points; a trivial or periodic string does not. */
const CANARY_MIN_DISTINCT = 8

/**
 * `token`'s honest uniform bits as ONE host draw, or `null` below the 127-bit bar: an all-lowercase-hex token over 16
 * code points (32+ chars: 127+ bits; 31 chars: 123), the one alphabet every host canary draw is laid out in
 * (`randomBytes(n).toString('hex')`: the mint grammar of `formatted-canary-custody.ts`, the DB plane's canary token).
 * No wider alphabet is credited: a run over `[A-Za-z0-9_-]` is any identifier or word (`quarterly_revenue_summary`),
 * so its length bounds nothing about its entropy. Fewer than 8 distinct code points is no draw.
 */
export function uniformCanaryBits(token: string): number | null {
  const chars = [...token]
  if (new Set(chars).size < CANARY_MIN_DISTINCT || !chars.every(ch => HEX.includes(ch))) return null
  const bits = uniformSpanBits(HEX.length, chars.length)
  return bits !== null && bits >= CANARY_FLOOR_BITS ? bits : null
}

/** Maximal runs of `v` over `alphabet`'s code points. */
function runsOver(v: string, alphabet: string): string[] {
  const out: string[] = []
  let run = ''
  for (const ch of v) {
    if (alphabet.includes(ch)) {
      run += ch
    } else if (run !== '') {
      out.push(run)
      run = ''
    }
  }
  return run === '' ? out : [...out, run]
}

/** Every maximal lowercase-hex run of `v` that is a >= 127-bit draw (`uniformCanaryBits`). */
export function canaryTokensOf(v: string): readonly string[] {
  return [...new Set(runsOver(v, HEX))].filter(t => uniformCanaryBits(t) !== null)
}

/** `arm`'s request values, its response left undecoded (a side that is not whole lists what could be read). */
function requestValues(arm: CustodyArm): readonly WirePlaneValue[] {
  const view = sealFactCustodyView([arm.fact])
  return view === null ? [] : requestValuePlane(view, arm.fact).values
}

/**
 * Every >= 127-bit lowercase-hex draw (`canaryTokensOf`) an owner party sent on the sealed run in a whole request's
 * path, query or body (never a header or cookie), fresh at that send: a value the owner chose, never an id the
 * application issued another party. Fresh: `t` was on no wire before owner exchange `x` sent it, so every other exchange
 * of the run whose request or response carries it in any spelling (`foldedId`), or whose wire is not whole (it may), is
 * sealed strictly after `x` (`view.order`; an unordered pair, a prior-run arm against a round arm included, is no order:
 * fail closed). An id the application served a party before the owner named it (a share to the actor's issued id) is
 * never the owner's draw. Only tokens of `among` (what the caller will ask about) are judged and returned.
 */
function ownerOriginated(
  input: PartySource,
  parties: readonly Party[],
  scope: PartyMatchScope,
  among: ReadonlySet<string>,
): ReadonlySet<string> {
  if (among.size === 0) return among
  const sends: { readonly x: CustodyArm; readonly t: string }[] = []
  for (const x of input.run) {
    const s = senderOf(x, parties, scope)
    if (s.kind !== 'party' || s.party.role !== 'owner') continue
    const drawn = new Set<string>()
    for (const v of requestValues(x))
      if (v.plane !== 'request_header' && v.plane !== 'cookie')
        for (const t of canaryTokensOf(v.value)) if (among.has(t)) drawn.add(t)
    // The send counts only on a whole wire, read (response included) only for a request that carries a token asked for.
    if (drawn.size > 0 && wholeWire(x) !== null) for (const t of drawn) sends.push({ x, t })
  }
  // An exchange is read only while it may still refute a send: never one sealed strictly after every send left.
  const finder = idFinder(sends.map(e => e.t))
  let fresh: readonly (typeof sends)[number][] = sends
  for (const y of input.run) {
    const open = new Set(
      fresh.filter(
        ({ x }) =>
          y.fact.exchangeId !== x.fact.exchangeId && input.p.view.order(x.ref, y.ref) !== 'before',
      ),
    )
    if (open.size === 0) continue
    const w = armWire(y)
    const carried = w === null ? null : finder.allIn(w.folded)
    fresh = fresh.filter(e => !open.has(e) || (carried !== null && !carried.has(e.t)))
  }
  return new Set(fresh.map(e => e.t))
}

/**
 * `party`'s identities on the sealed run (module doc). `judged` are the exchanges the stage judges (the probe and the
 * discharging `peerOwn`): never an issuer of identity, nor is a byte-exact replay of one. DJ-DB-OWNERSHIP-PLANE G3a: a
 * non-owner's served leaf that is (whole, or as its tail after the last `_`) a draw the owner itself sent fresh
 * (`ownerOriginated`: a prior round's disclosed canary) is the owner's value shown to it, never an id issued to it.
 * DB-BINDING S1: under `principal_only` (a same-tenant peer claim) the shared tenant is no identity of either party
 * (it names both), so it joins neither `ids` nor `names`, and rows and senders match by principal alone.
 */
export function partyIdentitiesOf(
  input: PartySource,
  party: Party,
  parties: readonly Party[],
  judged: ReadonlySet<string>,
  scope: PartyMatchScope = 'principal_or_tenant',
): PartyIdentities {
  const s0 = input.first.capture
  const rows = s0.kind === 'complete' ? s0.rows : []
  const own = rows.filter(r => holds(r, party, scope))
  const others = parties.filter(o => o.role !== party.role)
  const foreignKeys = new Set(
    rows
      .filter(r => !holds(r, party, scope) && others.some(o => holds(r, o, scope)))
      .map(r => foldedId(r.pk)),
  )
  const tenantIds = scope === 'principal_or_tenant' ? [party.tenant] : []
  const high = [party.principal, ...tenantIds, ...own.map(r => r.pk)]
  if (party.role === 'peer') high.push(party.ownPk)
  const ids = new Set(high.filter(v => isValidBaselineObjectId(v)).map(foldedId))
  let mailboxes: Set<string> | null = new Set<string>()
  const add = (s: string): void => {
    for (const m of extractMailboxes(s)) mailboxes?.add(m)
  }
  for (const r of own) for (const c of r.cells) if (c.value.kind === 'text') add(c.value.spelling)
  const attested = new Set(mailboxes)
  const judgedArms = input.run.filter(a => judged.has(a.fact.exchangeId))
  /** A served leaf's spellings as an owner draw: whole, or its tail after the last `_`. */
  const drawSpellings = (v: string): readonly string[] => [v, v.slice(v.lastIndexOf('_') + 1)]
  const served: { readonly value: string; readonly folded: string }[] = []
  for (const x of input.run) {
    if (judged.has(x.fact.exchangeId)) continue
    const s = senderOf(x, parties, scope)
    if (s.kind !== 'party' || s.party.role !== party.role) continue
    const w = wholeWire(x)
    if (w === null) mailboxes = null
    if (w === null || isCleanClientRejection(input.p, x)) continue
    if (judgedArms.some(j => byteReplay(input.p, x, j))) continue
    const sent = w.request.map(v => foldedId(v.value))
    for (const v of w.response) {
      add(v.value)
      // Only an id-shaped leaf is folded: never a whole page.
      if (!isValidBaselineObjectId(v.value)) continue
      const f = foldedId(v.value)
      if (!foreignKeys.has(f) && !sent.some(r => r.includes(f)))
        served.push({ value: v.value, folded: f })
    }
  }
  const asked = party.role === 'owner' ? [] : served.flatMap(l => drawSpellings(l.value))
  const draws = new Set(asked.filter(t => uniformCanaryBits(t) !== null))
  const fromOwner = ownerOriginated(input, parties, scope, draws)
  for (const l of served) if (!drawSpellings(l.value).some(t => fromOwner.has(t))) ids.add(l.folded)
  ids.delete('')
  return {
    ids: [...ids],
    names: new Set([party.principal, ...tenantIds].filter(v => v !== '')),
    mailboxes,
    // A lossy wire may have shown the party any mailbox: no mailbox is exempt then (fail closed).
    ownMailboxes: mailboxes === null ? new Set<string>() : attested,
  }
}

/**
 * Where a bracket's party identities are read from: the sealed projection, the whole sealed run and the bracket's first
 * host read (a write bracket's `s0PreControl`, a read bracket's `sPre`).
 */
export interface PartySource {
  readonly p: FactEvidenceProjection
  readonly run: readonly CustodyArm[]
  readonly first: HostDbRowSnapshotFact
}

/** The union of every party's identities but the sender's own (a non-party sender: every party's). */
export function othersOf(
  index: ReadonlyMap<PartyRole, PartyIdentities>,
  s: Sender,
): PartyIdentities {
  const ids: string[] = []
  const names = new Set<string>()
  let mailboxes: Set<string> | null = new Set<string>()
  for (const [role, who] of index) {
    if (s.kind === 'party' && s.party.role === role) continue
    ids.push(...who.ids)
    for (const n of who.names) names.add(n)
    if (who.mailboxes === null) mailboxes = null
    else for (const m of who.mailboxes) mailboxes?.add(m)
  }
  // The union only ever widens a veto: it never exempts a mailbox.
  return { ids, names, mailboxes, ownMailboxes: new Set<string>() }
}

/**
 * `x`'s sealed wire mentions another party: some request or response leaf contains one of `others`' high-entropy ids,
 * folds to one of their names, or carries one of their mailboxes; or a request leaf carries a mailbox that is not the
 * sender's own (`own`: `null` for a non-party sender; an invite to an address the run never showed); or a side is not
 * whole (fail closed). Only a host-attested `s0` mailbox of the sender's that no other party may own is its own: a
 * response echoing the address the sender sent, or listing another user's, never exempts it. A low-entropy key is never
 * a mention: a serial integer rides any wire by coincidence.
 */
export function crossMentions(
  x: CustodyArm,
  others: PartyIdentities,
  own: PartyIdentities | null,
): boolean {
  return mentionJudge(others, armWire)(x, own)
}

/** `crossMentions` against one fixed `others`, over many exchanges read through one `read`. */
export function mentionJudge(
  others: PartyIdentities,
  read: WireReader,
): (x: CustodyArm, own: PartyIdentities | null) => boolean {
  const ids = idFinder(others.ids)
  // `nameHit` with every name folded once: a leaf that folds to nothing names no one.
  const names = new Set([...others.names].map(foldedId))
  names.delete('')
  const theirs = (m: string): boolean => ownsMailbox(others, m)
  return (x, own) => {
    const w = read(x)
    if (w === null) return true
    const mine = (m: string): boolean =>
      own !== null && own.mailboxes !== null && own.ownMailboxes.has(m) && !theirs(m)
    if (w.folded.some(f => names.has(f) || ids.anyIn(f))) return true
    if (w.response.some(v => extractMailboxes(v.value).some(theirs))) return true
    return w.request.some(v => extractMailboxes(v.value).some(m => !mine(m)))
  }
}
