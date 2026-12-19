/**
 * C68-W2-K2 (`C68-SIGNOFF: h2`): mint-bound collection membership and markup custody sources for intra-tenant RBAC
 * read premises (`layer: kernel`; pure, sync, zero-RegExp, zero-wordlist; no kernel file-SCC imports).
 *
 * Custody is never inferred from a pair difference (a digit-bearing leaf that merely differs between two principals is
 * not custody). It comes from exactly two host-provable sources:
 *  - owner create-mints: an object-id leaf (caller-injected id-key predicate) of an owner's served create / write
 *    response that the owner's own request never named (server-minted, never client-chosen), and
 *  - host markers: a `kovo_rb_` / `kovo_tc_` token (the shared host canary grammar) the owner submitted and the probe
 *    principal never did.
 * `assessCollectionMembership` binds an entity `E` to the owner's collection: `E` is an owner create-mint AND no
 * pre-probe response to the probe principal ever carried it (an unobservable or over-ceiling body fails closed).
 */
import { type ResponseCarrier, responseLeaves } from './response-leaves.ts'

/** One owner-side served write: its response and its own request tokens (`null` = the request was unobservable). */
export interface MintSource {
  readonly response: ResponseCarrier
  readonly requested: ReadonlySet<string> | null
}
export type CollectionMembershipCode =
  | 'collection_membership_not_owner_minted'
  | 'collection_membership_member_saw_entity'
  | 'collection_membership_unobserved'
export type CollectionMembershipOutcome =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: CollectionMembershipCode }

/** Host canary marker grammar: `kovo_` + a 2-letter kind (`rb` readback / `tc` taint canary) + `_` + 16..128 tail. */
const MARKER_STEM = 'kovo_'
const MARKER_TAIL_AT = MARKER_STEM.length + 3
const MARKER_TAIL_MIN = 16
const MARKER_TAIL_MAX = 128
const isMarkerCode = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 95
/** `v` is exactly one host-minted canary token (grammar only; who submitted it is the caller's question). */
export function isHostMarkerToken(v: string): boolean {
  const kind = v.slice(MARKER_STEM.length, MARKER_TAIL_AT - 1)
  if (!v.startsWith(MARKER_STEM) || v.charAt(MARKER_TAIL_AT - 1) !== '_') return false
  if (kind !== 'rb' && kind !== 'tc') return false
  const tail = v.length - MARKER_TAIL_AT
  if (tail < MARKER_TAIL_MIN || tail > MARKER_TAIL_MAX) return false
  for (let i = MARKER_TAIL_AT; i < v.length; i++) if (!isMarkerCode(v.charCodeAt(i))) return false
  return true
}

/** Max single-key plain-object envelopes unwrapped to reach a create response's own primary id (matches scoped-capability-lattice). */
const MAX_PRIMARY_WRAPS = 4
/** Own primary-id key names of a created record (excludes foreign keys like `projectId` and metadata like `slug` / `key`). */
const isPrimaryIdKey = (key: string): boolean => {
  const k = key.trim().toLowerCase()
  return k === 'id' || k === '_id' || k === 'uuid' || k === 'uid'
}
/**
 * Extract the created record's own primary id(s) from the root JSON object or through at most `MAX_PRIMARY_WRAPS`
 * single-key plain-object envelopes (never arrays, never secondary/foreign keys, never nested sibling objects).
 */
function collectPrimaryCreateIds(
  root: unknown,
  isIdKey: (key: string) => boolean,
  requested: ReadonlySet<string>,
  out: Set<string>,
): void {
  let cur = root
  for (let d = 0; d <= MAX_PRIMARY_WRAPS; d++) {
    if (!cur || typeof cur !== 'object' || Array.isArray(cur)) return
    const entries = Object.entries(cur as Record<string, unknown>)
    let found = false
    for (const [k, v] of entries) {
      if (!isPrimaryIdKey(k) || !isIdKey(k)) continue
      if (typeof v !== 'string' && !(typeof v === 'number' && Number.isFinite(v))) continue
      const norm = String(v).trim().toLowerCase()
      if (norm.length >= 2) {
        found = true
        if (!requested.has(norm)) out.add(norm)
      }
    }
    if (found || entries.length !== 1) return
    cur = entries[0]![1]
  }
}

/**
 * Case-folded owner create-mints: the created record's own primary id (`id` / `_id` / `uuid` / `uid`, matching
 * `isIdKey`, on the root record or through single-key plain-object envelopes) of every source response that the
 * source's own request never named. Secondary/foreign keys (`projectId`, `slug`, `key`), nested sibling objects,
 * arrays, unobservable requests, and over-ceiling / non-JSON responses credit nothing.
 */
export function ownerCreateMints(
  sources: readonly MintSource[],
  isIdKey: (key: string) => boolean,
): ReadonlySet<string> {
  const out = new Set<string>()
  for (const s of sources) {
    if (s.requested === null) continue
    const leaves = responseLeaves(s.response, 'folded')
    if (leaves.kind !== 'json') continue
    collectPrimaryCreateIds(s.response.json, isIdKey, s.requested, out)
  }
  return out
}

/**
 * Case-folded host markers the owner submitted (`ownerRequests` tokens) that no probe-principal request named. Any
 * unobservable probe-principal request may have carried one, so nothing is credited (fail closed).
 */
export function ownerHostMarkers(
  ownerRequests: readonly (ReadonlySet<string> | null)[],
  probeRequests: readonly (ReadonlySet<string> | null)[],
): ReadonlySet<string> {
  const out = new Set<string>()
  if (probeRequests.some(t => t === null)) return out
  for (const toks of ownerRequests) {
    if (toks === null) continue
    for (const t of toks) {
      if (
        isHostMarkerToken(t) &&
        !probeRequests.some(p => p !== null && [...p].some(x => x.includes(t)))
      )
        out.add(t)
    }
  }
  return out
}

/**
 * `E` is an owner create-mint (`mints`, case-folded) and absent from every response the probe principal received before
 * the probe (`memberSeen`: case-folded substring over the raw body and every decoded leaf).
 */
export function assessCollectionMembership(
  entity: string,
  mints: ReadonlySet<string>,
  memberSeen: readonly ResponseCarrier[],
): CollectionMembershipOutcome {
  const e = entity.trim().toLowerCase()
  if (e.length < 2 || !mints.has(e))
    return { ok: false, code: 'collection_membership_not_owner_minted' }
  for (const c of memberSeen) {
    const leaves = responseLeaves(c, 'folded')
    if (leaves.kind === 'truncated') return { ok: false, code: 'collection_membership_unobserved' }
    // Raw text too (a key, comment or attribute naming `E` is just as seen), then every decoded leaf.
    const seen =
      (c.body ?? '').toLowerCase().includes(e) ||
      (leaves.kind !== 'undecodable' && [...leaves.leaves.values()].some(v => v.includes(e)))
    if (seen) return { ok: false, code: 'collection_membership_member_saw_entity' }
  }
  return { ok: true }
}

/** Structural view of one transcript fact (the caller's `FactExchange`; this leaf imports no fact-graph module). */
export interface CustodyFact {
  readonly canonicalActor: string | null
  readonly tenant: string | null
  readonly isAnonymous: boolean
}
/** Caller-injected readers (sealed request tokens, served-write fold, response carrier, probe-principal identity). */
export interface CustodyReaders<F extends CustodyFact> {
  readonly requestTokens: (f: F) => ReadonlySet<string> | null
  readonly servedWrite: (f: F) => boolean
  readonly okWrite: (f: F) => boolean
  readonly response: (f: F) => ResponseCarrier
  readonly probeSide: (f: F) => boolean
  readonly precedesProbe: (f: F) => boolean
  readonly seenCarrier: (f: F) => ResponseCarrier | null
  readonly isIdKey: (key: string) => boolean
}
/**
 * The markup custody set of an `owner` vs `probe` readback: the owner principal's pre-probe create-mints plus its
 * pre-probe ok-write host markers, excluding tenant/actor identifiers and anything already seen by the probe principal
 * or an anonymous caller. An anonymous owner, one sharing the probe's actor/credential, or any unobservable seen-side
 * response holds no custody (empty set: markup fails closed).
 */
export function ownerMarkupCustody<F extends CustodyFact>(
  facts: readonly F[],
  owner: F,
  probe: F,
  r: CustodyReaders<F>,
): ReadonlySet<string> {
  const actor = owner.canonicalActor
  if (actor === null || owner.isAnonymous || actor === probe.canonicalActor || r.probeSide(owner))
    return new Set()
  const isOwn = (f: F): boolean =>
    !f.isAnonymous && f.canonicalActor === actor && f.tenant === owner.tenant && !r.probeSide(f)
  const ownBefore = facts.filter(f => isOwn(f) && r.precedesProbe(f))
  const mints = ownerCreateMints(
    ownBefore
      .filter(r.servedWrite)
      .map(f => ({ response: r.response(f), requested: r.requestTokens(f) })),
    r.isIdKey,
  )
  const markers = ownerHostMarkers(
    ownBefore.filter(r.okWrite).map(r.requestTokens),
    facts.filter(f => !isOwn(f)).map(r.requestTokens),
  )
  const probeToks = r.requestTokens(probe)
  if (probeToks === null) return new Set()
  const excluded = new Set([
    ...[owner.tenant, owner.canonicalActor, probe.canonicalActor]
      .map(s => (s ?? '').trim().toLowerCase())
      .filter(Boolean),
    ...probeToks,
  ])
  const seen: string[] = []
  for (const f of facts) {
    if (f === probe || (!r.probeSide(f) && !f.isAnonymous)) continue
    const c = r.seenCarrier(f)
    if (c === null) return new Set()
    const l = responseLeaves(c, 'folded')
    if (l.kind === 'truncated') return new Set()
    if (c.body) seen.push(c.body.toLowerCase())
    if (l.kind !== 'undecodable') seen.push(...l.leaves.values())
  }
  const out = new Set<string>()
  for (const v of [...mints, ...markers]) {
    if (!excluded.has(v) && !seen.some(s => s.includes(v))) out.add(v)
  }
  return out
}
