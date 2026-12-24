/**
 * R3-05 `tenancy_canary` same-tenant horizontal peer isolation (`peerIsolation`; pure, sync, fail-closed): an equal,
 * non-elevated peer reading/mutating principal_b's fresh host-minted seed object that is absent from the peer's own
 * collection baseline. Split verbatim out of `tenancy-peer-unauth.ts` (now a pure re-export shim,
 * `scripts/path-moves.d/wru-gap1-tenancy-peer-unauth-strangler.json`).
 */
import { isHttp2xx } from '../fact-graph/predicates.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  leafVisitor,
  walkJsonBounded,
  walkJsonLeavesBounded,
} from '../support/bounded-json-walk.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { type BodyNaming, bodyNamesId, responseBodyPlane } from '../support/response-body-names.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import {
  armIdentitiesAdmit,
  armIdentityOfRecord,
  type ArmIdentityPairing,
  type RecordedArmIdentity,
} from '../support/arm-identity-relation.ts'
import { negotiationLinesOf, negotiationPlanesBind } from '../support/negotiation-binding.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import { assessMidTierPeerWitness } from './tenancy-peer-midtier.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../support/tenancy-types.ts'
import { requestPlaneParityGap } from '../support/signed-url-exchange.ts'
import {
  peerTierOf,
  type PeerIsolationWitness,
  type PeerWitnessVerdict,
  type SiblingArm,
} from '../support/tenant-boundary-relation.ts'
import { foldOutcome, foldStatus } from '../support/typed-outcome.ts'
import { isStaleGenerationEvidence } from '../support/tenancy-window-soundness.ts'
import { isHighEntropyTenancyCanary } from '../support/value-provenance.ts'
import { hasQueryConflict } from './tenancy-context-swap.ts'
import {
  rawResponseContainsCanary,
  responseCanaryPresence,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import { sameConcreteObject, servedCustodyMayHold } from './tenancy-visibility.ts'
import {
  requestContainsLiteral,
  sameBodyReading,
  sameQueryReading,
} from '../support/tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import { anonArmOf, isAnonReplayRefused } from '../support/anon-replay-refusal.ts'
import { isLoginBounce } from '../support/login-bounce.ts'
import { BROKER_CUT_MARK_HEADER } from '../../core/http/stream-horizon.ts'
import {
  AUTH_DENIED,
  authorityOf,
  factOf,
  isRec,
  isStale,
  objPath,
  rawHdr,
  refIn,
  sealFacts,
} from '../support/missing-authentication-request-authority.ts'

/**
 * A canary exchange as the pairing reads it: KIS / live projections carry the broker's sealed arm identity through
 * explicitly (`armIdentityOfRecord`: only a raw identity-less record format reads as its explicit pre-W1 record).
 */
type Ex = TenancyCanaryExchange & { readonly armIdentity?: Readonly<HostArmIdentity> | null }

const recordedIdentity = (x: Ex): RecordedArmIdentity => armIdentityOfRecord(x.armIdentity)
/** The probe's own concrete parent collection (its concrete object path minus the last segment). */
const concreteParent = (x: FactExchange): string => objPath(x).replace(/\/[^/]+$/, '')
/**
 * BH49 request-plane binding of two same-principal reads (afterRead vs before-read, peer baseline vs probe): same origin,
 * Host and negotiated representation (R3-05: a vendor-versioned Accept re-routes the read; an Accept-Language locale with
 * no translation 404s; COUNCIL-ARM-IDENTITY: `negotiationPlanesBind`, so an unrecorded header plane, a repeated name or
 * a one-sided `Accept` never binds), one host arm identity (`samePrincipalPlanesBind`: two attested arms bind as
 * `same_wire`, or as the anchor's own server-rotated jar), no duplicate / conflicting query key, and
 * BH39 `requestPlaneParityGap` over the RAW wire headers (the fact graph keeps one value per lower-cased name, so a
 * case-variant duplicate could hide a swapped tenant selector).
 */
export function sameRequestPlane(a: Ex, af: FactExchange, b: Ex, bf: FactExchange): boolean {
  // systemic-26b15aeae5: an unrecorded request header plane is never an observed empty one: it never binds.
  const [ah, bh] = [a.requestHeaders, b.requestHeaders]
  if (ah === null || ah === undefined || bh === null || bh === undefined) return false
  return (
    normStr(af.origin) === normStr(bf.origin) &&
    rawHdr(a, 'host') === rawHdr(b, 'host') &&
    samePrincipalPlanesBind(a, af, b, bf) &&
    !hasQueryConflict(a) &&
    !hasQueryConflict(b) &&
    sameQueryReading(af.pathAndQuery, bf.pathAndQuery) &&
    !requestPlaneParityGap({ ...af, requestHeaders: ah }, { ...bf, requestHeaders: bh })
  )
}

/**
 * systemic-26480daf7e: the one negotiation + arm-relation check of two canary reads: `negotiationPlanesBind` over the
 * raw recorded lines (an unrecorded plane, a repeated `Accept` or a one-sided negotiation line never binds) and
 * `armIdentitiesAdmit` under `pairing`.
 */
const armedPlanesBind = (a: Ex, b: Ex, pairing: ArmIdentityPairing): boolean =>
  negotiationBinds(a, b) && armIdentitiesAdmit(recordedIdentity(a), recordedIdentity(b), pairing)
const negotiationBinds = (a: Ex, b: Ex): boolean =>
  negotiationPlanesBind(
    negotiationLinesOf(a.requestHeaders && Object.entries(a.requestHeaders)),
    negotiationLinesOf(b.requestHeaders && Object.entries(b.requestHeaders)),
  ).ok
/**
 * recall-2a607a6b51: a same-principal pairing of an earlier read `a` and a later read `b`: one negotiation plane and
 * `same_wire` identities, or `a`'s own server-rotated jar ({@link anchorRotatedJar}).
 */
const samePrincipalPlanesBind = (a: Ex, af: FactExchange, b: Ex, bf: FactExchange): boolean =>
  negotiationBinds(a, b) &&
  (armIdentitiesAdmit(recordedIdentity(a), recordedIdentity(b), 'same_principal') ||
    anchorRotatedJar(a, af, b, bf))
type AttestedArm = Extract<HostArmIdentity, { readonly kind: 'attested' }>
type ArmAtom = AttestedArm['atoms'][number]
const jarGuest = (t: ArmAtom): boolean | null =>
  t.source.kind === 'jar_entry' ? t.source.guest : null
/** `x`'s one jar cookie named `n` (`absent`: none rides; `null`: a repeated or non-jar cookie of that name). */
function jarCookie(x: AttestedArm, n: string): ArmAtom | 'absent' | null {
  const own = x.atoms.filter(t => t.carrier === 'cookie' && t.name === n)
  const [t] = own
  if (t === undefined) return 'absent'
  return own.length === 1 && jarGuest(t) !== null ? t : null
}
/**
 * recall-2a607a6b51 jar-rotation provenance: `b` rides `a`'s exact host identity except the cookies the target rotated
 * on `a`'s OWN response (a per-response CSRF / rolling cookie). Rotated names are those `a`'s sealed broker custody
 * minted exactly once (one `minted` and no `cleared` `Set-Cookie` of that name). Then: both arms attested in one HMAC
 * domain under one persona with every other atom custody-equal (`same_principal` over the rest); each rotated name is
 * one jar cookie on both arms or on neither, and `b`'s is `a`'s own atom or the non-guest jar value `a`'s response
 * minted; sealed host order places `a` before `b`. A selector cookie the jar switched without that anchor mint (an
 * org switch elsewhere, a host jar swap), a vault or caller-supplied cookie, an unprojected custody, a value `b` holds
 * that the anchor never minted, or an unordered pair never binds.
 */
function anchorRotatedJar(a: Ex, af: FactExchange, b: Ex, bf: FactExchange): boolean {
  const [ia, ib] = [recordedIdentity(a), recordedIdentity(b)]
  if (ia?.kind !== 'attested' || ib?.kind !== 'attested' || ia.principal.kind !== 'persona')
    return false
  const transitions = af.wireAuthCustody?.setCookieTransitions ?? []
  const minted = new Map<string, string>()
  for (const name of new Set(transitions.map(t => t.name))) {
    const own = transitions.filter(t => t.name === name)
    const [t] = own
    if (own.length === 1 && t?.kind === 'minted') minted.set(name, t.valueHmac)
  }
  if (minted.size === 0) return false
  for (const [n, hmac] of minted) {
    const [was, now] = [jarCookie(ia, n), jarCookie(ib, n)]
    if (was === null || now === null) return false
    if (now === 'absent' ? was !== 'absent' : !rotatedTo(was, now, hmac)) return false
  }
  const rest = (x: AttestedArm): AttestedArm => ({
    ...x,
    atoms: x.atoms.filter(t => t.carrier !== 'cookie' || !minted.has(t.name)),
  })
  if (!armIdentitiesAdmit(rest(ia), rest(ib), 'same_principal')) return false
  const v = sealFacts([af, bf]),
    [ra, rb] = [refIn(v, af), refIn(v, bf)]
  return !!v && !!ra && !!rb && v.order(ra, rb) === 'before'
}
/** `now` is `was` unchanged, or the non-guest jar entry holding the anchor-minted `hmac`. */
const rotatedTo = (was: ArmAtom | 'absent', now: ArmAtom, hmac: string): boolean =>
  (now.valueHmac === hmac && jarGuest(now) === false) ||
  (was !== 'absent' && was.valueHmac === now.valueHmac && jarGuest(was) === jarGuest(now))
/**
 * C60: `x` provably sent after `open` completed and completed before `close` was sent, in sealed host custody order
 * (`placeIn` = `inside`; never raw completion `seq`). A straddling, mixed-stamp, self-cited or unsealed arm never credits.
 */
function provablyBetween(open: FactExchange, x: FactExchange, close: FactExchange): boolean {
  const v = sealFacts([open, x, close]),
    [ro, rx, rc] = [open, x, close].map(f => refIn(v, f))
  return !!v && !!ro && !!rx && !!rc && v.placeIn(rx, { open: ro, close: rc }) === 'inside'
}
/** Every recorded value of response header `n` (any case), on the raw exchange and its sealed fact alike. */
const resHdr = (ex: Ex, f: FactExchange, n: string): string[] =>
  [...Object.entries(ex.responseHeaders ?? {}), ...Object.entries(f.responseHeaders)].flatMap(
    ([k, v]) => (k.trim().toLowerCase() === n ? [String(v)] : []),
  )
/** RFC 9110 15.3.7: the one status a 2xx class fold would admit although it serves only a slice. */
const HTTP_PARTIAL_CONTENT = 206
/** An `X-Total-Count` value that is exactly the decimal integer `rows` (never blank, signed, padded or fractional). */
const totalIs = (v: string, rows: number): boolean => {
  const s = v.trim(),
    n = Number(s)
  return s !== '' && Number.isSafeInteger(n) && String(n) === s && n === rows
}
/**
 * C60 (c60-5e1726cbbb, R3-05): the wire itself marks the served rows as a slice or a cut capture, whatever the body
 * shape: a `206 Partial Content`, any `Content-Range` or `Link` header, the broker's cut mark (`x-kovo-truncated`, any
 * value) or a cut binary custody, or any `X-Total-Count` that is not exactly the bare row array's length (an envelope
 * body never matches a header total: fail closed). `rows` is the bare JSON array's length, else `null`.
 */
function wireSlice(ex: Ex, f: FactExchange, rows: number | null): boolean {
  if ([f.status, ex.status].includes(HTTP_PARTIAL_CONTENT) || f.responseBinary?.truncated)
    return true
  if (['link', 'content-range', BROKER_CUT_MARK_HEADER].some(n => resHdr(ex, f, n).length > 0))
    return true
  const totals = resHdr(ex, f, 'x-total-count')
  return totals.length > 0 && (rows === null || !totals.every(t => totalIs(t, rows)))
}
/**
 * BH91 (R3-05): a peer baseline proves the object is absent from the peer's collection only when the response is provably
 * the whole collection. Decided structurally, never by paging-key names: a cursor, next/prev link, has-more flag of
 * either polarity, page number, page size or total all read alike without their key, so any Link header, a second
 * array, or any envelope leaf besides null, an empty string or a self link (no query) marks the page incomplete. The
 * single row array is never descended; an exhausted bounded walk is unseen, so incomplete. REST baseline requests
 * already carry no query or body (`isCanonical`), so page/limit parameters never reach here. C62: a non-JSON (HTML /
 * text) or scalar body is never proven whole (its pager is markup), so only a bare JSON row array or object qualifies.
 * C60: any wire slice / cut signal ({@link wireSlice}) is `partial` before the body is read. C62 H1: a non-JSON body
 * is `markup` (never whole; the peer claim then needs the same-object denial witness instead), a JSON scalar stays
 * `partial`.
 */
function baselineShape(ex: Ex, f: FactExchange): 'whole' | 'markup' | 'partial' {
  const rows = Array.isArray(f.responseJson) ? f.responseJson.length : null
  if (wireSlice(ex, f, rows)) return 'partial'
  if (f.responseJson == null) return 'markup'
  if (!isRec(f.responseJson)) return rows === null ? 'partial' : 'whole'
  const self = objPath(f)
  let arrays = 0,
    open = false
  const isSelf = (v: string): boolean =>
    !/[?#]/.test(v) &&
    (v.startsWith(f.origin) ? v.slice(f.origin.length) : v).replace(/\/+$/, '') === self
  const walk = walkJsonBounded(
    f.responseJson,
    leafVisitor(
      v => {
        open ||= !(v === '' || (typeof v === 'string' && isSelf(v)))
      },
      {
        onEntry: (_k, v) =>
          open || (Array.isArray(v) && ++arrays > 1)
            ? ((open = true), 'halt')
            : Array.isArray(v)
              ? 'skip'
              : 'descend',
      },
    ),
  )
  return open || walk.kind !== 'complete' ? 'partial' : 'whole'
}

/**
 * DJ6-G8 (veto polarity): a non-owner 2xx `ex` may serve principal_b's object id. An opaque id keeps the k2 custody
 * matcher. A non-opaque id (a short integer or slug) is a whole token of unrelated text far too often (any HTML page
 * holding the digit `3`), so when the probe addresses it as its own last path segment a markup body names the object
 * only as its own URL path. A decoded JSON body names it as ANY (trimmed) scalar leaf equal to the id, whatever its
 * key or depth (pmr-f57bd2c9dc31: the one veto body reading `bodyNamesId`, never a record-id key vocabulary), or as that
 * path. An unsealed, cut or lossy body, or a JSON walk past the registered ceilings, may carry it: fail closed. A probe
 * that never spells the id as its last path segment keeps the raw scan (unchanged).
 */
function servesObjectId(ex: Ex, f: FactExchange, id: string, pf: FactExchange): boolean {
  const opaque = servedCustodyMayHold(ex, id)
  if (opaque !== null) return opaque
  const path = objPath(pf)
  if (path.split('/').pop() !== id) return rawResponseContainsCanary(ex, id)
  const cv = sealFactCustodyView([f])
  if (cv === null) return true
  const plane = responseBodyPlane(cv, f)
  switch (plane.kind) {
    case 'json':
      return (
        bodyNamesId(cv, f, id, paddedLeafNamesId) !== 'absent' ||
        rawResponseContainsCanary(ex, path)
      )
    case 'text':
    case 'none':
      return rawResponseContainsCanary(ex, path)
    case 'unknown':
      return true
    default:
      return unreachablePlane(plane)
  }
}
/**
 * Any scalar leaf equal to `id` once trimmed (a padded `" 4217 "` leaf names it, as the retired id-key matcher read it:
 * the veto stays a superset); a walk past the registered ceilings is `unknown` (fail closed).
 */
function paddedLeafNamesId(root: unknown, id: string): BodyNaming {
  const r = walkJsonLeavesBounded(
    root,
    l => typeof l.value !== 'boolean' && String(l.value).trim() === id,
  )
  return r.kind === 'exhausted' ? 'unknown' : r.value ? 'names' : 'absent'
}
function unreachablePlane(x: never): never {
  throw new TypeError(`unreachable response body plane: ${JSON.stringify(x)}`)
}

/** DJ6-G9: the anonymous login-bounce reading `isRefusedControl` credits (an anonymous arm only, never a named one). */
const LOGIN_BOUNCE_REFUSAL = Object.freeze({ kind: 'denied_or_not_found' as const })
/**
 * The peer's same-object anonymous control is refused: a `401` / `403` auth denial, or (DJ6-G9, cookie-auth apps) a
 * login / IdP bounce, both through the one anonymous-replay refusal primitive (credential-free identity, no method
 * override, canary-free).
 */
const peerAnonRefused = (
  graph: EvidenceFactGraph,
  a: Ex,
  f: FactExchange,
  leaks: boolean,
): boolean => {
  const arm = anonArmOf(a, f, graph)
  return (
    isAnonReplayRefused(arm, AUTH_DENIED, leaks) ||
    (isLoginBounce(f) && isAnonReplayRefused(arm, LOGIN_BOUNCE_REFUSAL, leaks))
  )
}

/**
 * Peer tier gate (DJ6-S3: a thin backward-compatible wrapper over the one relation module's `peerTierOf`): both roles
 * ranked, equal and below admin; a mid-tier pair (above member) needs the exact same role name and, in
 * {@link assessPeerIsolation}, a same-object or sibling-canary witness. An org admin/owner (or any elevated or unranked
 * role) reading a member's object is legitimate visibility, never a peer IDOR.
 */
export function assessPeerTier(
  victimRole: string | null | undefined,
  attackerRole: string | null | undefined,
): boolean {
  return peerTierOf(victimRole, attackerRole) !== null
}

export interface PeerIsolationInput {
  readonly input: TenancyCanaryInput
  readonly graph: EvidenceFactGraph
  readonly pending: readonly Ex[]
  readonly anon: readonly Ex[]
  readonly anchor: Ex
  readonly probeFact: FactExchange
  readonly attackerPersona: string
  readonly victimId: string
  /** `isCanonicalUnfilteredReadSingle` (injected: tenancy-canary.ts imports this module). */
  readonly isCanonical: (ex: Ex, fact: FactExchange, forbiddenTokens: readonly string[]) => boolean
}

/** C60: `a` surely completed before `b` was sent, in sealed host custody order. */
function surelyBefore(a: FactExchange, b: FactExchange): boolean {
  const v = sealFacts([a, b]),
    ra = refIn(v, a),
    rb = refIn(v, b)
  return !!v && !!ra && !!rb && v.order(ra, rb) === 'before'
}

/** Typed outcomes a prober sibling read may answer and still witness absence (never unauthenticated / a bounce). */
const SIBLING_OUTCOMES: ReadonlySet<string> = new Set(['ok', 'forbidden', 'not_found'])
/** A 2xx, a 403 or a 404 (never a 401, a 410 or a redirect), read through the typed status fold. */
const siblingStatusOk = (f: FactExchange): boolean => {
  const st = foldStatus(f.status)
  return isHttp2xx(f.status) || st.kind === 'forbidden' || (st.kind === 'not_found' && !st.gone)
}

/**
 * DJ6-S3 double-sided `sibling_canary_absence` (`S⁻ < O_b < S⁺`): principal_b created two further objects with the SAME
 * decoded create operation as O_b, each sending its own host-minted 128-bit `victim_seed` canary, one sealed before
 * and one after O_b's create. Over the probe's concrete parent collection (one decoded read operation, query, body and
 * request plane), the owner reads each sibling canary present (t1), the prober (the probe's own credential) reads it
 * absent on a 403 / 404 / codec-ok 2xx (t2), and the owner reads it present again (t3), `t1 < t2 < t3` in sealed order
 * with no mutation that may have committed inside `[t1, t3]`. An age-ordered or paged view cannot hide both an older
 * and a newer sibling, so the prober's view excludes principal_b's objects. Any prober 2xx that may carry a sibling
 * canary refutes the claim (`shared_tenant_resource`). `parentReads` are the pool's reads of the probe's concrete parent
 * collection (selected by {@link assessPeerIsolation}).
 */
export function assessSiblingCanaryAbsence(
  w: PeerIsolationInput,
  ledger: readonly HostCanaryMintRecord[],
  parentReads: readonly Ex[],
): PeerWitnessVerdict {
  const missing: PeerWitnessVerdict = {
    kind: 'missing',
    code: 'missing_peer_isolation_denial_witness',
  }
  const owner = normStr(w.anchor.actorPersona),
    ownerTenant = normStr(w.anchor.actorTenant)
  const obMint = ledger.find(m => m.canary === w.input.victimCanary && m.purpose === 'victim_seed')
  const recs = new Map<string, { readonly ex: Ex; readonly f: FactExchange }>()
  for (const ex of w.pending) {
    const f = factOf(w.graph, ex)
    if (f && !recs.has(f.exchangeId)) recs.set(f.exchangeId, { ex, f })
  }
  const all = [...recs.values()]
  const byId = (id: string | undefined) => {
    const hits = all.filter(r => r.ex.exchangeId === id)
    return hits.length === 1 ? hits[0] : undefined
  }
  const obCreate = byId(obMint?.mintedInExchangeId)
  const siblings = ledger.filter(
    m =>
      m.purpose === 'victim_seed' &&
      m.canary !== w.input.victimCanary &&
      normStr(m.ownerPersona) === owner &&
      normStr(m.ownerTenant) === ownerTenant &&
      isHighEntropyTenancyCanary(m.canary),
  )
  const isProber = (ex: Ex): boolean =>
    !isAnonExchange(ex) && normStr(ex.actorPersona) === w.attackerPersona
  for (const m of siblings)
    for (const { ex, f } of all)
      if (
        isProber(ex) &&
        isHttp2xx(f.status) &&
        (servedCustodyMayHold(ex, m.canary) ?? rawResponseContainsCanary(ex, m.canary))
      )
        return { kind: 'refuted', code: 'shared_tenant_resource' }
  if (!obCreate || siblings.length < 2) return missing
  const parentIds = new Set(parentReads.map(ex => factOf(w.graph, ex)?.exchangeId))
  const isOwner = (ex: Ex): boolean =>
    !isAnonExchange(ex) &&
    normStr(ex.actorPersona) === owner &&
    normStr(ex.actorTenant) === ownerTenant &&
    !isStaleGenerationEvidence(ex)
  // Read binding (DET-M2 `holderConfinesValue` parity): one origin and Host, one negotiated representation and the
  // pairing's arm relation (systemic-26480daf7e `armedPlanesBind`: the owner's two reads t1 / t3 are `same_principal`,
  // the owner / prober read t1 / t2 `any_principal`; a repeated `Accept` or a swapped selector atom never binds), one
  // decoded operation, query and body reading, and the `requestPlane` evidence dimension (every non-credential header)
  // over the RAW recorded header planes (c60-8c7ee98750: an unrecorded plane never binds, and the fact graph keeps one
  // value per lower-cased name, so only the raw plane shows a case-variant duplicate hiding a swapped selector).
  // P0 11f57fe1cb58: two same-tenant personas whose context atoms differ (`atoms_differ`) never bind t1 / t2, even when
  // the prober read rides the probe's own context: a prober whose whole session rides another sub-tenant selector reads
  // a selector-scoped listing, and no value-only rule tells a per-session cookie from that selector.
  const sameRead = (
    a: (typeof all)[number],
    b: (typeof all)[number],
    pairing: ArmIdentityPairing,
  ): boolean => {
    const [ah, bh] = [a.ex.requestHeaders, b.ex.requestHeaders]
    if (ah === null || ah === undefined || bh === null || bh === undefined) return false
    return (
      a.f.isReadOperation &&
      b.f.isReadOperation &&
      normStr(a.f.origin) === normStr(b.f.origin) &&
      rawHdr(a.ex, 'host') === rawHdr(b.ex, 'host') &&
      (pairing === 'same_principal'
        ? samePrincipalPlanesBind(a.ex, a.f, b.ex, b.f)
        : armedPlanesBind(a.ex, b.ex, pairing)) &&
      !hasQueryConflict(a.ex) &&
      !hasQueryConflict(b.ex) &&
      sameQueryReading(a.f.pathAndQuery, b.f.pathAndQuery) &&
      bindEvidence([
        operationRequirement(a.f, b.f),
        {
          dimension: 'requestPlane',
          claim: { ...a.f, requestHeaders: ah },
          citation: { ...b.f, requestHeaders: bh },
        },
      ]).bound &&
      sameBodyReading(a.f, b.f) &&
      sameBodyReading(b.f, a.f)
    )
  }
  const ownerSees = (r: (typeof all)[number], c: string): boolean =>
    isOwner(r.ex) &&
    isHttp2xx(r.f.status) &&
    r.f.semanticOutcome === 'ok' &&
    !r.f.hasTypedDenialError &&
    responseCanaryPresence(r.ex, c) === 'present'
  const proberMisses = (r: (typeof all)[number], c: string): boolean =>
    isProber(r.ex) &&
    !isStaleGenerationEvidence(r.ex) &&
    normStr(r.ex.credentialFingerprint) === normStr(w.input.probeExchange.credentialFingerprint) &&
    siblingStatusOk(r.f) &&
    SIBLING_OUTCOMES.has(foldOutcome(r.f).kind) &&
    responseCanaryPresence(r.ex, c) === 'absent'
  const quiet = (t1: FactExchange, t3: FactExchange): boolean =>
    !all.some(
      ({ f }) =>
        f !== t1 &&
        f !== t3 &&
        !f.isReadOperation &&
        mutationMayHaveCommitted(f) &&
        !surelyBefore(f, t1) &&
        !surelyBefore(t3, f),
    )
  const armOf = (m: HostCanaryMintRecord): SiblingArm | null => {
    const create = byId(m.mintedInExchangeId)
    if (
      !create ||
      !isOwner(create.ex) ||
      create.f.isReadOperation ||
      !isHttp2xx(create.f.status) ||
      create.f.hasTypedDenialError ||
      !requestContainsLiteral(create.f, m.canary) ||
      !bindEvidence([operationRequirement(obCreate.f, create.f)]).bound ||
      !sameQueryReading(obCreate.f.pathAndQuery, create.f.pathAndQuery)
    )
      return null
    const reads = all.filter(r => r.f.isReadOperation && parentIds.has(r.f.exchangeId))
    for (const t1 of reads) {
      if (!ownerSees(t1, m.canary) || !surelyBefore(create.f, t1.f)) continue
      for (const t2 of reads) {
        if (!proberMisses(t2, m.canary) || !sameRead(t1, t2, 'any_principal')) continue
        const t3 = reads.find(
          r =>
            ownerSees(r, m.canary) &&
            sameRead(t1, r, 'same_principal') &&
            provablyBetween(t1.f, t2.f, r.f) &&
            quiet(t1.f, r.f),
        )
        if (t3)
          return {
            mint: m.canary,
            create: create.ex.exchangeId,
            ownerBefore: t1.ex.exchangeId,
            proberRead: t2.ex.exchangeId,
            ownerAfter: t3.ex.exchangeId,
          }
      }
    }
    return null
  }
  const arms = siblings.flatMap(m => {
    const arm = armOf(m),
      create = byId(m.mintedInExchangeId)
    return arm && create ? [{ arm, f: create.f }] : []
  })
  const older = arms.find(a => surelyBefore(a.f, obCreate.f)),
    newer = arms.find(a => surelyBefore(obCreate.f, a.f))
  return older && newer
    ? {
        kind: 'witnessed',
        witness: { kind: 'sibling_canary_absence', older: older.arm, newer: newer.arm },
      }
    : missing
}

/**
 * Peer negative controls (after the boundary witness); returns the reject code, or null when every control holds.
 * DJ6-S3: the shared-resource scan and the same-object anon control stay mandatory on every arm; the isolation
 * witness is any ONE of: (base tier) the prober's whole-collection absence, the monotone same-object denial, or the
 * double-sided sibling-canary absence; (mid tier) the monotone same-object denial or the sibling-canary absence. The
 * collection baseline is no longer a precondition of the other witnesses.
 */
export function assessPeerIsolation(w: PeerIsolationInput): string | null {
  const { victimCanary } = w.input
  const tier = peerTierOf(w.anchor.actorRole, w.input.probeExchange.actorRole)
  if (tier === null) return 'peer_tier_asymmetric'
  const victim = normStr(w.anchor.actorPersona)
  // Any non-principal_b principal's other 2xx response listing the fresh object proves a shared team/org resource.
  for (const ex of w.pending) {
    const f = factOf(w.graph, ex)
    if (
      !f ||
      f.exchangeId === w.probeFact.exchangeId ||
      isAnonExchange(ex) ||
      normStr(ex.actorPersona) === victim
    )
      continue
    if (!isHttp2xx(f.status)) continue
    if (targetsExactObject(ex, w.victimId, f)) continue
    const served = (t: string) => servedCustodyMayHold(ex, t) ?? rawResponseContainsCanary(ex, t)
    if (served(victimCanary) || servesObjectId(ex, f, w.victimId, w.probeFact))
      return 'shared_tenant_resource'
  }
  const af = factOf(w.graph, w.anchor)
  // The pool's reads of the probe's concrete parent collection (BH49: never a template-equal sibling parent).
  const parent = concreteParent(w.probeFact)
  const parentReads = w.pending.filter(ex => {
    const f = factOf(w.graph, ex)
    return !!f && objPath(f) === parent
  })
  const parentIds = new Set(parentReads.map(ex => factOf(w.graph, ex)?.exchangeId))
  /**
   * The peer's own unfiltered read of the probe's concrete parent collection, between the principal_b anchor and the
   * probe (`collection_absence`; the shared scan already proved it omits the object): an org-wide collection would list
   * it. BH49: a template-equal sibling parent never stands in for it. C60: the baseline must provably follow the anchor's
   * completion. `absent` when the prober supplied no baseline; `markup` when it is a non-JSON page (never whole).
   */
  const collectionAbsence = (): 'absent' | 'failed' | 'markup' | PeerIsolationWitness => {
    const b = w.input.attackerBaselineExchange
    if (!b) return 'absent'
    const bf = factOf(w.graph, b)
    if (!bf || !af || isAnonExchange(b) || normStr(b.actorPersona) !== w.attackerPersona)
      return 'failed'
    if (!provablyBetween(af, bf, w.probeFact)) return 'failed'
    if (!isHttp2xx(bf.status) || bf.semanticOutcome !== 'ok' || bf.hasTypedDenialError)
      return 'failed'
    const shape = baselineShape(b, bf)
    if (shape === 'partial') return 'failed'
    if (
      !parentIds.has(bf.exchangeId) ||
      !sameRequestPlane(b, bf, w.input.probeExchange, w.probeFact) ||
      !w.isCanonical(b, bf, [w.victimId, w.input.victimCanary])
    )
      return 'failed'
    return shape === 'markup' ? 'markup' : { kind: 'collection_absence', baseline: b.exchangeId }
  }
  const collection = collectionAbsence()
  const monotone =
    assessMidTierPeerWitness({ ...w, pool: w.pending, probe: w.input.probeExchange }) === null
  const sibling = assessSiblingCanaryAbsence(w, w.input.hostMintLedger, parentReads)
  if (sibling.kind === 'refuted') return sibling.code
  const witness =
    (tier === 'base' && typeof collection === 'object') || monotone || sibling.kind === 'witnessed'
  // A supplied baseline that fails its own checks (or, base tier, a markup page: never whole) keeps its pinned reject
  // when no other witness holds; an absent baseline is a missing witness, never a missing baseline (no longer required).
  if (!witness && (collection === 'failed' || (collection === 'markup' && tier === 'base')))
    return 'missing_attacker_baseline_control'
  // QA d3b9c4fcf (CREDIT polarity): the anon control binds the probe's own origin/Host authority, single decoded
  // query & body reading, non-overridden method, credential-free anon status, fresh generation, and post-anchor order —
  // never a repeated-key spelling `sameConcreteTarget` (VETO polarity) folds last-wins onto it, or a cross-vhost / stale 401.
  if (!af) return 'missing_attacker_baseline_control'
  const probeAuth = authorityOf(w.probeFact, rawHdr(w.input.probeExchange, 'host'))
  const anonDenied = w.anon.some(a => {
    const f = factOf(w.graph, a)
    if (
      !f ||
      isStale(a) ||
      authorityOf(f, rawHdr(a, 'host')) !== probeAuth ||
      !peerAnonRefused(w.graph, a, f, rawResponseContainsCanary(a, victimCanary))
    )
      return false
    const av = sealFacts([af, f]),
      ra = refIn(av, af),
      rf = refIn(av, f)
    return (
      // c60-8c7ee98750: the anon control's sealed identity is credential-free beside the probe's (never a session).
      armIdentitiesAdmit(
        recordedIdentity(w.input.probeExchange),
        recordedIdentity(a),
        'credential_free',
      ) &&
      !!av &&
      !!ra &&
      !!rf &&
      av.order(ra, rf) === 'before' &&
      sameConcreteObject(f, w.probeFact, [w.victimId]) &&
      sameQueryReading(f.pathAndQuery, w.probeFact.pathAndQuery) &&
      sameBodyReading(f, w.probeFact)
    )
  })
  if (!anonDenied) return 'missing_same_object_anon_control'
  return witness ? null : 'missing_peer_isolation_denial_witness'
}
