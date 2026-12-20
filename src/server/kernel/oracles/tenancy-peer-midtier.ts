/**
 * C62 H1 (R3-05 `tenancy_canary`, pure / sync / fail-closed): mid-tier same-tenant peer isolation.
 *   - `peerTierOf` (DJ6-S3: moved to `support/tenant-boundary-relation.ts`, re-exported here): equal ranked roles below
 *     admin; a mid-tier pair must carry the EXACT same role name. Admin / owner and unranked roles are never peers.
 *   - {@link assessMidTierPeerWitness}: the monotone same-object denial witness every mid-tier peer (and every non-JSON
 *     peer baseline) needs: a pre-probe wire 403 of the prober on the probe's EXACT object (never a parent, sibling or
 *     sub-path) at a strictly weaker effect (read denial licenses write / delete; write denial licenses delete), same
 *     credential and non-credential headers; the owner succeeds with that operation and reads the object after the
 *     denial; no prober success at or below the denied effect; no state change naming the object in between.
 *   - C62-AUDIT-MIDTIER-SOUNDNESS: owner positives need a codec-`ok` 2xx (a 200 REST denial envelope never counts), reads a
 *     substantive wire body (a 200 login shell is no readback), and host stale-generation evidence earns no positive credit.
 */
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import type { HeaderPlane } from '../support/request-credentials.ts'
import { foldOutcome, foldStatus, outcomeIsRedirect } from '../support/typed-outcome.ts'
import type { TenancyCanaryExchange } from '../support/tenancy-types.ts'
import { creditsBetweenSeq, isBetweenSeq, targetsExactObject } from './tenancy-secondary-fk.ts'
import { isStaleGenerationEvidence } from '../support/tenancy-window-soundness.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import { hasAmbiguousQuerySyntax } from '../support/capability-lattice.ts'
import { decodeUrlencodedPlane } from '../support/decoded-request-plane.ts'
import { isLoginBounce } from '../support/login-bounce.ts'
import { sameQueryReading } from '../support/tenancy-visibility-helpers.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'

type Ex = TenancyCanaryExchange
const MISSING_PEER_WITNESS = 'missing_peer_isolation_denial_witness'

/** DJ6-S3: the peer tier gate lives in the one tenant boundary relation module (re-exported for zero caller churn). */
export { peerTierOf } from '../support/tenant-boundary-relation.ts'

/** HTTP method effect rank (read < write < delete); any other method is unranked (`-1`, never a witness). */
const EFFECT_RANK: Readonly<Record<string, number>> = {
  GET: 0,
  HEAD: 0,
  POST: 1,
  PUT: 1,
  PATCH: 1,
  DELETE: 2,
}
const effectRank = (f: FactExchange): number => EFFECT_RANK[f.method.toUpperCase()] ?? -1
const rawPath = (f: FactExchange): string => f.pathAndQuery.split(/[?#]/, 1)[0] ?? ''
const objPath = (f: FactExchange): string => rawPath(f).replace(/\/+$/, '')
/** Typed `ok` fold with no substantive codec data (`204` / empty body; a markup login shell is substantive text). */
const bodiless = (f: FactExchange): boolean => {
  const o = foldOutcome(f)
  return o.kind === 'ok' && !o.substantive
}
/**
 * Owner positive: a wire 2xx, no typed denial error and a codec `ok` outcome (a 200 REST denial envelope is a denial).
 * A read must carry a substantive wire body (a login shell / empty body is no readback); a write answers JSON, no body or
 * substantive text (never a markup login shell).
 */
const succeeded = (f: FactExchange): boolean =>
  isHttp2xx(f.status) &&
  !f.hasTypedDenialError &&
  f.semanticOutcome === 'ok' &&
  (f.isSubstantive || (effectRank(f) > 0 && (f.responseJson !== undefined || bodiless(f))))
/** A success, or (state-changing) any redirect, which may have committed (PRG). */
const mayHaveSucceeded = (f: FactExchange): boolean =>
  isHttp2xx(f.status) || (effectRank(f) !== 0 && outcomeIsRedirect(foldStatus(f.status)))
/** Header plane without body framing (a GET witness never carries the probe body's content type). */
const planeOf = (f: FactExchange): HeaderPlane => ({
  attestedAuthHeaders: f.attestedAuthHeaders,
  requestHeaders: Object.fromEntries(
    Object.entries(f.requestHeaders).filter(([k]) => k.trim().toLowerCase() !== 'content-type'),
  ),
})

/**
 * QA-0B992CAB0: the raw request header record repeats a (case-insensitive) name. The fact plane keeps only the last
 * copy, while a first-wins server may authenticate (or shape) on the shadowed one, so no principal or plane binds over it.
 */
const repeatsHeaderName = (ex: Ex): boolean => {
  const names = Object.keys(ex.requestHeaders ?? {}).map(k => k.trim().toLowerCase())
  return new Set(names).size !== names.length
}

export interface MidTierPeerWitnessInput {
  readonly graph: EvidenceFactGraph
  /** Every exchange the oracle judged (anchor, probe, controls, anon, transcript). */
  readonly pool: readonly Ex[]
  readonly anchor: Ex
  readonly probe: Ex
  readonly probeFact: FactExchange
  readonly attackerPersona: string
  readonly victimId: string
}
interface Rec {
  readonly ex: Ex
  readonly f: FactExchange
}

/** C106-W0: the strict exact-object reader `bindEvidence` applies to an `exact_id` citation (no cited fact). */
const strictObjectTarget = (ex: OracleExchangeLike, id: string): boolean =>
  targetsExactObject(ex, id, undefined, true)

/** `x` is a REST exchange on the probe's origin naming the principal_b object (path segment, query or body). */
function namesObject(x: Rec, pf: FactExchange, victimId: string): boolean {
  return (
    x.f.transport === 'rest' &&
    bindEvidence([
      { dimension: 'origin', claim: pf.origin, citation: x.f.origin },
      {
        dimension: 'object',
        via: 'exact_id',
        claimObjectId: victimId,
        citation: x.ex,
        targetsObject: strictObjectTarget,
      },
    ]).bound
  )
}

/** The raw query of `f` (after `?`, before `#`; `''` when none). */
const rawQueryOf = (f: FactExchange): string => {
  const head = f.pathAndQuery.split('#', 1)[0] ?? '',
    q = head.indexOf('?')
  return q < 0 ? '' : head.slice(q + 1)
}
/**
 * DJ6-G10: the witness addresses the probe's object: a query-free request, or ONE query pair (under both `+` readings,
 * no `;`, duplicate, bracket or flag ambiguity) whose decoded value is exactly the object id, on the probe's own
 * decoded query reading (a filter / search / paging query is never an object address).
 */
function witnessAddressesObject(f: FactExchange, pf: FactExchange, victimId: string): boolean {
  if (!f.pathAndQuery.includes('?')) return true
  const raw = rawQueryOf(f)
  if (raw === '' || raw.includes(';') || raw.startsWith('?')) return false
  return (
    (['form', 'literal'] as const).every(plus => {
      const r = decodeUrlencodedPlane(raw, plus)
      return (
        r.kind === 'pairs' &&
        !hasAmbiguousQuerySyntax(raw, r.pairs) &&
        r.pairs.length === 1 &&
        r.pairs[0]![1] === victimId
      )
    }) && sameQueryReading(f.pathAndQuery, pf.pathAndQuery)
  )
}
/** A `Location` spelling two URL readers may resolve apart: a comma, whitespace, backslash or control character. */
const foldedLocation = (loc: string): boolean =>
  [...loc].some(ch => {
    const code = ch.charCodeAt(0)
    return ch === ',' || ch === '\\' || ch.trim() === '' || code <= 0x1f || code === 0x7f
  })
/**
 * DJ6-G10 (N3-302 parity, `object-binding-prg-peer.ts`): the prober's read witness answered a denial-shaped redirect
 * (never a login / IdP bounce: an authenticated prober bounced to login is a broken session) whose ONE `Location`
 * resolves on the witness's own http(s) origin, with no query, fragment or escape, off the object's own path, and sets
 * no cookie; the same credential read exactly that target after the redirect and before the probe, and EVERY such read
 * (veto polarity: any that may lie in that window) is the prober's strict `403` read on the origin.
 */
function forbiddenFollow(wit: Rec, all: readonly Rec[], probe: Ex): boolean {
  const { ex, f } = wit
  if (foldStatus(f.status).kind !== 'redirect' || isLoginBounce(f)) return false
  const hdr = (name: string): string[] =>
    Object.entries(f.responseHeaders).flatMap(([k, v]) =>
      k.trim().toLowerCase() === name ? [v] : [],
    )
  const locs = hdr('location'),
    loc = locs.length === 1 ? locs[0]!.trim() : ''
  const base = URL.parse(f.pathAndQuery, f.origin.trim()),
    t = loc !== '' && base !== null ? URL.parse(loc, base) : null
  const fp = normStr(ex.credentialFingerprint)
  if (
    t === null ||
    base === null ||
    fp === '' ||
    foldedLocation(loc) ||
    hdr('set-cookie').length > 0 ||
    (base.protocol !== 'http:' && base.protocol !== 'https:') ||
    t.origin !== base.origin ||
    t.search !== '' ||
    t.hash !== '' ||
    t.pathname.includes('%') ||
    t.pathname.replace(/\/+$/, '') === objPath(f)
  )
    return false
  const follows = all.filter(
    x =>
      x.f.exchangeId !== f.exchangeId &&
      normStr(x.ex.credentialFingerprint) === fp &&
      rawPath(x.f) === t.pathname &&
      isBetweenSeq(x.ex, ex, probe),
  )
  return (
    follows.length > 0 &&
    follows.every(
      x =>
        !x.f.pathAndQuery.includes('?') &&
        normStr(x.f.origin) === normStr(f.origin) &&
        effectRank(x.f) === 0 &&
        !isAnonExchange(x.ex) &&
        normStr(x.ex.actorPersona) === normStr(ex.actorPersona) &&
        !isStaleGenerationEvidence(x.ex) &&
        creditsBetweenSeq(x.ex, ex, probe) &&
        foldStatus(x.f.status).kind === 'forbidden',
    )
  )
}

/** The monotone same-object denial witness; returns {@link MISSING_PEER_WITNESS} or null when one holds. */
export function assessMidTierPeerWitness(w: MidTierPeerWitnessInput): string | null {
  const pf = w.probeFact,
    path = objPath(pf),
    victim = normStr(w.anchor.actorPersona)
  const af = w.graph.exchangesById.get(oracleFactId(w.anchor))
  if (!af || pf.transport !== 'rest' || effectRank(pf) < 1 || !victim) return MISSING_PEER_WITNESS
  const seen = new Set<string>()
  // Host stale-generation tags void positive credit by fact id (any tagged pool copy taints every copy); contradictions
  // and state changes keep stale exchanges (fail-closed).
  const stale = new Set(w.pool.filter(isStaleGenerationEvidence).map(oracleFactId))
  const fresh = (x: Rec): boolean => !stale.has(x.f.exchangeId)
  const all: Rec[] = w.pool.flatMap(ex => {
    const f = w.graph.exchangesById.get(oracleFactId(ex))
    return f && !seen.has(f.exchangeId) && seen.add(f.exchangeId) ? [{ ex, f }] : []
  })
  // The probe's exact concrete object (never a parent, sibling or sub-path) on its origin.
  const onObj = all.filter(x => objPath(x.f) === path && namesObject(x, pf, w.victimId))
  // R3-05: the witness and the owner contrast use the probe's EXACT request path (no trailing-slash folding: a strict
  // router's `/:id/` may be a route-level denial for every principal); contradictions keep the folded object scope.
  const exact = all.filter(x => rawPath(x.f) === rawPath(pf) && namesObject(x, pf, w.victimId))
  const by = (set: readonly Rec[], persona: string): Rec[] =>
    set.filter(x => !isAnonExchange(x.ex) && normStr(x.ex.actorPersona) === persona)
  const prober = by(onObj, w.attackerPersona),
    owner = by(onObj, victim),
    exactOwner = by(exact, victim)
  const holds = (wit: Rec): boolean => {
    const { ex, f } = wit,
      r = effectRank(f)
    if (!fresh(wit)) return false
    // Strictly monotone: an equal effect (a denied PATCH beside an allowed PUT) is a field-level rule, never isolation.
    if (r < 0 || r >= effectRank(pf) || !witnessAddressesObject(f, pf, w.victimId)) return false
    if (!creditsBetweenSeq(ex, w.anchor, w.probe)) return false
    if (foldStatus(f.status).kind !== 'forbidden' && !forbiddenFollow(wit, all, w.probe))
      return false
    const sameFp = normStr(ex.credentialFingerprint) === normStr(w.probe.credentialFingerprint)
    if (repeatsHeaderName(ex) || repeatsHeaderName(w.probe)) return false
    const bound = bindEvidence([
      { dimension: 'principal', claim: planeOf(pf), citation: planeOf(f) },
      { dimension: 'requestPlane', claim: planeOf(pf), citation: planeOf(f) },
    ]).bound
    if (!bound || !sameFp) return false
    // Any prober success at or below the denied effect on this object contradicts the denial.
    const contradicted = prober.some(x => effectRank(x.f) <= r && mayHaveSucceeded(x.f))
    // DJ6-G10: a query-addressed witness binds only an owner contrast on the same decoded query reading.
    const sameOp = (x: Rec): boolean =>
      bindEvidence([operationRequirement(f, x.f)]).bound &&
      (!f.pathAndQuery.includes('?') || sameQueryReading(x.f.pathAndQuery, f.pathAndQuery))
    const contrast = exactOwner.some(x => fresh(x) && sameOp(x) && succeeded(x.f))
    const alive = owner.some(
      x =>
        fresh(x) && effectRank(x.f) === 0 && creditsBetweenSeq(x.ex, ex, w.probe) && succeeded(x.f),
    )
    // No state change naming the object (any principal, any path) between the denial and the probe.
    const changed = all.some(
      x =>
        x.f.exchangeId !== pf.exchangeId &&
        effectRank(x.f) !== 0 &&
        isBetweenSeq(x.ex, ex, w.probe) &&
        mayHaveSucceeded(x.f) &&
        namesObject(x, pf, w.victimId),
    )
    return !contradicted && contrast && alive && !changed
  }
  return by(exact, w.attackerPersona).some(holds) ? null : MISSING_PEER_WITNESS
}
