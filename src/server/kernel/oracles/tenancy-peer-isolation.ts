/**
 * R3-05 `tenancy_canary` same-tenant horizontal peer isolation (`peerIsolation`; pure, sync, fail-closed): an equal,
 * non-elevated peer reading/mutating principal_b's fresh host-minted seed object that is absent from the peer's own
 * collection baseline. Split verbatim out of `tenancy-peer-unauth.ts` (now a pure re-export shim,
 * `scripts/path-moves.d/wru-gap1-tenancy-peer-unauth-strangler.json`).
 */
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { assessMidTierPeerWitness, peerTierOf } from './tenancy-peer-midtier.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../support/tenancy-types.ts'
import { requestPlaneParityGap } from '../support/signed-url-exchange.ts'
import { hasQueryConflict } from './tenancy-context-swap.ts'
import { rawResponseContainsCanary, targetsExactObject } from './tenancy-secondary-fk.ts'
import { sameConcreteObject, servedCustodyMayHold } from './tenancy-visibility.ts'
import {
  sameBodyReading,
  sameQueryReading,
} from '../support/tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import { anonArmOf, isAnonReplayRefused } from '../support/anon-replay-refusal.ts'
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

type Ex = TenancyCanaryExchange
/** The probe's own concrete parent collection (its concrete object path minus the last segment). */
const concreteParent = (x: FactExchange): string => objPath(x).replace(/\/[^/]+$/, '')
/**
 * BH49 request-plane binding of two same-principal reads (afterRead vs before-read, peer baseline vs probe): same origin,
 * Host and negotiated representation (R3-05: a vendor-versioned Accept re-routes the read; an Accept-Language locale with
 * no translation 404s), no duplicate / conflicting query key, and
 * BH39 `requestPlaneParityGap` over the RAW wire headers (the fact graph keeps one value per lower-cased name, so a
 * case-variant duplicate could hide a swapped tenant selector).
 */
export function sameRequestPlane(a: Ex, af: FactExchange, b: Ex, bf: FactExchange): boolean {
  return (
    normStr(af.origin) === normStr(bf.origin) &&
    ['host', 'accept', 'accept-language'].every(h => rawHdr(a, h) === rawHdr(b, h)) &&
    !hasQueryConflict(a) &&
    !hasQueryConflict(b) &&
    sameQueryReading(af.pathAndQuery, bf.pathAndQuery) &&
    !requestPlaneParityGap(
      { ...af, requestHeaders: a.requestHeaders ?? {} },
      { ...bf, requestHeaders: b.requestHeaders ?? {} },
    )
  )
}
/**
 * C60: `x` provably sent after `open` completed and completed before `close` was sent, in sealed host custody order
 * (`placeIn` = `inside`; never raw completion `seq`). A straddling, mixed-stamp, self-cited or unsealed arm never credits.
 */
function provablyBetween(open: FactExchange, x: FactExchange, close: FactExchange): boolean {
  const v = sealFacts([open, x, close]),
    [ro, rx, rc] = [open, x, close].map(f => refIn(v, f))
  return !!v && !!ro && !!rx && !!rc && v.placeIn(rx, { open: ro, close: rc }) === 'inside'
}
/**
 * BH91 (R3-05): a peer baseline proves the object is absent from the peer's collection only when the response is provably
 * the whole collection. Decided structurally, never by paging-key names: a cursor, next/prev link, has-more flag of
 * either polarity, page number, page size or total all read alike without their key, so any Link header, a second
 * array, or any envelope leaf besides null, an empty string or a self link (no query) marks the page incomplete. The
 * single row array is never descended; an exhausted bounded walk is unseen, so incomplete. REST baseline requests
 * already carry no query or body (`isCanonical`), so page/limit parameters never reach here. C62: a non-JSON (HTML /
 * text) or scalar body is never proven whole (its pager is markup), so only a bare JSON row array or object qualifies.
 * C62 H1: a non-JSON body is `markup` (never whole; the peer claim then needs the same-object denial witness instead),
 * a JSON scalar stays `partial`.
 */
function baselineShape(ex: Ex, f: FactExchange): 'whole' | 'markup' | 'partial' {
  if (Object.keys(ex.responseHeaders ?? {}).some(k => k.trim().toLowerCase() === 'link'))
    return 'partial'
  if (f.responseJson == null) return 'markup'
  if (!isRec(f.responseJson)) return Array.isArray(f.responseJson) ? 'whole' : 'partial'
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
 * Peer tier gate ({@link peerTierOf}): both roles ranked, equal and below admin; a mid-tier pair (above member) needs
 * the exact same role name and, in {@link assessPeerIsolation}, the monotone same-object denial witness. An org
 * admin/owner (or any elevated or unranked role) reading a member's object is legitimate visibility, never a peer IDOR.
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

/** Peer negative controls (after the boundary witness); returns the reject code, or null when every control holds. */
export function assessPeerIsolation(w: PeerIsolationInput): string | null {
  const { victimCanary } = w.input
  const isAttacker = (ex: Ex): boolean =>
    !isAnonExchange(ex) && normStr(ex.actorPersona) === w.attackerPersona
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
    if (served(victimCanary) || served(w.victimId)) return 'shared_tenant_resource'
  }
  // The peer's own unfiltered read of the probe's concrete parent collection, between the principal_b anchor and the probe,
  // must exist (and, per the scan above, omit the object): an org-wide collection would list it. BH49: a template-equal
  // sibling parent (numeric / UUID ids collapse to `:id`) trivially omits the object and never stands in for it.
  // C60: the baseline must provably follow the anchor's completion (a read sent before the write committed omits it).
  const b = w.input.attackerBaselineExchange,
    bf = b ? factOf(w.graph, b) : undefined,
    af = factOf(w.graph, w.anchor)
  if (!b || !bf || !af || !isAttacker(b) || !provablyBetween(af, bf, w.probeFact))
    return 'missing_attacker_baseline_control'
  const shape = baselineShape(b, bf),
    base = peerTierOf(w.anchor.actorRole, w.input.probeExchange.actorRole) === 'base'
  // C62 H1: mid-tier peers and markup baselines both need the monotone same-object denial witness.
  const witness =
    shape === 'markup' || !base
      ? assessMidTierPeerWitness({ ...w, pool: w.pending, probe: w.input.probeExchange })
      : null
  if (
    !isHttp2xx(bf.status) ||
    bf.semanticOutcome !== 'ok' ||
    bf.hasTypedDenialError ||
    shape === 'partial' ||
    (shape === 'markup' && base && witness !== null)
  ) {
    return 'missing_attacker_baseline_control'
  }
  if (
    objPath(bf) !== concreteParent(w.probeFact) ||
    !sameRequestPlane(b, bf, w.input.probeExchange, w.probeFact) ||
    !w.isCanonical(b, bf, [w.victimId, victimCanary])
  ) {
    return 'missing_attacker_baseline_control'
  }
  // QA d3b9c4fcf (CREDIT polarity): the anon control binds the probe's own origin/Host authority, single decoded
  // query & body reading, non-overridden method, credential-free anon status, fresh generation, and post-anchor order —
  // never a repeated-key spelling `sameConcreteTarget` (VETO polarity) folds last-wins onto it, or a cross-vhost / stale 401.
  const probeAuth = authorityOf(w.probeFact, rawHdr(w.input.probeExchange, 'host'))
  const anonDenied = w.anon.some(a => {
    const f = factOf(w.graph, a)
    if (
      !f ||
      isStale(a) ||
      authorityOf(f, rawHdr(a, 'host')) !== probeAuth ||
      !isAnonReplayRefused(anonArmOf(a, f), AUTH_DENIED, rawResponseContainsCanary(a, victimCanary))
    )
      return false
    const av = sealFacts([af, f]),
      ra = refIn(av, af),
      rf = refIn(av, f)
    return (
      !!av &&
      !!ra &&
      !!rf &&
      av.order(ra, rf) === 'before' &&
      sameConcreteObject(f, w.probeFact, [w.victimId]) &&
      sameQueryReading(f.pathAndQuery, w.probeFact.pathAndQuery) &&
      sameBodyReading(f, w.probeFact)
    )
  })
  return anonDenied ? witness : 'missing_same_object_anon_control'
}

