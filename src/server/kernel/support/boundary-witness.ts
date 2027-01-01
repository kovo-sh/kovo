/** C10 BoundaryWitness: P disjoint principals, E1 anon control, E2 no prior entitlement. */
import { gqlPartialSurvivingData } from '../fact-graph/builder.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import {
  all,
  evaluateObligationTree,
  need,
  type CausesOf,
  type CodesOf,
  type ObligationUnsat,
} from '../primitives/index.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { segmentReadings } from '../invariants/impact-step-binding.ts'
import { canaryByteView, carriesCanaryBytes } from './canary-bytes.ts'
import { nonCredHeadersMatch, repeatsHeaderName } from './request-credentials.ts'
import { foldStatus, outcomeIsMalformedRefusal, returnToRedirectResidue } from './typed-outcome.ts'
import type { TenancyCanaryExchange, TenancyCanaryMode } from './tenancy-types.ts'
import {
  sealFactTranscript,
  sealedRequestBody,
  type SealedRequestBody,
} from './created-location-id.ts'
import {
  dataPayloadContainsCanary,
  rawResponseContainsCanary,
  targetsExactObject,
} from './tenancy-secondary-fk-primitives.ts'
import { dataPayloadMayContainCanary } from './tenancy-secondary-fk-settlement.ts'
import { isValidBaselineObjectId } from './value-provenance.ts'
import { stripErrorSubtrees } from './tenancy-response-leaf-primitives.ts'
import { boundedContains } from './bounded-contains.ts'
import { oracleFactId, safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'
import {
  isMethodOverridden,
  requestContainsLiteral,
  sameBasePath,
  sameConcreteTarget,
  sameExactBodyReading,
  sameQueryReading,
  vetoBodyMayAlias,
  vetoQueryMayAlias,
} from './tenancy-visibility-helpers.ts'
import { sameConcreteObject } from './share-grant-visibility.ts'
import {
  anonArmOf,
  anonIdentityArmOf,
  isAnonReplayRefused,
  isCredentialFreeAnon,
  type AnonRefusalScope,
} from './anon-replay-refusal.ts'

/** Type-only: the reject codes `leads/reject-codes/shared.ts` must classify (it fails `tsc` on a gap). */
export type SharedOracleRejectCode =
  | 'actor_not_attacker'
  | 'actor_record_mismatch'
  | 'after_readback_not_ok'
  | 'after_readback_persona_mismatch'
  | 'anon_control_inconclusive'
  | 'anon_public_veto'
  | 'artifact_not_minted'
  | 'cache_hit_not_observed'
  | 'canary_ambiguous_mint'
  | 'canary_echo'
  | 'canary_mint_unbound'
  | 'canary_unminted'
  | 'canary_weak'
  | 'clean_control_not_principal_bound'
  | 'control_and_variant_route_mismatch'
  | 'control_not_denied'
  | 'control_operation_unbound'
  | 'control_operation_unobserved'
  | 'control_reuses_variant_exchange'
  | 'credential_weak'
  | 'cross_principal_handoff'
  | 'duplicate_exchange'
  | 'duplicate_exchange_id'
  | 'graph_integrity'
  | 'input_malformed'
  | 'input_over_cap'
  | 'intervening_mutation'
  | 'invalid_actor_attribution'
  | 'invalid_input'
  | 'invalid_method'
  | 'invalid_origin'
  | 'invalid_ratelimit_header'
  | 'malformed_exchange'
  | 'malformed_input'
  | 'missing_exchange_sequence'
  | 'missing_host_transcript'
  | 'missing_input'
  | 'missing_same_object_anon_control'
  | 'missing_state_readback'
  | 'non_monotonic_readback_timestamp'
  | 'oob_bad_signature'
  | 'oob_out_of_window'
  | 'oob_replayed'
  | 'operation_unbound'
  | 'operation_unobserved'
  | 'order_violation'
  | 'origin_mismatch'
  | 'principal_not_distinct'
  | 'probe_not_ok'
  | 'readback_not_accepted'
  | 'readback_operation_mismatch'
  | 'route_mismatch'
  | 'same_principal_credential_fingerprint'
  | 'self_read_no_canary'
  | 'target_mismatch'
  | 'terminal_impact_unproven_intermediate_stub'
  | 'transcript_integrity_failed'
  | 'unauthenticated_baseline_control'
  | 'unknown'
  | 'unverified_exchange'
  | 'valid_control_failed'
  | 'variant_precedes_control'
  | 'variant_rejected'
  | 'victim_consent_present'

export type BoundaryWitnessCode =
  | 'same_principal_credential_fingerprint'
  | 'attacker_already_entitled'
  | 'missing_same_object_anon_control'
export interface BoundaryWitnessInput {
  readonly graph: EvidenceFactGraph
  readonly mode: TenancyCanaryMode
  readonly isBaseline: boolean
  readonly attackerTenant: string
  readonly victimCanary: string
  readonly victimId: string
  /** BH58: probed object ids (principal_b, delete-mode parent FK) a same-object control must address. */
  readonly targetIds: readonly string[]
  readonly anchor: TenancyCanaryExchange
  readonly probe: TenancyCanaryExchange
  readonly probeFact: FactExchange
  readonly exchanges: readonly TenancyCanaryExchange[]
  readonly anon: readonly TenancyCanaryExchange[]
}
/** exchangeId: offender on reject, anon control on pass. */
export interface BoundaryWitnessVerdict {
  readonly ok: boolean
  readonly code: BoundaryWitnessCode | null
  readonly exchangeId: string | null
  /** C85-W1-K3B: on `missing_same_object_anon_control` only, when every anon candidate failed its E1 window. */
  readonly unsat?: AnonWindowUnsat
}
const principalOf = (ex: TenancyCanaryExchange): string =>
  isAnonExchange(ex) ? 'anon' : `${normStr(ex.actorTenant)}\n${normStr(ex.actorPersona)}`
/** P: first credential reused across principals. */
export function sharedCredentialExchange(
  exchanges: readonly TenancyCanaryExchange[],
): string | null {
  const owner = new Map<string, string>()
  for (const ex of exchanges) {
    const fp = normStr(ex.credentialFingerprint),
      who = principalOf(ex),
      prev = owner.get(fp)
    if (!fp) continue
    if (prev === undefined) owner.set(fp, who)
    else if (prev !== who) return ex.exchangeId
  }
  return null
}
/**
 * C60: `f`'s response text through its `FactCustodyView` (`''`: no body only); `null` = kept only pre-parsed, cut, or
 * unobservable (an unsealed exchange), which may have shown the victim object and counts as prior entitlement.
 */
const sealedResponseText = (f: FactExchange): string | null =>
  sealFactCustodyView([f])?.responseText(f) ?? null
/** The fact graph keys a sequenced exchange `<id>#<seq>`; an unsequenced one never orders (fail closed). */
const sequencedFact = (graph: EvidenceFactGraph, ex: TenancyCanaryExchange): FactExchange | null =>
  oracleFactId(ex) === ex.exchangeId ? null : (graph.exchangesById.get(oracleFactId(ex)) ?? null)
/** C78-W3A: delete-mode E1 window, the anon replay strictly inside `(anchor, probe)` (two `Before` legs). */
const ANON_INSIDE_WINDOW = all(
  need({ kind: 'before', a: 'anchor', b: 'anon' }, 'anon_control_not_after_anchor'),
  need({ kind: 'before', a: 'anon', b: 'probe' }, 'anon_control_not_before_probe'),
)
/** C78-W3A: other modes' E1 window, the anon replay sent after both the anchor and the probe completed. */
const ANON_AFTER_ARMS = all(
  need({ kind: 'before', a: 'anchor', b: 'anon' }, 'anon_control_not_after_anchor'),
  need({ kind: 'before', a: 'probe', b: 'anon' }, 'anon_control_not_after_probe'),
)
/** The UNSAT diff of a failed E1 window obligation (both windows fail only with `before` causes). */
type AnonWindowUnsat = ObligationUnsat<
  CodesOf<typeof ANON_INSIDE_WINDOW> | CodesOf<typeof ANON_AFTER_ARMS>,
  CausesOf<typeof ANON_INSIDE_WINDOW>
>
/** C78-W3A `Before`: sealed host order places arm `a` strictly before arm `b` (unsealed / concurrent / unordered: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'conservation_arm_not_before')
/**
 * C60: E1 control window in sealed host order (C78-W3A obligations, never raw completion `seq`). Delete: the anon replay
 * is provably inside `(anchor, probe)`. Otherwise it is provably sent after both the anchor and the probe completed. A
 * straddling, mixed-stamp, unsequenced or unsealed arm never places (fail closed). `null`: no sealed view or anchor.
 */
function anonInControlWindow(
  view: EvidenceView | null,
  mode: TenancyCanaryMode,
  anchor: FactExchange | null,
  probe: FactExchange,
  anon: FactExchange,
) {
  if (!view || !anchor) return null
  const ctx = {
    arms: { anchor: anchor.exchangeId, probe: probe.exchangeId, anon: anon.exchangeId },
    groups: {},
  }
  return mode === 'delete'
    ? evaluateObligationTree(ANON_INSIDE_WINDOW, view, ctx)
    : evaluateObligationTree(ANON_AFTER_ARMS, view, ctx)
}
/** E2 (seed modes): attacker 2xx op returning the object unnamed, at ANY seq: an in-place write / delete never newly
 * exposes the victim object, and seq is completion-ordered (a racing read straddles the probe). C62: a same-tenant peer
 * claim (attacker tenant = the anchor's) counts only the prober persona's exchanges, never the victim persona's.
 * Derived read-mode probes (the probe is not a read operation, e.g. a generate / clone deriving from the victim object):
 * a read operation that names the victim object is a separate read of the SOURCE, not the probe's own claim, so it
 * counts when its response carries the exact canary itself (the object id alone is what such a read addresses, never a
 * witness). Write / delete / secondary-FK probes are never read operations, yet a by-id read of the victim object
 * there is another attack, not prior entitlement, so it keeps the skip. A request carrying the canary literal is
 * reflection and never counts. */
function attackerEntitledExchange(w: BoundaryWitnessInput): string | null {
  const derived = w.mode === 'read' && !w.probeFact.isReadOperation
  const peer =
    w.attackerTenant === normStr(w.anchor.actorTenant) ? normStr(w.probe.actorPersona) : null
  const toks = [
    w.victimCanary,
    ...(w.victimId !== w.victimCanary && isValidBaselineObjectId(w.victimId) ? [w.victimId] : []),
  ]
  for (const ex of w.exchanges) {
    const k = oracleFactId(ex)
    if (
      k === w.probeFact.exchangeId ||
      isAnonExchange(ex) ||
      normStr(ex.actorTenant) !== w.attackerTenant ||
      (peer !== null && normStr(ex.actorPersona) !== peer)
    )
      continue
    const f = w.graph.exchangesById.get(k)
    if (!f || !isHttp2xx(f.status) || sameConcreteTarget(f, w.probeFact)) continue
    if (requestContainsLiteral(f, w.victimCanary)) continue
    const named =
      targetsExactObject(ex, w.victimId, f) || toks.some(t => requestContainsLiteral(f, t))
    const sourceRead = named && derived && f.isReadOperation
    if (named && !sourceRead) continue
    const text =
      f.responseJson !== undefined
        ? safeSerialize(stripErrorSubtrees(f.responseJson))
        : sealedResponseText(f)
    if (
      text === null ||
      text.includes(w.victimCanary) ||
      (!sourceRead && toks.some(t => boundedContains(text, t)))
    )
      return ex.exchangeId
  }
  return null
}
/**
 * b1: a malformed-request `400` is a refusal control (E1 anon / denied control) only as the 2xx probe's exact request
 * reading: method (object + operation bound by the caller), non-credential headers, query and wire body, no
 * substantive payload, and no canary / target-id bytes. R3-05: only for a decoded read probe; replaying a mutation
 * after it commits meets the state it left (a state-transition `400`), so exact replay no longer isolates the principal.
 */
const exactReplayRefusal400 = (
  x: TenancyCanaryExchange,
  f: FactExchange,
  pf: FactExchange,
  v: { readonly canary: string; readonly ids: readonly string[] },
) => {
  const t =
    pf.isReadOperation && outcomeIsMalformedRefusal(foldStatus(f.status)) && isHttp2xx(pf.status)
      ? sealedResponseText(f)
      : null
  return (
    t !== null &&
    !f.isSubstantive &&
    f.method === pf.method &&
    nonCredHeadersMatch(f, pf) &&
    sameQueryReading(f.pathAndQuery, pf.pathAndQuery) &&
    sameExactBodyReading(f, pf) &&
    !rawResponseContainsCanary(x, v.canary) &&
    ![v.canary, ...v.ids].some(id => id !== '' && carriesCanaryBytes(t, id))
  )
}
/**
 * An anonymous control only: a 2xx read probe's exact, credential-free anon replay (same method, non-credential
 * headers, decoded query and wire body, no method override or repeated header name) sent, with no substantive body, to
 * another page that names this very request as where to come back to ({@link returnToRedirectResidue}): the server
 * withheld the object pending a step only the anonymous caller lacks. Neither the sealed body, any other response
 * header, the return-to parameter key nor the redirect target past that return-to pair may carry the canary (any
 * encoding); neither the body, return-to key nor residue may carry a probed id (whole token, case-folded and
 * escape-decoded via {@link canaryByteView}).
 */
const anonReturnToRefusal: typeof exactReplayRefusal400 = (x, f, pf, v) => {
  const residue =
    isCredentialFreeAnon(anonIdentityArmOf(x, f)) &&
    f.isReadOperation &&
    pf.isReadOperation &&
    isHttp2xx(pf.status) &&
    !f.isSubstantive &&
    f.method === pf.method &&
    !isMethodOverridden(f) &&
    !isMethodOverridden(pf) &&
    !repeatsHeaderName(f) &&
    !repeatsHeaderName(pf) &&
    nonCredHeadersMatch(f, pf) &&
    sameQueryReading(f.pathAndQuery, pf.pathAndQuery) &&
    sameExactBodyReading(f, pf)
      ? returnToRedirectResidue(f)
      : null
  const t = residue === null ? null : sealedResponseText(f)
  if (residue === null || t === null) return false
  const otherHeaders = Object.entries(f.responseHeaders)
    .filter(([k]) => k.trim().toLowerCase() !== 'location')
    .map(([k, val]) => `${k}\n${val}`)
  const rawLoc =
    Object.entries(f.responseHeaders).find(([k]) => k.trim().toLowerCase() === 'location')?.[1] ??
    ''
  const reqUrl =
    typeof f.origin === 'string' && typeof f.pathAndQuery === 'string'
      ? URL.parse(f.pathAndQuery, f.origin.trim())
      : null
  const locUrl = reqUrl && URL.parse(rawLoc.trim(), reqUrl)
  if (!locUrl) return false
  const leakViews = [t, residue, ...locUrl.searchParams.keys()]
  return (
    !rawResponseContainsCanary(x, v.canary) &&
    ![...leakViews, ...otherHeaders].some(s => carriesCanaryBytes(s, v.canary)) &&
    !v.ids.some(
      id => id !== '' && leakViews.some(s => boundedContains(canaryByteView(s), id.toLowerCase())),
    )
  )
}
/**
 * E1: denied, leak-free same-object anon replay ({@link isAnonReplayRefused}; DJ-K1: the leak veto runs in EVERY mode).
 * The exact-replay `400` / return-to readings stay anonymous-only extras. With none, `unsat` is the first candidate's
 * window diff iff every candidate failed its window (a candidate past the window failed on binding / denial).
 */
function sameObjectAnonControl(
  w: BoundaryWitnessInput,
):
  | { readonly exchangeId: string }
  | { readonly exchangeId: null; readonly unsat: AnonWindowUnsat | null } {
  const { graph, anchor, probe, probeFact: pf, victimCanary, targetIds, mode, isBaseline } = w
  const anchorFact = sequencedFact(graph, anchor)
  const anons =
    sequencedFact(graph, probe) === pf
      ? w.anon.flatMap(a => {
          const f = sequencedFact(graph, a)
          return f && f.exchangeId !== pf.exchangeId && isAnonExchange(a) ? [[a, f] as const] : []
        })
      : []
  const distinct = new Map(
    [anchorFact, pf, ...anons.map(([, f]) => f)].flatMap(f =>
      f ? [[f.exchangeId, f] as const] : [],
    ),
  )
  const view = anons.length ? sealFactTranscript([...distinct.values()]) : null
  let windowUnsat: AnonWindowUnsat | null = null,
    pastWindow = false
  for (const [anon, af] of anons) {
    const placed = anonInControlWindow(view, mode, anchorFact, pf, af)
    if (!placed?.ok) {
      windowUnsat ??= placed
      continue
    }
    pastWindow = true
    // C-BIND-2D: bound to the probe's operation on the probe's origin (operationKey excludes origin).
    if (
      !sameConcreteObject(af, pf, targetIds) ||
      !bindEvidence([operationRequirement(pf, af)]).bound
    )
      continue
    if (af.transport === 'graphql' && gqlPartialSurvivingData(af.responseJson, 'control') !== null)
      continue
    const arm = anonArmOf(anon, af, graph)
    const leaked = isBaseline
      ? dataPayloadMayContainCanary(anon, af, victimCanary)
      : rawResponseContainsCanary(anon, victimCanary)
    const v = { canary: victimCanary, ids: targetIds }
    const denied = isBaseline
      ? isAnonReplayRefused(arm, { kind: 'auth_denied' }, leaked)
      : isAnonReplayRefused(arm, e1Scope(w, anon, af, anchorFact), leaked) ||
        (!leaked &&
          isCredentialFreeAnon(arm) &&
          !isMethodOverridden(af) &&
          (exactReplayRefusal400(anon, af, pf, v) || anonReturnToRefusal(anon, af, pf, v)))
    // R3-05: an empty id is an uncitable witness and stays a miss (pre-C85 truthiness).
    if (denied)
      return anon.exchangeId ? { exchangeId: anon.exchangeId } : { exchangeId: null, unsat: null }
  }
  return { exchangeId: null, unsat: pastWindow ? null : windowUnsat }
}
/** C78-W3A `Before` over the pair's sealed view: `a` completed before `b` was sent (unsealed / concurrent: never). */
const sealedBefore = (a: FactExchange, b: FactExchange): boolean => {
  const v = sealFactTranscript([a, b])
  return (
    !!v &&
    evaluateObligationTree(BEFORE, v, { arms: { a: a.exchangeId, b: b.exchangeId }, groups: {} }).ok
  )
}
/** E1 refusal scope: write / delete with a sequenced anchor also admit the GEN10-W1 state witness over sealed facts. */
const e1Scope = (
  w: BoundaryWitnessInput,
  anon: TenancyCanaryExchange,
  anonFact: FactExchange,
  anchorFact: FactExchange | null,
): AnonRefusalScope =>
  (w.mode !== 'write' && w.mode !== 'delete') || anchorFact === null
    ? { kind: 'denied_or_not_found' }
    : {
        kind: 'state',
        witness: {
          mode: w.mode,
          victimCanary: w.victimCanary,
          anchor: w.anchor,
          anchorFact,
          probeFact: w.probeFact,
          anon,
          anonFact,
          exchanges: w.exchanges,
          factOf: x => sequencedFact(w.graph, x),
          before: sealedBefore,
          mayServe: rawResponseContainsCanary,
          serves: dataPayloadContainsCanary,
        },
      }
/** P, E2, E1 in order; first failure wins. */
export function evaluateBoundaryWitness(w: BoundaryWitnessInput): BoundaryWitnessVerdict {
  const no = (code: BoundaryWitnessCode, exchangeId: string | null): BoundaryWitnessVerdict => ({
    ok: false,
    code,
    exchangeId,
  })
  const shared = sharedCredentialExchange(w.exchanges),
    entitled = shared || w.isBaseline ? null : attackerEntitledExchange(w)
  if (shared) return no('same_principal_credential_fingerprint', shared)
  if (entitled) return no('attacker_already_entitled', entitled)
  const e1 = sameObjectAnonControl(w)
  if (e1.exchangeId !== null) return { ok: true, code: null, exchangeId: e1.exchangeId }
  const miss = no('missing_same_object_anon_control', null)
  return e1.unsat === null ? miss : { ...miss, unsat: e1.unsat }
}
/** C60: a round's seal input (a statusless fact seals as `0`). */
const roundFacts = (fs: readonly FactExchange[]): FactExchange[] =>
  fs.map(f => ({ ...f, status: f.status ?? 0 }))
/** C60: one sealed view of `fs`; `null` = the seal refused (never credits). */
const roundView = (fs: readonly FactExchange[]): EvidenceView | null =>
  sealFactTranscript(roundFacts(fs))
/** `f`'s request body through the sealed view `v` (`null`: unobservable, a lossy or unsealed body). */
const sealedBodyOf = (v: EvidenceView | null, f: FactExchange): SealedRequestBody | null =>
  v && sealedRequestBody(v, f)
const stripFragment = (p: string): string => p.split('#', 1)[0] ?? ''
/**
 * Veto-polarity path normalization: every path a server may read in `raw` (fragment/query dropped). A broken escape is
 * kept beside its decoded neighbours, leaves its own segment raw, leaves the whole path raw, or is a `%uXXXX` unit.
 */
function aliasPaths(raw: string): readonly string[] {
  const path = stripFragment(raw).split('?', 1)[0] ?? '/'
  const segs = path.split('/').map(s => segmentReadings(s, 'veto'))
  const nth = (i: number): string => segs.map(r => r[i] ?? r[0]).join('/')
  const broken = segs.some(r => r.length > 1)
  return [...new Set((broken ? [nth(0), nth(1), nth(2), path] : [nth(0)]).map(collapsePath))]
}
/** Collapse `//`/`.`/`..` and lowercase. */
function collapsePath(path: string): string {
  const segs: string[] = []
  for (const seg of path.toLowerCase().split('/')) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') segs.pop()
    else segs.push(seg)
  }
  return `/${segs.join('/')}`
}
const shellOf = (x: FactExchange, method: string, pathAndQuery: string) => ({
  origin: x.origin,
  method,
  pathAndQuery,
})
function methodsOf(x: FactExchange): readonly string[] {
  const base = x.method.trim().toUpperCase()
  const out = [base]
  for (const [k, v] of Object.entries(x.requestHeaders)) {
    const lk = k.trim().toLowerCase()
    if (lk === 'x-http-method-override' || lk === 'x-method-override' || lk === 'x-http-method') {
      const m = v.trim().toUpperCase()
      if (m && !out.includes(m)) out.push(m)
    }
  }
  return out
}
const isFormUrlEncoded = (f: FactExchange): boolean =>
  Object.entries(f.requestHeaders).some(
    ([k, v]) =>
      k.trim().toLowerCase() === 'content-type' &&
      (v.split(';', 1)[0] ?? '').trim().toLowerCase() === 'application/x-www-form-urlencoded',
  )
/** Veto-polarity form-urlencoded body alias (e.g. `POST /graphql` form-encoded repeated `query=`): unobservable fails closed. */
function vetoFormBodyMayAlias(f: FactExchange, pf: FactExchange): boolean {
  if (!isFormUrlEncoded(f) && !isFormUrlEncoded(pf)) return false
  const v = roundView([f, pf]),
    fb = sealedBodyOf(v, f),
    pb = sealedBodyOf(v, pf)
  if (!fb || !pb) return true
  return vetoQueryMayAlias(`?${fb.text}`, `?${pb.text}`)
}
const isQueryOrBodyRouted = (t: FactExchange['transport']): boolean =>
  t === 'graphql' || t === 'jsonrpc' || t === 'trpc'
/**
 * Veto polarity (R3-05 review, QA d3b9c4fcf): `f` may alias `pf`'s request on the probe's base path (case/dot/slash/
 * `%XX`-normalized path, method-override header, first-wins / case-folded repeated query, JSON, or form-urlencoded body
 * keys, RFC 3986 `+`), even when the codec's last-wins decode contradicts `pf`'s operation or hijacks/degrades
 * transport (e.g. an ignored `Next-Action` header or duplicate-key degradation to `rest`).
 */
export function mayAliasProbeRequest(f: FactExchange, pf: FactExchange): boolean {
  const pfPaths = aliasPaths(pf.pathAndQuery)
  const shared = aliasPaths(f.pathAndQuery).flatMap(a =>
    pfPaths.filter(b => sameBasePath(a, b)).map(b => [a, b] as const),
  )
  if (
    shared.length === 0 ||
    !vetoQueryMayAlias(f.pathAndQuery, pf.pathAndQuery) ||
    !(vetoBodyMayAlias(f, pf) || vetoFormBodyMayAlias(f, pf))
  )
    return false
  const op = bindEvidence([operationRequirement(pf, f)])
  if (op.bound) return true
  const shellBound = methodsOf(f).some(mf =>
    methodsOf(pf).some(mp =>
      shared.some(
        ([a, b]) =>
          bindEvidence([operationRequirement(shellOf(pf, mp, b), shellOf(f, mf, a))]).bound,
      ),
    ),
  )
  if (!shellBound) return false
  if (op.kind !== 'contradicted') return true
  return (
    f.transport !== pf.transport || pf.transport === 'rest' || isQueryOrBodyRouted(pf.transport)
  )
}
