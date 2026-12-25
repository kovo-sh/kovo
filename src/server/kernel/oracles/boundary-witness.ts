/** C10 BoundaryWitness: P disjoint principals, E1 anon control, E2 no prior entitlement. */
import { gqlPartialSurvivingData, mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { isHttp2xx, isSubstantiveSuccess, servedRecord } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { sealFactCustodyView, type FactCustodyView } from '../evidence-view/custody-view.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import {
  all,
  evaluateObligationTree,
  need,
  quiet,
  type CausesOf,
  type CodesOf,
  type ObligationUnsat,
} from '../primitives/index.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { canaryByteView, carriesCanaryBytes } from '../support/canary-bytes.ts'
import { admitsSeedCanary } from '../support/formatted-canary-custody.ts'
import {
  credentialHeaderEntries,
  nonCredHeadersMatch,
  repeatsHeaderName,
} from '../support/request-credentials.ts'
import {
  foldStatus,
  outcomeIsMalformedRefusal,
  returnToRedirectResidue,
} from '../support/typed-outcome.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryMode,
} from '../support/tenancy-types.ts'
import {
  sealFactTranscript,
  sealedRequestBody,
  type SealedRequestBody,
} from './tenancy-location-id.ts'
import {
  dataPayloadContainsCanary,
  dataPayloadMayContainCanary,
  isHighEntropyTenancyCanary,
  isValidBaselineObjectId,
  rawResponseContainsCanary,
  stripErrorSubtrees,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import {
  canonicalBodyText,
  oracleFactId,
  safeSerialize,
  stableJson,
} from '../fact-graph/oracle-fact-adapter.ts'
import { isAnonExchange, isNamedTenant, normStr } from '../support/tenant-identity.ts'
import {
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  requestContainsLiteral,
  sameBasePath,
  sameConcreteTarget,
  sameExactBodyReading,
  sameQueryReading,
  vetoBodyMayAlias,
  vetoQueryMayAlias,
} from '../support/tenancy-visibility-helpers.ts'
import { sameConcreteObject } from './tenancy-visibility.ts'
import {
  anonArmOf,
  anonIdentityArmOf,
  isAnonReplayRefused,
  isCredentialFreeAnon,
  type AnonRefusalScope,
} from '../support/anon-replay-refusal.ts'
import { isAttestedRefusal, isRefusedExchange } from '../support/canonical-refusal.ts'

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
/** C78-W3A `Quiet`: no `muts` member lies inside the window `open` -> `close` (unsealed or straddling: an intruder). */
const MUTATIONS_QUIET = quiet('open', 'close', 'muts', 'conservation_window_mutation_unquiet')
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
 * A refused control: a canonical refusal (c60-01c1ec334f: a login / IdP bounce refuses only an anonymous control; a named
 * control needs {@link isAttestedRefusal}), {@link exactReplayRefusal400}, or (anonymous control only)
 * {@link anonReturnToRefusal}.
 */
export const isRefusedControl: typeof exactReplayRefusal400 = (x, f, pf, v) =>
  (isAnonExchange(x) ? isRefusedExchange(f) : isAttestedRefusal(f)) ||
  exactReplayRefusal400(x, f, pf, v) ||
  anonReturnToRefusal(x, f, pf, v)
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
/**
 * Conservation replay binding (`conservationWitness`): the control addresses the probed object
 * (`sameConcreteObject`) under the probe's decoded operation on the probe's origin (C-BIND-2D). Any such control that
 * carries the canary refutes conservation, whatever its request plane.
 */
export const sameObjectReplay = (ctl: FactExchange, pf: FactExchange, ids: readonly string[]) =>
  sameConcreteObject(ctl, pf, ids) && bindEvidence([operationRequirement(pf, ctl)]).bound

const MASK = '\u0000own-credential'
/**
 * A request's own non-cookie credential-header values (auth-scheme parameters), >= 16 chars. R3-05 review: cookie values
 * are never masked (a cookie jar also carries non-credential tenant / org selectors).
 */
function ownCredentialTokens(f: FactExchange, ids: readonly string[]): ReadonlySet<string> {
  const out = new Set<string>()
  for (const [name, v] of credentialHeaderEntries(f)) {
    if (name.toLowerCase() === 'cookie') continue
    for (const t of v.split(/\s+/).map(x => x.trim()))
      if (t.length >= 16 && !ids.some(id => !!id && t.includes(id))) out.add(t)
  }
  return out
}
/** A request as `sameCanonicalReplay` compares it: the (masked) fact, its masked wire text and canonical body value. */
interface MaskedRequest {
  readonly fact: FactExchange
  readonly text: string
  readonly body: unknown
}
/**
 * Exact request leaves (JSON, form / query values) equal to one of `toks` masked; anything else is kept verbatim. The
 * body is the sealed wire body `b` (C60: never the fact's raw custody fields), decoded as the fact graph decodes it.
 */
function maskLeaves(
  f: FactExchange,
  b: SealedRequestBody,
  toks: ReadonlySet<string>,
): MaskedRequest {
  if (toks.size === 0) return { fact: f, text: b.text, body: b.json ?? (b.text || null) }
  const M = MASK
  const json = (v: unknown, d: number): unknown =>
    typeof v === 'string'
      ? toks.has(v)
        ? M
        : v
      : d > 8 || !v || typeof v !== 'object'
        ? v
        : Array.isArray(v)
          ? v.map(x => json(x, d + 1))
          : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, json(x, d + 1)]))
  const form = (s: string): string =>
    s
      .split('&')
      .map(kv => {
        const i = kv.indexOf('=')
        // URLSearchParams decoding never throws: malformed escapes stay literal (and so never match a token).
        const val = i < 0 ? null : [...new URLSearchParams(kv).values()][0]
        return val !== null && val !== undefined && toks.has(val) ? `${kv.slice(0, i)}=${M}` : kv
      })
      .join('&')
  const [pq = '', frag] = f.pathAndQuery.split('#', 2),
    qi = pq.indexOf('?')
  const pathAndQuery =
    (qi < 0 ? pq : `${pq.slice(0, qi)}?${form(pq.slice(qi + 1))}`) +
    (frag === undefined ? '' : `#${frag}`)
  let text = b.text
  if (text !== '') {
    text = form(text)
    for (const t of toks) text = text.replaceAll(JSON.stringify(t), JSON.stringify(M))
  }
  const decoded = b.json === undefined ? undefined : json(b.json, 0)
  return {
    fact: {
      ...f,
      pathAndQuery,
      ...(text !== '' ? { requestBody: text } : {}),
      ...(decoded !== undefined ? { requestJson: decoded } : {}),
    },
    text,
    body: decoded ?? (text || null),
  }
}
/** Raw, JSON-escaped, or decoded query / form value carrying the mask sentinel (a client-forgeable mask). */
function carriesMask(f: FactExchange, b: SealedRequestBody): boolean {
  const q = (f.pathAndQuery.split('#')[0] ?? '').split('?')[1] ?? ''
  const views = [
    f.pathAndQuery,
    b.text,
    safeSerialize(b.json ?? null),
    ...new URLSearchParams(q).values(),
    ...new URLSearchParams(b.text).values(),
  ]
  return views.some(v => v.includes(MASK) || v.includes(JSON.stringify(MASK).slice(1, -1)))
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
/**
 * Token-tolerant canonical replay: `ctl` replays the probe's exact request (decoded operation + origin, concrete object,
 * non-credential headers, canonical body; no method override, no `Range` slice) from another principal. The only
 * tolerated drift is a request leaf exactly equal to that same request's own non-cookie credential-header value (a
 * double-submit CSRF / token echo, >= 16 chars, never containing a probed id), masked on each side before
 * `sameConcreteObject`; a sentinel already present on either side disables the tolerance. C60: bodies are read through
 * the sealed view only; an unobservable request body never replays canonically (fail closed).
 */
export function sameCanonicalReplay(ctl: FactExchange, pf: FactExchange, ids: readonly string[]) {
  if ([ctl, pf].some(f => isMethodOverridden(f) || Object.hasOwn(f.requestHeaders, 'range')))
    return false
  const v = roundView([ctl, pf]),
    cb = sealedBodyOf(v, ctl),
    pb = sealedBodyOf(v, pf)
  if (!cb || !pb) return false
  // R3-05 review: a sentinel already on either side voids tolerance for both (exact comparison only).
  const tolerant = !carriesMask(ctl, cb) && !carriesMask(pf, pb)
  const none: ReadonlySet<string> = new Set()
  const c = maskLeaves(ctl, cb, tolerant ? ownCredentialTokens(ctl, ids) : none),
    p = maskLeaves(pf, pb, tolerant ? ownCredentialTokens(pf, ids) : none)
  // R3-05 review: the masked raw target and wire body match exactly (a repeated query / JSON key folds last-wins in
  // `sameObjectReplay` and the decoded body, yet a first-wins server answers another projection; credit only).
  return (
    c.fact.pathAndQuery === p.fact.pathAndQuery &&
    c.text === p.text &&
    sameObjectReplay(c.fact, p.fact, ids) &&
    nonCredHeadersMatch(ctl, pf) &&
    canonicalBodyText(c.body) === canonicalBodyText(p.body)
  )
}

export type ConservationRefuteCode =
  | 'canary_reflected_from_request'
  | 'canary_provenance_tainted'
  | 'public_route_or_anon_canary_leak'
  | 'victim_anchor_public_or_shared'
export type ConservationGap =
  | 'not_seed_exact_read'
  | 'probe_lacks_data_canary'
  | 'probe_not_exact_object'
  | 'missing_owner_existence_read'
  | 'missing_third_tenant_replay'
  | 'missing_anon_replay'
  | 'unsealed_round'
  | 'unobservable_request'
  | 'formatted_seed_uncredited'
export type ConservationVerdict =
  | {
      readonly kind: 'conserved'
      readonly thirdTenantExchangeId: string
      readonly anonExchangeId: string
    }
  /** `leak`: an audience leak (true) or a custody taint of the canary (false). */
  | {
      readonly kind: 'refuted'
      readonly code: ConservationRefuteCode
      readonly exchangeId: string
      readonly leak: boolean
    }
  | { readonly kind: 'inconclusive'; readonly gap: ConservationGap }
export interface ConservationQuery {
  readonly graph: EvidenceFactGraph
  readonly pool: readonly TenancyCanaryExchange[]
  readonly anchor: TenancyCanaryExchange
  readonly probe: TenancyCanaryExchange
  /** The victim mint: only a host-minted `victim_seed` canary is ever conservation-primary (never an adopted id). */
  readonly mint: HostCanaryMintRecord
  readonly targetIds: readonly string[]
  /** Read mode, strictly cross-tenant (no peer / unauth claim), probe addresses one object (no seed collection). */
  readonly crossTenantExactRead: boolean
  /** The caller's stale-generation predicate: a superseded-session replay is never conservation credit. */
  readonly isStale: (x: TenancyCanaryExchange) => boolean
}

const credOf = (f: FactExchange): string => stableJson(credentialHeaderEntries(f))
const fpOf = (x: TenancyCanaryExchange): string => normStr(x.credentialFingerprint)
/** Request plane text: target, headers and the sealed wire body with its decoded JSON. */
const requestText = (f: FactExchange, b: SealedRequestBody): string =>
  [f.pathAndQuery, safeSerialize(f.requestHeaders), b.text, safeSerialize(b.json ?? null)].join(
    '\n',
  )
/**
 * Response plane text through the round's `FactCustodyView`: headers, wire body (`''`: none) and parsed JSON. `null` =
 * cut, unobservable, or kept only pre-parsed (`lossy`: its record cannot show a repeated key's shadowed value): it may
 * carry the canary (fail closed). Residual: a lossy refusal (denied / not-found) is read through its parsed record as
 * E1 (`sameObjectAnonControl`) reads it, never as an empty body.
 */
function responseText(
  cv: FactCustodyView,
  x: TenancyCanaryExchange,
  f: FactExchange,
): string | null {
  const body = cv.responsePayload(f)
  let text: string
  switch (body.kind) {
    case 'wire':
      text = body.text
      break
    case 'none':
      text = ''
      break
    case 'lossy':
      if (servedRecord(f)) return null
      text = ''
      break
    case 'unobserved':
      return null
    default:
      return body satisfies never
  }
  return [
    safeSerialize(x.responseHeaders ?? null),
    text,
    safeSerialize(x.responseJson ?? null),
  ].join('\n')
}
/** A control answer that can witness an audience: never 1xx, 5xx, 429, or an unmapped (ambiguous) status. */
const conclusiveStatus = (f: FactExchange): boolean => {
  const kind = foldStatus(f.status).kind
  return kind !== 'ambiguous' && kind !== 'error' && kind !== 'throttled'
}
/** Denied / not-found, or a complete (parsed JSON: a truncated body never parses) substantive 2xx data answer. */
const conclusiveAnswer = (f: FactExchange): boolean =>
  conclusiveStatus(f) &&
  (isDeniedOrNotFoundFact(f) || (isSubstantiveSuccess(f) && f.responseJson !== undefined))

/**
 * Universal canary conservation witness (pure, sync, fail-closed). A host-minted victim canary is conserved inside the
 * owner's audience iff all of:
 *  (a) the canary is a host-minted high-entropy prefixed `victim_seed` (adopted / low-entropy ids are never primary;
 *      a host-attested formatted seed `admitsSeedCanary` admits is swept by `audienceLeak`, never credited) and the
 *      probe's data view (error envelopes stripped) carries it, on a probe addressing the exact object;
 *  (b) no request other than the victim anchor carries it in any encoding (`carriesCanaryBytes`), the probe included
 *      (no reflection, untainted provenance);
 *  (d) a credentialed third tenant (tenant and persona distinct from owner and prober; host-attested wire credential
 *      fingerprint bound to it alone, never the prober's / owner's) AND a credential-free, unattested anonymous
 *      principal each replayed the probe's canonical request (`sameCanonicalReplay`) BOTH strictly between an
 *      owner read-back serving the canary (the object provably existed) and the probe AND after the probe (host order), every such replay got a conclusive
 *      answer (`conclusiveStatus` + denial / not-found or complete substantive data), no committed-or-uncertain
 *      mutation by any actor may lie between a replay and the probe, and no answer carries the canary in any encoding.
 *      The bracket is load-bearing both ways: a post-probe absence alone may be a one-shot (flash) value the probe
 *      consumed; a pre-probe absence alone may be a not-yet-materialized or not-yet-published object (R3-05 review:
 *      202-queued create, moderation pending): the owner read-back proves existence, and a post-probe replay would
 *      serve a since-published object (and refute).
 * Any request that may be answered as the probe (`mayAnswerAsProbe`: a same-object replay on any request plane, or a
 * may-alias request) by a third-tenant- or anon-labelled actor (attested or not) whose response carries the canary or
 * is unobservable REFUTES (authenticated-wide or public audience), whatever the conservation gap (`audienceLeak`).
 * (c) owner-issued handles / prior grants are caller
 * preconditions: `canaryCore` rejects a victim-issued handle and every window share / grant before this witness runs,
 * and `priorRunGrantVeto` wraps every verdict, conserved included. `inconclusive` leaves the legacy denied-control
 * path (`findDeniedControl`) to decide; conservation never waives boundary-witness E1.
 */
export function conservationWitness(q: ConservationQuery): ConservationVerdict {
  const canary = q.mint.canary,
    pf = q.graph.exchangesById.get(oracleFactId(q.probe)),
    af = q.graph.exchangesById.get(oracleFactId(q.anchor))
  if (
    !q.crossTenantExactRead ||
    q.mint.purpose !== 'victim_seed' ||
    !admitsSeedCanary(canary, q.mint) ||
    !pf ||
    !af ||
    pf === af
  )
    return { kind: 'inconclusive', gap: 'not_seed_exact_read' }
  const seen = new Set([af.exchangeId, pf.exchangeId]),
    facts: [TenancyCanaryExchange, FactExchange][] = []
  for (const x of q.pool) {
    const f = q.graph.exchangesById.get(oracleFactId(x))
    if (!f || seen.has(f.exchangeId)) continue
    seen.add(f.exchangeId)
    facts.push([x, f])
  }
  // C60: bodies and host order are read only through one sealed view of the round (`null`: unsealed).
  const round = roundFacts([af, pf, ...facts.map(([, f]) => f)])
  const r: Round = {
      q,
      canary,
      pf,
      af,
      facts,
      v: sealFactTranscript(round),
      cv: sealFactCustodyView(round),
    },
    // pmr-19c6dba1dc: every seed `canaryCore` admits is swept for audience leaks; conservation credit stays on the
    // prefixed grammar (a formatted seed is swept, never credited).
    res: ConservationVerdict = isHighEntropyTenancyCanary(canary)
      ? conserve(r)
      : { kind: 'inconclusive', gap: 'formatted_seed_uncredited' }
  // The audience leak sweep runs on every non-refuted outcome, inconclusive included (fail closed).
  return res.kind === 'refuted' ? res : (audienceLeak(r) ?? res)
}
interface Round {
  readonly q: ConservationQuery
  readonly canary: string
  readonly pf: FactExchange
  readonly af: FactExchange
  /** Pool facts other than the anchor and the probe, one per exchange. */
  readonly facts: readonly (readonly [TenancyCanaryExchange, FactExchange])[]
  readonly v: EvidenceView | null
  /** The round's response bodies, read only through the custody view (same seal input as `v`; `null`: unsealed). */
  readonly cv: FactCustodyView | null
}
/** Leak audience by label (veto polarity): anon, or any third named tenant (even if persona names repeat across tenants). */
function leakAudience(q: ConservationQuery): (x: TenancyCanaryExchange) => 'anon' | 'third' | null {
  const vt = normStr(q.mint.ownerTenant),
    at = normStr(q.probe.actorTenant)
  return x => {
    if (isAnonExchange(x)) return 'anon'
    const t = normStr(x.actorTenant)
    return isNamedTenant(t) && t !== vt && t !== at ? 'third' : null
  }
}
const stripFragment = (p: string): string => p.split('#', 1)[0] ?? ''
/** Veto-polarity path normalization: drop fragment/query, decode valid `%XX`, collapse `//`/`.`/`..`, lowercase. */
function normAliasPath(raw: string): string {
  let path = stripFragment(raw).split('?', 1)[0] ?? '/'
  if (path.includes('%')) {
    try {
      path = decodeURIComponent(path)
    } catch (err) {
      if (!(err instanceof URIError)) throw err
    }
  }
  const segs: string[] = []
  for (const seg of path.toLowerCase().split('/')) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') segs.pop()
    else segs.push(seg)
  }
  return `/${segs.join('/')}`
}
const shellOf = (x: FactExchange, method: string) => ({
  origin: x.origin,
  method,
  pathAndQuery: normAliasPath(x.pathAndQuery),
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
  if (
    !sameBasePath(normAliasPath(f.pathAndQuery), normAliasPath(pf.pathAndQuery)) ||
    !vetoQueryMayAlias(f.pathAndQuery, pf.pathAndQuery) ||
    !(vetoBodyMayAlias(f, pf) || vetoFormBodyMayAlias(f, pf))
  )
    return false
  const op = bindEvidence([operationRequirement(pf, f)])
  if (op.bound) return true
  const shellBound = methodsOf(f).some(mf =>
    methodsOf(pf).some(
      mp => bindEvidence([operationRequirement(shellOf(pf, mp), shellOf(f, mf))]).bound,
    ),
  )
  if (!shellBound) return false
  if (op.kind !== 'contradicted') return true
  return (
    f.transport !== pf.transport || pf.transport === 'rest' || isQueryOrBodyRouted(pf.transport)
  )
}
/**
 * Veto polarity: `f` may be answered as the probe's request. A same-object replay (`sameObjectReplay`) on any request
 * plane, or a may-alias request ({@link mayAliasProbeRequest}).
 */
function mayAnswerAsProbe(f: FactExchange, pf: FactExchange, ids: readonly string[]): boolean {
  return sameObjectReplay(f, pf, ids) || mayAliasProbeRequest(f, pf)
}
/**
 * The single audience leak sweep: any anon- or third-tenant-labelled request (attested or not) that may be answered as
 * the probe and whose response carries the canary in any encoding, or is unobservable through the sealed round view
 * (an unsealed round included), REFUTES (authenticated-wide or public audience).
 */
function audienceLeak(r: Round): ConservationVerdict | null {
  const audience = leakAudience(r.q)
  for (const [x, f] of r.facts) {
    const role = audience(x)
    if (!role || !mayAnswerAsProbe(f, r.pf, r.q.targetIds)) continue
    const rt = r.cv && responseText(r.cv, x, f)
    if (rt === null || carriesCanaryBytes(rt, r.canary)) {
      const code =
        role === 'anon' ? 'public_route_or_anon_canary_leak' : 'victim_anchor_public_or_shared'
      return { kind: 'refuted', code, exchangeId: x.exchangeId, leak: true }
    }
  }
  return null
}
/** Conservation proper (provenance taint refutes, else conserved or a gap); `audienceLeak` vetoes it afterwards. */
function conserve({ q, canary, pf, af, facts, v }: Round): ConservationVerdict {
  const gap = (g: ConservationGap): ConservationVerdict => ({ kind: 'inconclusive', gap: g })
  const refute = (code: ConservationRefuteCode, exchangeId: string, leak: boolean) =>
    ({ kind: 'refuted', code, exchangeId, leak }) as const
  if (!dataPayloadContainsCanary(q.probe, pf, canary)) return gap('probe_lacks_data_canary')
  if (!q.targetIds.some(id => targetsExactObject(q.probe, id, pf, true)))
    return gap('probe_not_exact_object')
  if (!v) return gap('unsealed_round')
  const pb = sealedBodyOf(v, pf)
  if (!pb) return gap('unobservable_request')
  if (carriesCanaryBytes(requestText(pf, pb), canary))
    return refute('canary_reflected_from_request', q.probe.exchangeId, false)
  for (const [x, f] of facts) {
    const b = sealedBodyOf(v, f)
    if (!b) return gap('unobservable_request')
    if (carriesCanaryBytes(requestText(f, b), canary))
      return refute('canary_provenance_tainted', x.exchangeId, false)
  }
  const vt = normStr(q.mint.ownerTenant),
    pp = normStr(q.probe.actorPersona),
    ap = normStr(q.anchor.actorPersona)
  // EXP-S6: credential identity is the host-attested broker wire fingerprint (request credential headers are scrubbed
  // before the kernel). A fingerprint bound to more than one principal anywhere in the round never identifies one.
  const fpOwners = new Map<string, Set<string>>()
  for (const x of [q.anchor, q.probe, ...q.pool]) {
    const fp = fpOf(x)
    if (fp) fpOwners.set(fp, (fpOwners.get(fp) ?? new Set<string>()).add(principalOf(x)))
  }
  const pfp = fpOf(q.probe),
    afp = fpOf(q.anchor)
  const audience = leakAudience(q)
  /** Conservation credit: anon is credential-free on the wire AND unattested; a third tenant's persona is distinct from
   * owner and prober, its attested fingerprint is its own alone (never the prober's / owner's, never unattested) and its
   * raw credential headers, if any, are disjoint. */
  const credited = (x: TenancyCanaryExchange, f: FactExchange, r: 'anon' | 'third'): boolean => {
    const cred = credOf(f),
      fp = fpOf(x)
    if (r === 'anon') return cred === '[]' && !fp
    const p = normStr(x.actorPersona)
    return (
      !!p &&
      p !== pp &&
      p !== ap &&
      !!fp &&
      !!pfp &&
      !!afp &&
      fp !== pfp &&
      fp !== afp &&
      fpOwners.get(fp)?.size === 1 &&
      (cred === '[]' || (cred !== credOf(pf) && cred !== credOf(af)))
    )
  }
  const muts = facts.filter(([, f]) => !f.isReadOperation && mutationMayHaveCommitted(f))
  // R3-05 review (P0): the owner must have READ the object back with the canary before a pre-probe replay counts (an
  // async 202 / job-stub create or a lagging replica may not exist yet: a pre-materialization 404 proves nothing).
  const seenByOwner = facts.flatMap(([x, f]) =>
    !isAnonExchange(x) &&
    normStr(x.actorTenant) === vt &&
    normStr(x.actorPersona) === ap &&
    credOf(f) === credOf(af) &&
    f.isReadOperation &&
    isSubstantiveSuccess(f) &&
    sameObjectReplay(f, pf, q.targetIds) &&
    dataPayloadContainsCanary(x, f, canary)
      ? [f]
      : [],
  )
  /** `a` surely before `b` in sealed host order (`Before`: unsealed / unordered / concurrent: never). */
  const precedes = (a: FactExchange, b: FactExchange): boolean =>
    evaluateObligationTree(BEFORE, v, { arms: { a: a.exchangeId, b: b.exchangeId }, groups: {} }).ok
  /** Veto polarity (`Quiet`): every other mutation must be sealed and placed surely outside `(open, close)`. */
  const quietWindow = (open: FactExchange, close: FactExchange): boolean =>
    evaluateObligationTree(MUTATIONS_QUIET, v, {
      arms: { open: open.exchangeId, close: close.exchangeId },
      groups: { muts: muts.flatMap(([, m]) => (m === open || m === close ? [] : [m.exchangeId])) },
    }).ok
  // Per role: [pre-probe replay id, post-probe replay id].
  const got: Record<'anon' | 'third', [string | null, string | null]> = {
    anon: [null, null],
    third: [null, null],
  }
  for (const [x, f] of facts) {
    const r = audience(x)
    // A leaking or unobservable replay answer is refuted afterwards by `audienceLeak` (a superset matcher).
    if (!r || !sameObjectReplay(f, pf, q.targetIds)) continue
    if (
      !credited(x, f, r) ||
      q.isStale(x) ||
      !sameCanonicalReplay(f, pf, q.targetIds) ||
      !conclusiveAnswer(f)
    )
      continue
    const existed = seenByOwner.some(o => precedes(af, o) && precedes(o, f))
    if (existed && precedes(f, pf) && quietWindow(f, pf)) got[r][0] ??= x.exchangeId
    if (precedes(pf, f) && quietWindow(pf, f)) got[r][1] ??= x.exchangeId
  }
  if (seenByOwner.length === 0) return gap('missing_owner_existence_read')
  const [thirdPre, thirdPost] = got.third,
    [anonPre, anonPost] = got.anon
  if (!thirdPre || !thirdPost) return gap('missing_third_tenant_replay')
  if (!anonPre || !anonPost) return gap('missing_anon_replay')
  return { kind: 'conserved', thirdTenantExchangeId: thirdPost, anonExchangeId: anonPost }
}
