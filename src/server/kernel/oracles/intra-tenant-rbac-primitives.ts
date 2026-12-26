/**
 * V10-P2 intra-tenant RBAC/BFLA oracle, Leaf 0 (C95-S4-pattern strangler split of `intra-tenant-rbac.ts`; pure, sync,
 * fail-closed): verdict / premise types, the verdict builder, sealed order and request-body combinators, the one
 * readback chain every state-readback branch runs behind, and `markerSwapControl`.
 */
import type { IntraTenantRbacExchange } from '../support/rbac-wire-principal.ts'
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import { hasReflectionInRequest, isHttp2xx } from '../fact-graph/predicates.ts'
import type {
  AbsentRefusalUndecidableReason,
  EvidenceFactGraph,
  FactExchange,
} from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import {
  all as allOf,
  evaluateObligationTree,
  need,
  type ObligationResult,
  type ProofOf,
} from '../primitives/index.ts'
import {
  admitsSeedCanary,
  formattedPreBirthVeto,
  mintRecordDrawOf,
} from '../support/formatted-canary-custody.ts'
import { HOST_MARKER_RE } from '../support/rbac-probe-marker.ts'
import type { SlotDeltaPorts } from '../support/rbac-slot-delta.ts'
import { credIdentity } from '../support/request-credentials.ts'
import {
  isAmbiguousFormBody,
  markerSwapLeaves,
  mediaTypeEssence,
} from '../support/rbac-wire-premise-kit.ts'
import { isLossyWireJson } from '../support/wire-collision.ts'
import type { DynamicRolePremise } from '../causal/rbac-dynamic-premise-eval.ts'
import type { MissingControlUnsat } from '../primitives/missing-control-unsat.ts'
import type { HostCanaryMintRecord } from '../support/tenancy-types.ts'
import type { KernelCitations } from './tenancy-prior-grant-scope.ts'
import { sealFactTranscript, sealedRequestBody } from './tenancy-location-id.ts'
import {
  buildOracleFactGraph,
  canonicalBodyText,
  isAnonExchange,
  normStr,
  oracleFactId,
  requestContainsLiteral,
  sameBodyReading,
  sameConcreteTarget,
  sameQueryReading,
  servedCustodyMayHold,
} from './tenancy-visibility.ts'

/** Type-only: the reject codes `leads/reject-codes/rbac.ts` must classify (it fails `tsc` on a gap). */
export type IntraTenantRbacRejectCode =
  | AbsentRefusalUndecidableReason
  | 'actor_role_not_below_required'
  | 'after_read_patch_not_benign'
  | 'before_read_patch_not_benign'
  | 'capability_lattice_unobserved'
  | 'capability_unlock_after_not_ok'
  | 'capability_unlock_before_not_denied'
  | 'capability_unlock_credential_mismatch'
  | 'capability_unlock_effect_unbound'
  | 'capability_unlock_persona_mismatch'
  | 'capability_unlock_target_mismatch'
  | 'disposable_twin_entity_collision'
  | 'disposable_twin_operation_mismatch'
  | 'disposable_twin_unattested'
  | 'enum_role_not_escalated'
  | 'enum_role_not_observed'
  | 'enum_role_not_submitted'
  | 'graphql_null_delete_unproven'
  | 'intervening_role_mutation'
  | 'invalid_capability_unlock_premise'
  | 'invalid_privileged_control'
  | 'invalid_role_defining_mutation_premise'
  | 'invalid_schema_role_premise'
  | 'invalid_whitebox_guard_premise'
  | 'markup_readback_unbound'
  | 'missing_anon_denied_control'
  | 'missing_capability_unlock_pair'
  | 'missing_privileged_control'
  | 'missing_readback_field'
  | 'missing_role_restriction_premise'
  | 'missing_target_tenant_binding'
  | 'non_monotonic_sibling_effect_rank'
  | 'origin_not_quiesced'
  | 'peer_privileged_control_requires_delete_effect'
  | 'premise_operation_mismatch'
  | 'probe_empty_data'
  | 'public_operation_veto'
  | 'read_only_response_mismatch'
  | 'read_route_scope_dropped'
  | 'readback_field_not_premise_effect'
  | 'readback_marker_missing_or_weak'
  | 'readback_marker_not_observed'
  | 'readback_marker_not_submitted'
  | 'readback_marker_provenance_tainted'
  | 'readback_no_state_delta'
  | 'readback_persona_mismatch'
  | 'readback_sequence_invalid'
  | 'readback_tenant_mismatch'
  | 'refused_write_echoed'
  | 'target_tenant_mismatch'
  | 'tenant_resource_readback_unbound'
  | 'uncalibrated_opaque_capability'
  | 'unknown_premise_kind'
  | 'unverified_role_restriction_premise'
  | 'write_only_route_unproven'

export type RoleDefiningEffectKind =
  | 'role_change'
  | 'owner_invite_or_remove'
  | 'billing_change'
  | 'org_delete'
  | 'sso_config_change'
  | 'api_key_rotation'
export const LATTICE = Object.freeze({
  role_change: 1,
  permission_change: 1,
  api_key_mint: 1,
  mfa_or_reauth_factor: 1,
  member_privilege: 1,
  user_delete: 1,
  sso_config: 1,
  tenant_resource_admin: 1,
})
export type LatticeEffect = keyof typeof LATTICE
type PremiseBase = {
  readonly hostVerified: boolean
  readonly operationKey: string
  readonly opId?: string
  readonly requiredRole: string
}
export type IntraTenantRolePremise =
  | (PremiseBase &
      (
        | {
            readonly kind: 'whitebox_guard'
            readonly file: string
            readonly line: number
            readonly symbol: string
            readonly guardPattern: string
            readonly scope: 'target' | 'sibling' | 'route'
            readonly routeTemplate?: string
            readonly effectKind?: RoleDefiningEffectKind | LatticeEffect
            readonly targetSubject?: string
            readonly actorSubject?: string
          }
        | {
            readonly kind: 'schema_role_annotation'
            readonly schemaRef: string
            readonly operationRef: string
            readonly annotation: string
          }
        | {
            readonly kind: 'role_defining_mutation'
            readonly effectKind: RoleDefiningEffectKind
            readonly changedField: string
          }
      ))
  | DynamicRolePremise
/** Moved to `kernel/support/rbac-wire-principal.ts` (rank-2); re-exported for existing callers. */
export type { IntraTenantRbacExchange }
export type Ex = IntraTenantRbacExchange
export interface IntraTenantRbacInput {
  readonly probeExchange: Ex
  readonly premise?: IntraTenantRolePremise | null
  readonly privilegedControlExchange?: Ex
  readonly beforeReadExchange?: Ex
  readonly afterReadExchange?: Ex
  /** Optional sibling unlock pair (403 -> 2xx). */
  readonly capabilityUnlockBeforeExchange?: Ex
  readonly capabilityUnlockAfterExchange?: Ex
  readonly controlExchanges?: readonly Ex[]
  readonly anonExchanges?: readonly Ex[]
  /** Host-complete transcript; targetTenant = probe tenant. */
  readonly transcript?: readonly Ex[]
  readonly targetTenant?: string
  readonly priorRunGrants?: readonly Ex[]
  /** Host-minted marker + field showing it post-mutation. */
  readonly readbackMarker?: string
  readonly readbackField?: string
  /**
   * CFVC R3: the host mint ledger (`HostCanaryMintRecord`). A formatted strict-field `readbackMarker` is the host's only
   * through its record here ({@link admitsHostReadbackMarker}); absent = no record, so only the prefixed grammar admits.
   */
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
}
export interface IntraTenantRbacVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'intra_tenant_rbac_bfla'
  readonly transport: ProtocolTransport | 'unknown'
  readonly operationKey: string | null
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: {
    readonly tenant: string | null
    readonly actorRole: string | null
    readonly requiredRole: string | null
    readonly premiseKind: IntraTenantRolePremise['kind'] | null
    readonly readbackVerified: boolean
    readonly anonControlId: string | null
  }
  /** C74 M2: typed citation of the kernel-named intervening write (additive; never read by confirmation). */
  readonly citations?: KernelCitations | undefined
  /** C74 M2: an `intervening_role_mutation` inside the premise's witness -> probe window (no named exchange). */
  readonly windowMutation?: true | undefined
  /** W0C: the host-dischargable control a reject's evidence lacks (`missingControlUnsat`; additive, never confirms). */
  readonly obligationUnsat?: MissingControlUnsat | undefined
}
/** C74 M2: the additive typed fields a reject carries beside its machine code and reason. */
export type TypedReject = Pick<
  IntraTenantRbacVerdict,
  'citations' | 'windowMutation' | 'obligationUnsat'
>
export const cited = (id: string): TypedReject => ({
  citations: { exchangeIds: [id], role: 'intervening' },
})
export const windowed = (r: { readonly windowMutation?: true | undefined }): TypedReject =>
  r.windowMutation ? { windowMutation: true } : {}
/** The verdict every stage settles through (evidence members absent from `ev` read `null` / `false`). */
export const rbacVerdict = (
  confirmed: boolean,
  rejectedBy: string | null,
  reason: string,
  transport: ProtocolTransport | 'unknown' = 'unknown',
  operationKey: string | null = null,
  ev?: Partial<IntraTenantRbacVerdict['evidence']>,
): IntraTenantRbacVerdict => ({
  confirmed,
  oracleId: 'intra_tenant_rbac_bfla',
  transport,
  operationKey,
  rejectedBy,
  reason,
  evidence: {
    tenant: ev?.tenant ?? null,
    actorRole: ev?.actorRole ?? null,
    requiredRole: ev?.requiredRole ?? null,
    premiseKind: ev?.premiseKind ?? null,
    readbackVerified: ev?.readbackVerified ?? false,
    anonControlId: ev?.anonControlId ?? null,
  },
})
/** A stage's reject: machine code, reason (prefixed by the code), evidence and the additive typed fields. */
export type RbacFail = (
  code: string,
  msg: string,
  ev?: Partial<IntraTenantRbacVerdict['evidence']>,
  typed?: TypedReject,
) => IntraTenantRbacVerdict
/** The reject builder bound to the probe's own transport and operation (read before the graph is built). */
export const rbacFail =
  (probeFact0: FactExchange): RbacFail =>
  (code, msg, ev, typed = {}) => ({
    ...rbacVerdict(
      false,
      code,
      msg.startsWith(code) ? msg : `${code}: ${msg}`,
      probeFact0.transport,
      probeFact0.operationKey,
      ev,
    ),
    ...typed,
  })
/** A stage outcome that settled the verdict (the first stage to reject settles it). */
export interface RbacStageRejected {
  readonly kind: 'rejected'
  readonly verdict: IntraTenantRbacVerdict
}
export const isOk = (f: FactExchange): boolean =>
  f.semanticOutcome === 'ok' && !f.hasTypedDenialError
export const isOk2xx = (f: FactExchange): boolean => isHttp2xx(f.status) && isOk(f)
/** C60: one legacy host-window view of the integrity-checked graph; order and bodies are read only through it. */
export type View = EvidenceView | null
/** C78-W0 `Before`: sealed host order places `a` strictly before `b` (no view, unsealed, mixed, concurrent: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'readback_sequence_invalid')
export const orderedIds = (v: View, a: string, b: string): boolean =>
  !!v && evaluateObligationTree(BEFORE, v, { arms: { a, b }, groups: {} }).ok
export const ordered = (v: View, a: Ex, b: Ex): boolean =>
  orderedIds(v, oracleFactId(a), oracleFactId(b))
/**
 * C78-W1B Pilot B: the one readback chain every state-readback branch (marker, enum role, delete / twin custody,
 * capability unlock, committed 4xx write) runs behind. Sealed host order places before < probe < after strictly, and
 * both readbacks bind to the probe's origin. Legs no pinned positive can discharge yet (`Whole` over pre-parsed legacy
 * bodies, request-plane / operation `Same` over a GET -> PATCH enum readback) stay branch checks.
 */
const rbacChainSpec = allOf(
  need({ kind: 'before', a: 'before', b: 'probe' }, 'readback_sequence_invalid'),
  need({ kind: 'before', a: 'probe', b: 'after' }, 'readback_sequence_invalid'),
  need({ kind: 'same', a: 'before', b: 'after', axis: ['origin'] }, 'readback_operation_mismatch'),
  need({ kind: 'same', a: 'probe', b: 'after', axis: ['origin'] }, 'readback_operation_mismatch'),
)
/** How one reader is bound across the pair: one keyed credential, credential-free, or masked (persona label only). */
export type ReaderBinding = 'keyed' | 'credential_free' | 'masked'
/** A discharged chain: every minted IR proof plus the bound reader. The only way a readback verifies. */
export interface RbacReadbackPair {
  readonly proofs: ProofOf<typeof rbacChainSpec>
  readonly reader: ReaderBinding
}
/** A chain whose order legs hold; its origin legs and reader (`null`: unbound) settle in `rbacCore`'s `settlePair`. */
export interface ReadbackChain {
  readonly result: ObligationResult<typeof rbacChainSpec>
  readonly reader: ReaderBinding | null
}
/**
 * C78-W1B: evaluates `rbacChainSpec` once (`null`: no view, or before < probe < after unproven) and binds the reader:
 * ONE named, non-anonymous persona with matching credential custody (both the same key, both credential-free, or both
 * broker-masked; asymmetric key/none/masked pairs fail closed) and matching broker fingerprints (never one-sided).
 */
export function traceReadbackChain(
  v: View,
  g: EvidenceFactGraph,
  before: Ex,
  probe: Ex,
  after: Ex,
): ReadbackChain | null {
  const arms = {
    before: oracleFactId(before),
    probe: oracleFactId(probe),
    after: oracleFactId(after),
  }
  const result = v && evaluateObligationTree(rbacChainSpec, v, { arms, groups: {} })
  if (!result || (!result.ok && result.code === 'readback_sequence_invalid')) return null
  const bf = g.exchangesById.get(arms.before),
    af = g.exchangesById.get(arms.after),
    cb = bf ? credIdentity(bf) : null,
    ca = af ? credIdentity(af) : null
  const reader: ReaderBinding | null =
    cb && ca && cb.kind === 'key' && ca.kind === 'key'
      ? cb.key === ca.key
        ? 'keyed'
        : null
      : cb?.kind === 'none' && ca?.kind === 'none'
        ? 'credential_free'
        : cb?.kind === 'masked' && ca?.kind === 'masked'
          ? 'masked'
          : null
  const persona = normStr(before.actorPersona),
    [fb, fa] = [before, after].map(x => normStr(x.credentialFingerprint))
  const unbound =
    isAnonExchange(before) ||
    isAnonExchange(after) ||
    !persona ||
    persona !== normStr(after.actorPersona) ||
    reader === null ||
    fb !== fa
  return { result, reader: unbound ? null : reader }
}
/** Both request bodies read whole through `v`, equal without folding empty-vs-`null`, dup/case keys, or unsafe numerals. */
export function sameSealedBody(v: View, a: FactExchange, b: FactExchange): boolean {
  const ba = v && sealedRequestBody(v, a),
    bb = v && sealedRequestBody(v, b)
  if (!ba || !bb) return false
  if (ba.text === bb.text) return true
  if ((ba.text.length === 0) !== (bb.text.length === 0)) return false
  return (
    canonicalBodyText(ba.text) === canonicalBodyText(bb.text) &&
    !isLossyWireJson(ba.text) &&
    !isLossyWireJson(bb.text)
  )
}
/** REST form-urlencoded bodies must carry one decoded reading unless both arms sent byte-identical wire bytes. */
export function formBodiesUnambiguous(v: View, a: FactExchange, b: FactExchange): boolean {
  const ba = v && sealedRequestBody(v, a),
    bb = v && sealedRequestBody(v, b)
  if (!ba || !bb) return false
  if (ba.text === bb.text) return true
  return !isAmbiguousFormBody(a, ba.text) && !isAmbiguousFormBody(b, bb.text)
}
/** Credit-side target binding: one unambiguous decoded query & body reading (repeated/case-colliding keys never fold). */
export const sameCreditTarget = (v: View, a: FactExchange, b: FactExchange): boolean =>
  sameConcreteTarget(a, b) &&
  sameQueryReading(a.pathAndQuery, b.pathAndQuery) &&
  sameBodyReading(a, b) &&
  formBodiesUnambiguous(v, a, b)
/** Symmetric credit-side readback / unlock pair: neither arm may fold a repeated query/body key or inject a body. */
export const sameSymmetricTarget = (v: View, a: FactExchange, b: FactExchange): boolean =>
  sameCreditTarget(v, a, b) && sameBodyReading(b, a)
/** Symmetric readback object: one decoded query/body reading on both arms and equal sealed request bodies. */
export const sameReadbackObject = (v: View, a: FactExchange, b: FactExchange): boolean =>
  sameSymmetricTarget(v, a, b) && sameSealedBody(v, a, b)
/** Read-to-read enum-role readback pair lacking one bound decoded operation, query reading, and sealed body. */
export const enumReadPairMismatch = (v: View, a: FactExchange, b: FactExchange): boolean =>
  a.isReadOperation &&
  b.isReadOperation &&
  !(bindEvidence([operationRequirement(a, b)]).bound && sameReadbackObject(v, a, b))
/** One unambiguous decoded query reading across both arms (repeated query keys never fold). */
export const sameDecodedQuery = (a: FactExchange, b: FactExchange): boolean =>
  sameQueryReading(a.pathAndQuery, b.pathAndQuery)
/** Peer-tenant control / probe body must be sealed and free of duplicate/case-colliding JSON or form keys. */
export function unambiguousPeerBody(v: View, f: FactExchange): boolean {
  const b = v && sealedRequestBody(v, f)
  if (!b) return false
  if (!b.text.trim()) return true
  return !isLossyWireJson(b.text, false) && !isAmbiguousFormBody(f, b.text)
}
export const slotPorts = (view: View): SlotDeltaPorts => ({
  before: (x, y) => orderedIds(view, x.exchangeId, y.exchangeId),
  sameObject: (x, y) => sameReadbackObject(view, x, y),
})
/**
 * CFVC R3 (RBAC Gap 3): is `marker` the host's readback marker? The prefixed `kovo_rb_` / `kovo_tc_` grammar
 * ({@link HOST_MARKER_RE}), or a formatted strict-field mint (`formatted-canary-custody.ts`) whose host ledger record
 * attests all of: purpose `attacker_mutation`, owned by the probe actor (persona and tenant), a host-named
 * `formatted_mint` draw clearing the 128-bit bar ({@link admitsSeedCanary}), and pre-birth custody (no proof response
 * carried it before the probe actor first sent it, {@link rbacPreBirthVeto}). Grammar alone never attests a formatted
 * layout (a target may issue a slug / UUID itself), so an unrecorded one stays refused.
 */
export function admitsHostReadbackMarker(input: IntraTenantRbacInput, marker: string): boolean {
  if (HOST_MARKER_RE.test(marker)) return true
  const { actorPersona, actorTenant } = input.probeExchange
  const record = (input.hostMintLedger ?? []).find(
    m =>
      m.canary === marker &&
      m.purpose === 'attacker_mutation' &&
      normStr(m.ownerPersona) !== '' &&
      normStr(m.ownerPersona) === normStr(actorPersona) &&
      normStr(m.ownerTenant) === normStr(actorTenant),
  )
  return (
    record !== undefined &&
    mintRecordDrawOf(record).kind === 'formatted_mint' &&
    admitsSeedCanary(marker, record) &&
    !rbacPreBirthVeto(input, record)
  )
}
/**
 * Pre-birth custody of a formatted marker over every RBAC proof exchange (`formattedPreBirthVeto`; `true` = veto). The
 * role slots the custody leaf names are passed through; the privileged control and capability-unlock pair join the
 * transcript. Host order and request bodies are read only through one sealed view of the proof; `victimCanary` is
 * unread by pre-birth custody (an RBAC proof has no victim seed).
 */
function rbacPreBirthVeto(input: IntraTenantRbacInput, record: HostCanaryMintRecord): boolean {
  const joined = [
    input.privilegedControlExchange,
    input.capabilityUnlockBeforeExchange,
    input.capabilityUnlockAfterExchange,
  ].filter((x): x is Ex => x !== undefined)
  const custody = {
    victimCanary: '',
    hostMintLedger: input.hostMintLedger ?? [],
    probeExchange: input.probeExchange,
    ...(input.beforeReadExchange ? { beforeReadExchange: input.beforeReadExchange } : {}),
    ...(input.afterReadExchange ? { afterReadExchange: input.afterReadExchange } : {}),
    controlExchanges: input.controlExchanges ?? [],
    anonExchanges: input.anonExchanges ?? [],
    transcript: [...(input.transcript ?? []), ...joined],
    priorRunGrants: input.priorRunGrants ?? [],
  }
  return formattedPreBirthVeto(custody, record, oracleFactId, proof => {
    const g = buildOracleFactGraph(proof),
      v = sealFactTranscript(g.exchanges)
    const f = (x: Ex) => g.exchangesById.get(oracleFactId(x))
    const body = (x: Ex) => {
      const fx = f(x)
      return v && fx ? sealedRequestBody(v, fx) : null
    }
    return {
      requestPlanes: x => {
        const [fx, b] = [f(x), body(x)]
        return fx && b ? [fx.pathAndQuery, b.text] : null
      },
      // Veto polarity: the k2 any-decode-depth custody matcher; a value under its opaque floor (never an admitted
      // formatted draw) may serve (fail closed).
      mayServe: x => servedCustodyMayHold(x, record.canary) ?? true,
      responseHeaderValues: x => Object.values(x.responseHeaders ?? {}),
      surelyBefore: (a, b) => orderedIds(v, oracleFactId(a), oracleFactId(b)),
    }
  })
}
/** Non-REST mutation control equal to the probe modulo host-marker leaves (host parity). */
export function markerSwapControl(
  cf: FactExchange,
  pf: FactExchange,
  marker: string | undefined,
): boolean {
  if (
    !marker ||
    !HOST_MARKER_RE.test(marker) ||
    pf.transport === 'rest' ||
    cf.transport !== pf.transport
  )
    return false
  if (
    pf.isReadOperation ||
    cf.isReadOperation ||
    cf.origin !== pf.origin ||
    cf.method !== pf.method
  )
    return false
  if (
    cf.operationKey !== pf.operationKey ||
    cf.pathAndQuery !== pf.pathAndQuery ||
    mediaTypeEssence(cf) === null ||
    mediaTypeEssence(cf) !== mediaTypeEssence(pf) ||
    hasReflectionInRequest(cf, marker)
  )
    return false
  const v = sealFactTranscript([pf, cf]),
    [pb, cb] = v ? [sealedRequestBody(v, pf), sealedRequestBody(v, cf)] : [null, null]
  return (
    requestContainsLiteral(pf, marker) &&
    !!pb &&
    !!cb &&
    !isLossyWireJson(pb.text) &&
    !isLossyWireJson(cb.text) &&
    markerSwapLeaves(pb.json, cb.json, marker, 0) > 0
  )
}
/** A stage's reject exit over its claim's `fail`. */
export const stageExit =
  (fail: RbacFail) =>
  (...a: Parameters<RbacFail>): RbacStageRejected =>
    stageRejected(fail(...a))
/** Settles the verdict at the stage that produced it. */
export const stageRejected = (verdict: IntraTenantRbacVerdict): RbacStageRejected => ({
  kind: 'rejected',
  verdict,
})
/** Exhaustiveness guard over a stage outcome union (a new arm is a `tsc` error at every unhandled switch). */
export function assertNeverStage(stage: never): never {
  throw new Error(`intra-tenant-rbac: unhandled stage outcome ${JSON.stringify(stage)}`)
}
