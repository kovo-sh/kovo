/**
 * V10-P2 intra-tenant RBAC/BFLA oracle: pure, sync, fail-closed. Peer-tenant denial is
 * isolation, not role restriction; needs premise, privileged control, state proof.
 */
import type {
  DynamicPremiseContext,
  IntraTenantRbacExchange,
} from '../support/rbac-wire-principal.ts'
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import {
  hasPublicAccessVeto,
  hasReflectionInRequest,
  isAuthDenied,
  isHttp2xx,
  isHttpAuthDenied,
  isNotFoundOutcome,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange, FactPredicateOutcome } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { latticeRoleOrder, roleOrderLattice } from '../support/lattice-role-order.ts'
import { enumPriorRoleContradicted } from '../support/rbac-enum-subject-state.ts'
import { rankRole } from '../../core/auth/declared-role-rank.ts'
import { sealWireRoleOrderDominance } from '../causal/adapters/rbac-role-order-sealer.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import {
  all as allOf,
  evaluateObligationTree,
  need,
  type ObligationResult,
  type ProofOf,
} from '../primitives/index.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import {
  markerReadbackOutcome,
  readerIsolatedFromProber,
  type MarkerReadbackOutcome,
} from '../support/rbac-markup-readback.ts'
import {
  bindProbeReadbackMarker,
  findInterveningMutationId,
  hasFieldWithMarker,
  HOST_MARKER_RE,
  readsAttestedRole,
  valueAt,
} from '../support/rbac-probe-marker.ts'
import {
  assessRowCreationSlotDelta,
  assessRowRemovalSlotDelta,
  type SlotDeltaPorts,
} from '../support/rbac-slot-delta.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import {
  assessBoundDenialControl,
  foldSealedOutcome,
  foldStatus,
  outcomeIsClientRejection,
  projectFactEvidence,
  sealedPartialOkVeto,
} from '../support/typed-outcome.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
  classifyCapabilityOutcome,
  evaluateSuperiorTargetMutation,
  exactKey,
  unobservedCapabilityLattice,
  type CapabilityLattice,
} from '../support/capability-lattice.ts'
import { credIdentity, principalCredParity } from '../support/request-credentials.ts'
import {
  collectSubjectIds,
  containsToken,
  type DynamicCheckResult,
  extractBoundRole,
  findFieldValue,
  hasUnambiguousQuery,
  isAmbiguousFormBody,
  isDynamicDeleteProbe,
  markerSwapLeaves,
  mediaTypeEssence,
  pathHasSegment,
  probeRequestedRole,
  resourceLeafSegment,
  resourcePathSegments,
  sameResourceRouter,
  samePathAndQuery,
  serializedState,
} from '../support/rbac-wire-premise-kit.ts'
import {
  editsObservedFields,
  isBenignFieldOnlyPatch,
  isNonSelfLatticeSubject,
  markerReplacedPriorScalar,
  readBflaReadbackParity,
} from '../support/rbac-wire-readback.ts'
import { isLossyWireJson } from '../support/wire-collision.ts'
import {
  isDynamicRolePremise,
  proberIdentityValues,
  validatedPremiseCalibration,
  validateDynamicPremise,
  verifyDynamicReadback,
  type DynamicRolePremise,
} from '../causal/rbac-dynamic-premise-eval.ts'
export type { DynamicRolePremise } from '../causal/rbac-dynamic-premise-eval.ts'
export type {
  DynamicEffectRank,
  DynamicSiblingDenialPremise,
  DynamicSiblingScope,
  ServerPageGatePremise,
} from '../support/rbac-wire-premise-kit.ts'
import {
  deleteReadbackBound,
  disposableTwinPair,
  evaluateDisposableTwin,
  extractTargetHint,
  isGraphqlNullDelete,
  namesProber,
  twinReadbackBound,
  principalRelationOf,
} from './intra-tenant-rbac-twin.ts'
import type { PrincipalRelation } from '../support/rbac-markup-readback.ts'
import {
  isReadbackFieldReset,
  NO_ROLE_RE,
  type PrivControlScope,
  type PrivControlResult,
  verifyPrivilegedControl,
} from '../support/rbac-priv-control.ts'
import { sealFactTranscript, sealedRequestBody } from './tenancy-location-id.ts'
import { anonArmOf, isAnonReplayRefused } from '../support/anon-replay-refusal.ts'
import { isRefusedExchange } from '../support/canonical-refusal.ts'
import { citationOf, type KernelCitations, priorRunGrantVeto } from './tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  canonicalBodyText,
  isAnonExchange,
  isEffectiveGrant,
  isNamedTenant,
  normStr,
  oracleFactId,
  requestContainsLiteral,
  sameBodyReading,
  sameConcreteTarget,
  sameQueryReading,
} from './tenancy-visibility.ts'

export type RoleDefiningEffectKind =
  | 'role_change'
  | 'owner_invite_or_remove'
  | 'billing_change'
  | 'org_delete'
  | 'sso_config_change'
  | 'api_key_rotation'
const LATTICE = Object.freeze({
  role_change: 1,
  permission_change: 1,
  api_key_mint: 1,
  mfa_or_reauth_factor: 1,
  member_privilege: 1,
  user_delete: 1,
  sso_config: 1,
  tenant_resource_admin: 1,
})
type LatticeEffect = keyof typeof LATTICE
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
        | CalibratedCapabilityPremise
      ))
  | DynamicRolePremise
/** C68-W2-K3 (h1): a verified `SingleDenyExitCapabilityFact` applied to one route (`RouteGuardBinding`). */
export type CapabilityGuardBinding = {
  readonly kind: 'single_deny_exit_capability'
  /** `METHOD /template` of the bound route (compared to the fact's decoded method and path template). */
  readonly route: string
  readonly guard: string
  readonly token: string
  readonly file: string
  readonly line: number
}
/**
 * C68-W2-K3 (h1) calibrated opaque capability: `requiredRole` is the role of the principal that Route A's guard over
 * the opaque token `T` served, while the probe principal was denied there. Route B (the probe) carries the same guard
 * over `T`, and the probe principal holds a pre-probe Route A denial bound to Route B's resource.
 */
type CalibratedCapabilityPremise = {
  readonly kind: 'calibrated_capability'
  /** Opaque token `T`: byte-compared across guard facts only, never matched against role names. */
  readonly capabilityToken: string
  readonly probeGuard: CapabilityGuardBinding
  readonly calibrationGuard: CapabilityGuardBinding
  readonly ownerGrantedId: string
  readonly memberDeniedId: string
  readonly memberAliveId: string
  /** Route B's resource: the probe's and witness's leaf segment under the same canonical resource path prefix. */
  readonly resourceId: string
  readonly deniedWitnessId: string
}
/** Moved to `kernel/support/rbac-wire-principal.ts` (rank-2); re-exported for existing callers. */
export type { IntraTenantRbacExchange }
type Ex = IntraTenantRbacExchange
const DENIED_OR_NOT_FOUND = Object.freeze({ kind: 'denied_or_not_found' as const })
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
}
/** C74 M2: the additive typed fields a reject carries beside its machine code and reason. */
type TypedReject = Pick<IntraTenantRbacVerdict, 'citations' | 'windowMutation'>
const cited = (id: string): TypedReject => ({
  citations: { exchangeIds: [id], role: 'intervening' },
})
const windowed = (r: { readonly windowMutation?: true | undefined }): TypedReject =>
  r.windowMutation ? { windowMutation: true } : {}

const EFFECT_FIELD_RE: Readonly<Record<RoleDefiningEffectKind, RegExp>> = Object.freeze({
  role_change: /role/i,
  owner_invite_or_remove: /(?:owner|member|collaborat|invite|membership)/i,
  billing_change: /(?:plan|billing|invoice|payment|subscription|seat)/i,
  org_delete: /(?:org|deleted|deletion)/i,
  sso_config_change: /(?:sso|saml|oidc|idp|config)/i,
  api_key_rotation: /(?:key|token|secret|credential|rotat)/i,
})
const ROLE_DEFINING_KINDS: ReadonlySet<string> = new Set(Object.keys(EFFECT_FIELD_RE))
/** C10: sibling-unlocking effects. */
const UNLOCK_EFFECTS: ReadonlySet<string> = new Set([
  'role_change',
  'owner_invite_or_remove',
  'billing_change',
])
const isOk = (f: FactExchange): boolean => f.semanticOutcome === 'ok' && !f.hasTypedDenialError
const isOk2xx = (f: FactExchange): boolean => isHttp2xx(f.status) && isOk(f)
/** C60: one legacy host-window view of the integrity-checked graph; order and bodies are read only through it. */
type View = EvidenceView | null
/** C78-W0 `Before`: sealed host order places `a` strictly before `b` (no view, unsealed, mixed, concurrent: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'readback_sequence_invalid')
const orderedIds = (v: View, a: string, b: string): boolean =>
  !!v && evaluateObligationTree(BEFORE, v, { arms: { a, b }, groups: {} }).ok
const ordered = (v: View, a: Ex, b: Ex): boolean => orderedIds(v, oracleFactId(a), oracleFactId(b))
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
type ReaderBinding = 'keyed' | 'credential_free' | 'masked'
/** A discharged chain: every minted IR proof plus the bound reader. The only way a readback verifies. */
interface RbacReadbackPair {
  readonly proofs: ProofOf<typeof rbacChainSpec>
  readonly reader: ReaderBinding
}
/** A chain whose order legs hold; its origin legs and reader (`null`: unbound) settle in `rbacCore`'s `settlePair`. */
interface ReadbackChain {
  readonly result: ObligationResult<typeof rbacChainSpec>
  readonly reader: ReaderBinding | null
}
/**
 * C78-W1B: evaluates `rbacChainSpec` once (`null`: no view, or before < probe < after unproven) and binds the reader:
 * ONE named, non-anonymous persona with matching credential custody (both the same key, both credential-free, or both
 * broker-masked; asymmetric key/none/masked pairs fail closed) and matching broker fingerprints (never one-sided).
 */
function traceReadbackChain(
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
function sameSealedBody(v: View, a: FactExchange, b: FactExchange): boolean {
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
function formBodiesUnambiguous(v: View, a: FactExchange, b: FactExchange): boolean {
  const ba = v && sealedRequestBody(v, a),
    bb = v && sealedRequestBody(v, b)
  if (!ba || !bb) return false
  if (ba.text === bb.text) return true
  return !isAmbiguousFormBody(a, ba.text) && !isAmbiguousFormBody(b, bb.text)
}
/** Credit-side target binding: one unambiguous decoded query & body reading (repeated/case-colliding keys never fold). */
const sameCreditTarget = (v: View, a: FactExchange, b: FactExchange): boolean =>
  sameConcreteTarget(a, b) &&
  sameQueryReading(a.pathAndQuery, b.pathAndQuery) &&
  sameBodyReading(a, b) &&
  formBodiesUnambiguous(v, a, b)
/** Symmetric credit-side readback / unlock pair: neither arm may fold a repeated query/body key or inject a body. */
const sameSymmetricTarget = (v: View, a: FactExchange, b: FactExchange): boolean =>
  sameCreditTarget(v, a, b) && sameBodyReading(b, a)
/** Symmetric readback object: one decoded query/body reading on both arms and equal sealed request bodies. */
const sameReadbackObject = (v: View, a: FactExchange, b: FactExchange): boolean =>
  sameSymmetricTarget(v, a, b) && sameSealedBody(v, a, b)
/** Read-to-read enum-role readback pair lacking one bound decoded operation, query reading, and sealed body. */
const enumReadPairMismatch = (v: View, a: FactExchange, b: FactExchange): boolean =>
  a.isReadOperation &&
  b.isReadOperation &&
  !(bindEvidence([operationRequirement(a, b)]).bound && sameReadbackObject(v, a, b))
/** One unambiguous decoded query reading across both arms (repeated query keys never fold). */
const sameDecodedQuery = (a: FactExchange, b: FactExchange): boolean =>
  sameQueryReading(a.pathAndQuery, b.pathAndQuery)
/** Peer-tenant control / probe body must be sealed and free of duplicate/case-colliding JSON or form keys. */
function unambiguousPeerBody(v: View, f: FactExchange): boolean {
  const b = v && sealedRequestBody(v, f)
  if (!b) return false
  if (!b.text.trim()) return true
  return !isLossyWireJson(b.text, false) && !isAmbiguousFormBody(f, b.text)
}
/** Anon control on the probe target: one decoded query reading; a body-less-typed REST 401 reads under the probe's headers. */
function anonControlOnTarget(v: View, aFact: FactExchange, probeFact: FactExchange): boolean {
  if (!sameConcreteTarget(aFact, probeFact) || !sameDecodedQuery(aFact, probeFact)) return false
  if (sameBodyReading(aFact, probeFact) && formBodiesUnambiguous(v, aFact, probeFact)) return true
  if (
    aFact.transport === 'rest' &&
    !probeFact.isReadOperation &&
    foldStatus(aFact.status).kind === 'unauthenticated' &&
    !Object.keys(aFact.requestHeaders).some(k => k.trim().toLowerCase() === 'content-type')
  ) {
    const typed = { ...aFact, requestHeaders: probeFact.requestHeaders }
    const ba = v && sealedRequestBody(v, aFact),
      bb = v && sealedRequestBody(v, probeFact)
    if (!ba || !bb || !sameBodyReading(typed, probeFact)) return false
    if (ba.text === bb.text) return true
    const aLooksJson = ba.json !== undefined
    return (
      (!aLooksJson ? !isAmbiguousFormBody(typed, ba.text) : true) &&
      !isAmbiguousFormBody(probeFact, bb.text)
    )
  }
  return false
}
/** C84-W1 (E3): `[anon, probe]` sealed in one projection (`null`: the seal refused or did not admit an arm). */
function sealedAnonPair(aFact: FactExchange, probeFact: FactExchange) {
  const p = projectFactEvidence([aFact, probeFact], sealLiveEvidenceView)
  const [a, q] = [p?.arm(aFact) ?? null, p?.arm(probeFact) ?? null]
  return p && a && q ? { p, a, q } : null
}
/** Lowercased response media type (parameters dropped); `null` when unobserved or repeated. */
function sealedResponseMediaType(
  view: EvidenceView,
  ref: Parameters<EvidenceView['wireHeaders']>[0],
): string | null {
  const values = view.wireHeaders(ref, 'response', 'content-type')
  if ('kind' in values || values.length > 1) return null
  if (values.length === 0) return ''
  return (view.read(values[0]!).split(';', 1)[0] ?? '').trim().toLowerCase()
}
/**
 * C84-W1 (E3): the legacy denied-control reading of an anon arm, minus a denial that is `410` (`gone`) or an edge
 * challenge off the probe's response media type (`edge_challenge_not_authz`: never an authorization answer, even when
 * `markerSwapControl` or header drift keeps `assessBoundDenialControl` from reaching media-type parity). An unsealable
 * pair or an anon arm whose own sealed outcome does not fold never credits a denial.
 */
function sealedAnonDenied(anon: Ex, aFact: FactExchange, probeFact: FactExchange): boolean {
  // c60-4dbb02aa5b: the canonical anon refusal (credential-free arm, no 2xx soft denial on a write).
  if (!isAnonReplayRefused(anonArmOf(anon, aFact), DENIED_OR_NOT_FOUND, false)) return false
  const s = sealedAnonPair(aFact, probeFact)
  if (!s) return false
  const ao = foldSealedOutcome(s.p.view, s.a.ref)
  if (ao.kind === 'unsealed') return false
  if (ao.kind === 'other' && ao.outcome.kind === 'not_found' && ao.outcome.gone) return false
  const d = assessBoundDenialControl(s.p, s.a, s.q)
  if (d.kind === 'no_premise' && (d.gap === 'gone' || d.gap === 'edge_challenge_not_authz'))
    return false
  const wireForbiddenOrNotFound =
    (ao.kind === 'denied' && ao.basis === 'wire_status' && ao.outcome.kind === 'forbidden') ||
    (ao.kind === 'other' &&
      ao.outcome.kind === 'not_found' &&
      !ao.outcome.gone &&
      ao.outcome.source === 'wire')
  if (wireForbiddenOrNotFound) {
    const am = sealedResponseMediaType(s.p.view, s.a.ref)
    const pm = sealedResponseMediaType(s.p.view, s.q.ref)
    if (am === null || pm === null || am !== pm) return false
  }
  return true
}
/**
 * C84-W1 (E3): the fact-graph public veto, plus an anon arm on the probe's sealed operation that served data beside
 * envelope errors (`sealedPartialOkVeto`: a typed or pathless envelope error never hides the served rows).
 */
function anonPublicAccessVeto(
  graph: EvidenceFactGraph,
  probeKey: string,
  anons: readonly Ex[],
): FactPredicateOutcome {
  const legacy = hasPublicAccessVeto(graph, { probeExchangeId: probeKey })
  const probeFact = graph.exchangesById.get(probeKey)
  if (!legacy.ok || !probeFact) return legacy
  const served = anons.some(anon => {
    const aFact = graph.exchangesById.get(oracleFactId(anon))
    const s = aFact && aFact !== probeFact ? sealedAnonPair(aFact, probeFact) : null
    if (!s || 'kind' in s.p.view.bind(s.a.ref, s.q.ref, ['operation'], { baseline: null }))
      return false
    return sealedPartialOkVeto(s.p, s.a)
  })
  return served
    ? { ok: false, rejectedBy: 'sealed_partial_ok', failedStage: 'public_access_veto' }
    : legacy
}
/**
 * The reject of a marker readback that is not `observed` (exhaustive over the closed `MarkerReadbackOutcome`): decoded
 * JSON without the marker refutes the write; an unbound markup readback is inconclusive (pmr-59b3c9f2a1b5).
 */
function markerReadbackReject(seen: MarkerReadbackOutcome): { code: string; msg: string } | null {
  switch (seen) {
    case 'observed':
      return null
    case 'json_marker_absent':
      return { code: 'readback_marker_not_observed', msg: 'marker not observed' }
    case 'markup_unbound':
      return { code: 'markup_readback_unbound', msg: 'markup readback binds no record' }
    default: {
      const unreachable: never = seen
      return unreachable
    }
  }
}
/**
 * R3-05 (`kernel-r305-fix-p0-kernel-r3-4e28de2eb1da-p0-7894bf2587`): a probe whose own wire does not answer the write
 * leaves the marker readback as the sole witness, and a decoded JSON readback read in the prober's own session can show
 * a session-scoped echo of the refused submission (sticky form / old-input stash, flash, per-session draft) with no
 * durable write. Such a readback credits only readers isolated from the prober (`committed4xxWrite` already requires
 * them for a `4xx`). Never a refutation (unregistered code, `inconclusive`). A reader-unbound chain is left to
 * `settlePair`. R3-05 (`kernel-r305-fix-p0-kernel-r3-9f93a405d119-p0-3480115ccc`): the probe answers the write only
 * when it is a host-ok `2xx` whose own decoded JSON carries the marker in the cited field of the record slot the
 * readback reads (`probeAnswersWrite`); a success-shaped `3xx`, a `200` server-rendered page or an empty `204` answers
 * refused and committed writes alike.
 */
function proberSessionReject(
  chain: ReadbackChain,
  p: {
    before: Ex
    bFact: FactExchange
    after: Ex
    aFact: FactExchange
    probe: Ex
    probeFact: FactExchange
  },
  m: { readonly field: string; readonly marker: string },
): { code: string; msg: string } | null {
  const { before, bFact, after, aFact, probe, probeFact } = p
  return chain.reader !== null &&
    !probeAnswersWrite(probeFact, aFact, m.field, m.marker) &&
    (!readerIsolatedFromProber(before, bFact, probe, probeFact) ||
      !readerIsolatedFromProber(after, aFact, probe, probeFact))
    ? { code: 'readback_prober_session_unbound', msg: 'marker read back in the prober session' }
    : null
}
/**
 * The probe's own wire answers the durable write to the record slot. R3-05
 * (`kernel-r305-fix-p0-kernel-r3-f49629125f9a-p0-4f927fd522`): a same-named key anywhere in a `200` JSON is no answer,
 * since a refused write can echo its submission into a non-record session slot (sticky form, draft, old-input stash).
 * The host-ok `2xx` probe JSON and the after-read each carry the marker in exactly one member keyed `field`, at the same
 * exact JSON path, inside the same record: an object holding a scalar equal to the probe target's id, which is the sole
 * container naming that id in both JSONs (`idNamingContainers`). R3-05
 * (`kernel-r305-fix-p0-kernel-r3-a9e9871d9b7b-p0-e4544052f7`, `kernel-r305-fix-p0-kernel-r3-bc7e249645cc-p0-cfb38ddc53`):
 * the id is the probe's target id (`probeTargetSlotId`), never an action or route segment beside a parameter slot, since
 * a session stash tagged with one is the sole container naming it. Any doubt (no or several marker slots, a second
 * container keyed by or carrying the id, depth overflow) fails closed to reader isolation.
 */
function probeAnswersWrite(
  pf: FactExchange,
  af: FactExchange,
  field: string,
  marker: string,
): boolean {
  const pj = pf.responseJson,
    aj = af.responseJson
  if (!isOk2xx(pf) || pj === undefined || aj === undefined) return false
  const slots = markerFieldPaths(pj, field, marker),
    aSlots = markerFieldPaths(aj, field, marker)
  if (slots?.length !== 1 || aSlots?.length !== 1) return false
  const at = slots[0]!
  if (JSON.stringify(aSlots[0]) !== JSON.stringify(at)) return false
  const rec = valueAt(pj, at.slice(0, -1)),
    aRec = valueAt(aj, at.slice(0, -1))
  if (!isJsonObject(rec) || !isJsonObject(aRec)) return false
  const target = probeTargetSlotId(pf, af)
  if (target.kind === 'none') return false
  if (target.kind === 'leaf' && !(servesAsResource(pj, at) && servesAsResource(aj, at)))
    return false
  const id = target.id
  return Object.entries(rec).some(
    ([k, v]) =>
      k !== at[at.length - 1] &&
      (typeof v === 'string' || typeof v === 'number') &&
      String(v) === id &&
      aRec[k] === v &&
      idNamingContainers(pj, String(v)) === 1 &&
      idNamingContainers(aj, String(v)) === 1,
  )
}
/**
 * The probe's target id: the concrete segment at the last parameter slot (`:x` / `{x}`) of the probe's host-derived
 * `pathTemplate` (`slot`), so a literal route word beside a slot (an action suffix such as the leaf of `/boards/1/feeds`,
 * a collection or route root) never names the target. A slot-free template (an opaque prefixed id the host leaves
 * literal) yields the probe leaf (`leaf`) only when it is also the after-read path's own leaf. R3-05
 * (`kernel-r305-fix-p0-kernel-r3-38819b7bc5f2-p0-811b51a2aa`): a slot-free leaf may be a literal route word
 * (`/boards/feeds` read back on the same path), so `probeAnswersWrite` credits a `leaf` only on the record each read
 * serves as its own resource (`servesAsResource`). `none` (binds nothing) on a template / path arity split, a
 * slot-free leaf the after-read path does not end in, or a percent-encoded segment.
 */
type ProbeTargetSlot =
  | { readonly kind: 'slot'; readonly id: string }
  | { readonly kind: 'leaf'; readonly id: string }
  | { readonly kind: 'none' }
function probeTargetSlotId(pf: FactExchange, af: FactExchange): ProbeTargetSlot {
  const segs = (p: string): string[] => p.slice(0, pathEnd(p)).split('/').filter(Boolean)
  const tpl = segs(pf.pathTemplate),
    raw = segs(pf.pathAndQuery)
  if (tpl.length !== raw.length) return { kind: 'none' }
  const k = tpl.findLastIndex(s => s.startsWith(':') || s.startsWith('{'))
  const leaf = raw.at(-1)
  const id =
    k >= 0 ? raw[k] : leaf !== undefined && segs(af.pathAndQuery).at(-1) === leaf ? leaf : undefined
  if (!id || id.includes('%')) return { kind: 'none' }
  return { kind: k >= 0 ? 'slot' : 'leaf', id }
}
/**
 * The record holding the member at `slot` is the read's own resource: the JSON root, or a record behind single-key
 * response envelopes (`{data: record}`), never a stash, form or summary slot beside other members.
 */
const servesAsResource = (json: unknown, slot: readonly JsonSeg[]): boolean =>
  slot.slice(0, -1).every((_, i) => {
    const o = valueAt(json, slot.slice(0, i))
    return isJsonObject(o) && Object.keys(o).length === 1
  })
/** End of the path part of `pq` (before the first `?` or `#`). */
function pathEnd(pq: string): number {
  const q = pq.indexOf('?'),
    h = pq.indexOf('#')
  return Math.min(q < 0 ? pq.length : q, h < 0 ? pq.length : h)
}
type JsonSeg = string | number
const isJsonObject = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)
const carriesMarker = (v: unknown, marker: string): boolean =>
  (JSON.stringify(v) ?? '').includes(marker)
const jsonEntries = (node: object): [JsonSeg, unknown][] =>
  Array.isArray(node) ? node.map((v, i): [JsonSeg, unknown] => [i, v]) : Object.entries(node)
/** Exact paths of every member keyed `field` (case-insensitive) carrying `marker`; `null` past `hasFieldWithMarker`'s depth. */
function markerFieldPaths(
  node: unknown,
  field: string,
  marker: string,
  at: JsonSeg[] = [],
): JsonSeg[][] | null {
  if (!node || typeof node !== 'object') return []
  if (at.length > 8) return null
  const out: JsonSeg[][] = []
  for (const [k, v] of jsonEntries(node)) {
    if (
      typeof k === 'string' &&
      k.toLowerCase() === field.toLowerCase() &&
      carriesMarker(v, marker)
    )
      out.push([...at, k])
    const sub = markerFieldPaths(v, field, marker, [...at, k])
    if (sub === null) return null
    out.push(...sub)
  }
  return out
}
const isIdTokenCode = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 45
/** `text` carries `id` as a whole `[A-Za-z0-9_-]` token (the bare id, an href segment or a composite key part). */
function mentionsIdToken(text: string, id: string): boolean {
  for (let i = text.indexOf(id); i >= 0; i = text.indexOf(id, i + 1)) {
    const end = i + id.length
    if (
      (i === 0 || !isIdTokenCode(text.charCodeAt(i - 1))) &&
      (end === text.length || !isIdTokenCode(text.charCodeAt(end)))
    )
      return true
  }
  return false
}
/**
 * How many containers of `node` name `id`: an object with an own key equal to `id`, or a container with an own scalar
 * member / item equal to `id` or carrying it as a whole token. Past the walk depth the count is `Infinity` (fail closed).
 */
function idNamingContainers(node: unknown, id: string, depth = 0): number {
  if (!node || typeof node !== 'object') return 0
  if (depth > 8) return Number.POSITIVE_INFINITY
  let n = 0,
    named = false
  for (const [k, v] of jsonEntries(node)) {
    if (
      k === id ||
      (typeof v === 'number' && String(v) === id) ||
      (typeof v === 'string' && mentionsIdToken(v, id))
    )
      named = true
    n += idNamingContainers(v, id, depth + 1)
  }
  return n + (named ? 1 : 0)
}
/**
 * EXP-UC-G2: a wire-4xx write (never 5xx, never a 2xx envelope denial) stands in for an ok probe only via host-marker
 * persistence custody: a REST probe read back on its own path, lossless 2xx read arms, every arm sealed in host order
 * before < probe < after, the submitted marker value replacing a prior field value, and only the marker readback
 * branch (no delete / twin / capability-unlock / enum-role proof). Taint, delta, controls and intervening writes run
 * unchanged. R3-05 review: both readbacks come from a named non-anonymous principal other than the prober (distinct
 * persona, never provably the probe's credential), so a session-scoped echo of the rejected input (draft / old-input
 * stash, per-session cache) is not shared committed state. C60: the probe's request JSON is read only through the seal;
 * an unobservable or repeated-key body binds nothing.
 */
function committed4xxWrite(
  view: View,
  input: IntraTenantRbacInput,
  g: EvidenceFactGraph,
  pf: FactExchange,
): boolean {
  const { beforeReadExchange: b, afterReadExchange: a, readbackMarker: mark = '' } = input
  const fact = (x: Ex) => g.exchangesById.get(oracleFactId(x))
  const bf = b && fact(b),
    af = a && fact(a),
    req = view && sealedRequestBody(view, pf)
  const lossless = (f: FactExchange) => !f.isMasked && !f.isJobStub && f.hostOrder !== null
  const okRead = (f: FactExchange) => f.isReadOperation && isOk2xx(f) && lossless(f)
  const otherReader = (x: Ex, f: FactExchange) =>
    readerIsolatedFromProber(x, f, input.probeExchange, pf)
  return Boolean(
    b &&
    a &&
    bf &&
    af &&
    req &&
    !repeatsJsonKey(req.text) &&
    !pf.isReadOperation &&
    outcomeIsClientRejection(foldStatus(pf.status)) &&
    lossless(pf) &&
    okRead(bf) &&
    okRead(af) &&
    otherReader(b, bf) &&
    otherReader(a, af) &&
    traceReadbackChain(view, g, b, input.probeExchange, a) !== null &&
    input.capabilityUnlockBeforeExchange === undefined &&
    input.capabilityUnlockAfterExchange === undefined &&
    pf.transport === 'rest' &&
    samePathAndQuery(bf, pf) &&
    sameQueryReading(bf.pathAndQuery, pf.pathAndQuery) &&
    samePathAndQuery(af, pf) &&
    sameQueryReading(af.pathAndQuery, pf.pathAndQuery) &&
    // @syntactic-regex: host-minted readback marker grammar (shared HOST_MARKER_RE)
    HOST_MARKER_RE.test(mark) &&
    requestContainsLiteral(pf, mark) &&
    markerReplacedPriorScalar(
      bf.responseJson,
      af.responseJson,
      input.readbackField ?? '',
      mark,
      req.json,
    ),
  )
}
/** K4: a REST DELETE's verified collection-removal slot delta proves the delete, so it may lift the `eff` twin ban. */
function restDeleteSlotGone(
  view: View,
  graph: EvidenceFactGraph,
  input: IntraTenantRbacInput,
  probe: Ex,
  pf: FactExchange,
): boolean {
  const [b, a] = [input.beforeReadExchange, input.afterReadExchange].map(
    x => x && graph.exchangesById.get(oracleFactId(x)),
  )
  if (!b || !a || pf.transport !== 'rest' || pf.method.toUpperCase() !== 'DELETE') return false
  const target = extractTargetHint(probe, pf)
  return (
    assessRowRemovalSlotDelta(graph.exchanges, pf, b, a, target, slotPorts(view)).kind ===
    'verified'
  )
}
const slotPorts = (view: View): SlotDeltaPorts => ({
  before: (x, y) => orderedIds(view, x.exchangeId, y.exchangeId),
  sameObject: (x, y) => sameReadbackObject(view, x, y),
})
/**
 * K4 G5: a REST collection `POST` binds the host marker in its privileged `readbackField` (the probe alone submitted it)
 * only through a verified new-row slot delta (`assessRowCreationSlotDelta`; distinct non-prober custody session).
 */
function restCreateSlotMarker(
  view: View,
  graph: EvidenceFactGraph,
  input: IntraTenantRbacInput,
  pf: FactExchange,
): { readonly marker: string; readonly field: string } | null {
  const [b, a] = [input.beforeReadExchange, input.afterReadExchange].map(
    x => x && graph.exchangesById.get(oracleFactId(x)),
  )
  const body = view && sealedRequestBody(view, pf)
  if (!b || !a || !body || repeatsJsonKey(body.text) || pf.transport !== 'rest') return null
  if (pf.method.toUpperCase() !== 'POST') return null
  const claim = { marker: input.readbackMarker ?? '', field: input.readbackField ?? '' }
  const slot = assessRowCreationSlotDelta(
    graph.exchanges,
    pf,
    b,
    a,
    { ...claim, submitted: body.json },
    slotPorts(view),
  )
  return slot.kind === 'verified' ? claim : null
}
/**
 * Read probe: an anon denial sent before it reads the same state when the sealed window between is mutation-quiet. R3-05:
 * the window covers every write the kernel was handed (transcript, controls, anon arms, cited arms), not only the
 * transcript, so a write passed only as a control never hides inside it.
 */
function quietEarlierReadAnon(
  v: View,
  g: EvidenceFactGraph,
  input: IntraTenantRbacInput,
  pf: FactExchange,
  cand: Ex,
): boolean {
  const probe = input.probeExchange
  const handed = [
    ...(input.transcript ?? []),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...[
      input.privilegedControlExchange,
      input.beforeReadExchange,
      input.afterReadExchange,
      input.capabilityUnlockBeforeExchange,
      input.capabilityUnlockAfterExchange,
    ].flatMap(x => (x ? [x] : [])),
  ]
  return (
    pf.isReadOperation &&
    ordered(v, cand, probe) &&
    !findInterveningMutationId(v, g, handed, [cand], probe, new Set())
  )
}
function hasCrossTenantDenial(
  graph: EvidenceFactGraph,
  controls: readonly Ex[],
  probeTenant: string,
  probeOpKey: string,
): boolean {
  for (const c of controls) {
    const ct = normStr(c.actorTenant)
    if (!isNamedTenant(ct) || ct === probeTenant) continue
    const cFact = graph.exchangesById.get(oracleFactId(c))
    if (cFact && cFact.operationKey === probeOpKey && isRefusedExchange(cFact)) return true
  }
  return false
}

/**
 * RBAC-GUARD-ANCHOR-ROUTE-BINDING-FP + C62-W1-K3 + C68-W1-K1: every premise kind, read or write, is contradicted when an
 * explicit same-tenant control NOT proven at or above the required role (never the probe) was served 2xx on the probed
 * operation. Quantified over proof, not rank: unknown, opaque, or `anon`-labeled roles and unresolved same-tenant
 * personas are never proven, so they veto rather than falling through `isAnonExchange` / `hasPublicAccessVeto`.
 */
function lowerRoleControlServed(
  graph: EvidenceFactGraph,
  input: IntraTenantRbacInput,
  pf: FactExchange,
  tenant: string,
  atReq: (role: string | null) => boolean,
): boolean {
  return (input.controlExchanges ?? []).some(c => {
    const f = graph.exchangesById.get(oracleFactId(c))
    return (
      !!f &&
      f.exchangeId !== pf.exchangeId &&
      normStr(c.actorTenant) === tenant &&
      !atReq(c.actorRole) &&
      f.operationKey === pf.operationKey &&
      isOk2xx(f)
    )
  })
}

/**
 * C68-W1-K1 / WRU-K4c: the probe actor's order against a required role, read from proof only. `below` only on a
 * behavioral `latticeRoleOrder` domination over an exact holder or a sealed wire dominance witness
 * (`sealWireRoleOrderDominance`) that no lattice counter cell or reverse edge refutes; `not_below` on the actor's own
 * role, an exact holder the actor dominates, or a lattice counter cell / wire refutation, never on a role-name ladder;
 * every pair the lattice and the wire witnesses leave silent is a premise gap (`uncalibrated_opaque`), never a
 * refutation; a lattice the order would read that is past a physical ceiling is `lattice_unobserved` (its empty edge
 * set would silence the veto).
 */
type RoleOrder = 'below' | 'not_below' | 'uncalibrated_opaque' | 'lattice_unobserved'
function actorRoleOrder(graph: EvidenceFactGraph, pf: FactExchange, tenant: string, role: string) {
  // K3: pre-probe lattice; any `>= requiredRole` holder below actor vetoes (matches `verifyPrivilegedControl`).
  // Integrity holds: `graph.exchanges` is strictly seq-sorted, so its prefix is the exact pre-probe set (the
  // lattice both credits and vetoes, so it is never narrowed to host order).
  const prior = graph.exchanges.slice(0, graph.exchanges.indexOf(pf))
  const lat = buildCapabilityLattice(prior),
    gap = unobservedCapabilityLattice(lat, tenant),
    actor = pf.canonicalActor ?? ''
  const holders = (r: string) =>
    graph.exchanges.flatMap(f =>
      f.tenant === tenant && f.role === r && f.canonicalActor ? [f.canonicalActor] : [],
    )
  const dom = (lo: string, hi: string) => assessCapabilityDominance(lat, tenant, lo, hi)
  // WRU-K4c r2: a `below` credit needs the edge on the role-order lattice too (object-ACL cells never rank roles);
  // built once, only when the full lattice already shows the edge.
  let roleLat: CapabilityLattice | null = null
  const rank = (lo: string, hi: string) =>
    dom(lo, hi) &&
    assessCapabilityDominance(
      (roleLat ??= roleOrderLattice(prior, pf.pathAndQuery)),
      tenant,
      lo,
      hi,
    )
  const over = (r: string) => holders(r).some(h => h !== actor && rank(actor, h))
  const order = (r: string): RoleOrder => {
    if (r === role) return 'not_below'
    if (gap !== null) return 'lattice_unobserved'
    if (holders(r).some(h => dom(h, actor))) return 'not_below'
    // Gen10-W2: the behavioral witness speaks first; a counter cell or reverse edge refutes.
    const w = latticeRoleOrder(lat, tenant, actor, holders(r))
    if (w.kind === 'unobserved') return 'lattice_unobserved'
    if (w.kind === 'refuted') return 'not_below'
    if (w.kind === 'dominated' && over(r)) return 'below'
    // WRU-K2b: over a silent lattice the sealed wire witnesses speak: an equal-tier peer or a reverse dominance
    // refutes; a holder's global / scoped dominance over the actor orders the pair.
    const wire = sealWireRoleOrderDominance(graph.exchanges, pf, holders(r))
    if (wire === 'refuted') return 'not_below'
    if (wire === 'dominated') return 'below'
    return 'uncalibrated_opaque'
  }
  /**
   * C68-W1-K1 / WRU-K4c: one authoritative `>= requiredRole` predicate shared across privileged-control checks, dynamic
   * premises and `lowerRoleControlServed`: the exact attested role, or a role proven on the pre-probe lattice (wire
   * proof, never a role-name ladder) dominating a required-role holder that no required-role holder refutes and served
   * every exact pre-probe request a required-role holder was served (positive coverage: one separating cell, such as an
   * address-free self-scoped read, never ranks a role it never showed holding the required role's capabilities). The
   * probe actor sits below `requiredRole`, so its own role, or any role the actor itself holds, is never credited; a
   * past-ceiling lattice credits only the exact role.
   */
  const unrefuted = (w: ReturnType<typeof latticeRoleOrder>) =>
    w.kind !== 'refuted' && w.kind !== 'unobserved'
  const servedKeys = (who: readonly string[]): ReadonlySet<string | null> =>
    new Set(
      prior.flatMap(f =>
        f.tenant === tenant &&
        f.canonicalActor !== null &&
        who.includes(f.canonicalActor) &&
        classifyCapabilityOutcome(f) === 'success'
          ? [exactKey(f)]
          : [],
      ),
    )
  // An unkeyable served request (`null`) is never provably covered: fail closed.
  const covers = (above: readonly string[], req: readonly string[]): boolean => {
    const need = servedKeys(req),
      have = servedKeys(above)
    return need.size > 0 && !need.has(null) && [...need].every(k => have.has(k))
  }
  const atLeast = (reqRole: string) => (r: string | null) => {
    const x = normStr(r)
    if (x === reqRole) return true
    if (!x || x === role || gap !== null) return false
    const above = holders(x),
      req = holders(reqRole)
    if (!actor || above.includes(actor)) return false
    if (!req.every(g => unrefuted(latticeRoleOrder(lat, tenant, g, above)))) return false
    if (!covers(above, req)) return false
    return req.some(g => above.some(h => h !== g && rank(g, h)))
  }
  return { actor, over, order, lat, atLeast }
}

const no = (code: string, reason: string) => ({ ok: false as const, code, reason })
const routeOf = (f: FactExchange): string => `${f.method.toUpperCase()} ${f.pathTemplate}`
const guardBound = (g: CapabilityGuardBinding, token: string): boolean =>
  !!g &&
  typeof g === 'object' &&
  g.kind === 'single_deny_exit_capability' &&
  !!g.route &&
  !!g.guard?.trim() &&
  !!g.file?.trim() &&
  Number.isInteger(g.line) &&
  g.line > 0 &&
  g.token === token
/**
 * C68-W2-K3 (h1): the opaque token `T` separates the two principals on Route A and guards Route B. Both guard facts
 * apply ONE guard callee over byte-equal `T` (never a role-name substring match), on distinct routes, Route B on the
 * probe. Route A calibrates `T`: the `requiredRole` principal served 2xx, the probe principal (same credential) denied
 * on the same target, then alive. The stricter `whitebox_opaque_guard_parity` custody carries over: a same-principal,
 * same-credential, pre-probe Route A denial binding Route B's resource, whose exact target the owner was served. A
 * session-scoped capability calibrated on another resource never binds the probed one. No commit-capable write may
 * land between the first denial and the probe.
 */
function calibratedCapabilityFailure(
  p: CalibratedCapabilityPremise,
  reqRole: string,
  c: DynamicPremiseContext,
  view: View,
): { code: string; reason: string } | null {
  const t = p.capabilityToken,
    { pf, probe, graph } = c,
    bad = (code: string, reason: string) => ({ code, reason })
  if (
    typeof t !== 'string' ||
    !t ||
    !guardBound(p.probeGuard, t) ||
    !guardBound(p.calibrationGuard, t) ||
    p.probeGuard.guard !== p.calibrationGuard.guard ||
    p.probeGuard.route === p.calibrationGuard.route ||
    p.probeGuard.route !== routeOf(pf)
  )
    return bad(
      'invalid_calibrated_capability_premise',
      'one verified guard over T on Routes A and B',
    )
  const pair = (id: string) => {
    const x = c.transcript.find(e => e.exchangeId === id)
    const f = x && graph.exchangesById.get(oracleFactId(x))
    return x && f ? ([x, f] as const) : null
  }
  const [o, d, a, w] = [p.ownerGrantedId, p.memberDeniedId, p.memberAliveId, p.deniedWitnessId].map(
    pair,
  )
  const member = (x: Ex, f: FactExchange): boolean =>
    normStr(x.actorPersona) === normStr(probe.actorPersona) &&
    normStr(x.actorTenant) === c.tenant &&
    principalCredParity(f, pf) === 'same' &&
    ordered(view, x, probe)
  const denied = (f: FactExchange): boolean => isHttpAuthDenied(f.status) && !f.isSubstantive
  // QA 4c9322568: Route A's owner/denial pair binds one decoded query & body reading symmetrically; dup/case/numeral folds never pass.
  const onTarget = (x: FactExchange, y: FactExchange): boolean =>
    bindEvidence([operationRequirement(x, y)]).bound &&
    sameSymmetricTarget(view, x, y) &&
    sameSealedBody(view, x, y)
  const owner = (x: Ex, f: FactExchange): boolean =>
    !isAnonExchange(x) &&
    normStr(x.actorTenant) === c.tenant &&
    normStr(x.actorPersona) !== normStr(probe.actorPersona) &&
    normStr(x.actorRole) === reqRole &&
    principalCredParity(f, pf) === 'distinct' &&
    isOk2xx(f) &&
    isSubstantiveSuccess(f) &&
    ordered(view, x, probe)
  if (!o || !d || !owner(...o) || routeOf(o[1]) !== p.calibrationGuard.route)
    return bad('calibration_pair_unbound', 'Route A owner 2xx under T required')
  if (!member(...d) || !denied(d[1]) || !onTarget(o[1], d[1]))
    return bad('calibration_pair_unbound', 'Route A probe-principal denial on the owner target')
  if (!a || !member(...a) || !a[1].isReadOperation || !isOk2xx(a[1]) || !ordered(view, d[0], a[0]))
    return bad('calibration_session_unproven', 'post-denial alive read required')
  const r = normStr(p.resourceId)
  const ownerOn = (f: FactExchange) =>
    c.transcript.some(x => {
      const g = graph.exchangesById.get(oracleFactId(x))
      return (
        !!g &&
        normStr(x.actorPersona) === normStr(o[0].actorPersona) &&
        owner(x, g) &&
        onTarget(g, f)
      )
    })
  const sameResourcePath = (x: FactExchange, y: FactExchange, id: string): boolean => {
    if (x.transport !== 'rest' || y.transport !== 'rest') return false
    const px = resourcePathSegments(x),
      py = resourcePathSegments(y)
    return (
      !!px &&
      !!py &&
      px.length === py.length &&
      px.every((s, i) => s === py[i]) &&
      resourceLeafSegment(x) === id
    )
  }
  if (
    !w ||
    !r ||
    !member(...w) ||
    !denied(w[1]) ||
    routeOf(w[1]) !== p.calibrationGuard.route ||
    !sameResourcePath(pf, w[1], r) ||
    !ownerOn(w[1])
  )
    return bad('calibrated_witness_not_resource_bound', 'Route-B resource-bound denial required')
  if (!ordered(view, w[0], a[0]))
    return bad('calibration_session_unproven', 'post-denial alive read required')
  const cited = new Set([d, a, w].map(e => oracleFactId(e![0])))
  return findInterveningMutationId(view, graph, c.transcript, [d[0], w[0]], probe, cited)
    ? bad('calibration_window_mutated', 'write between the Route A denial and the probe')
    : null
}
function validatePremise(
  premise: IntraTenantRolePremise | null | undefined,
  order: (role: string) => RoleOrder,
  pf: FactExchange,
  dynCtx: (reqRole: string) => DynamicPremiseContext,
  view: View,
): { ok: true; requiredRole: string } | Extract<DynamicCheckResult, { ok: false }> {
  if (!premise || typeof premise !== 'object')
    return no('missing_role_restriction_premise', 'explicit role premise required')
  if (premise.hostVerified !== true)
    return no('unverified_role_restriction_premise', 'hostVerified: true required')
  if (
    premise.operationKey !== pf.operationKey ||
    (premise.opId !== undefined && premise.opId !== pf.opId)
  )
    return no('premise_operation_mismatch', 'premise operationKey/opId mismatch')
  const reqRole = normStr(premise.requiredRole),
    rank = reqRole ? order(reqRole) : 'not_below'
  if (rank === 'lattice_unobserved')
    return no('capability_lattice_unobserved', 'capability lattice past a physical ceiling')
  if (rank === 'uncalibrated_opaque')
    return no('uncalibrated_opaque_capability', `opaque role unordered below ${reqRole}`)
  if (rank !== 'below') return no('actor_role_not_below_required', `actor not below ${reqRole}`)
  if (premise.kind === 'whitebox_guard') {
    // C20-M1: sibling = lattice write on non-self subject; C21: `route` only for tenant_resource_admin, under an
    // admin-tier guard bound to the probe's resource router. WRU-K4c: the guard tier is a reading of the declared guard
    // role (`core/auth/persona-rank.ts`, like `containsToken` over its source), never the actor's order (wire-proved above).
    const tra = premise.effectKind === 'tenant_resource_admin'
    const sib =
      (premise.scope === 'sibling' || (tra && premise.scope === 'route')) &&
      Object.hasOwn(LATTICE, premise.effectKind!) &&
      !pf.isReadOperation &&
      isNonSelfLatticeSubject(pf, premise.targetSubject, premise.actorSubject) &&
      (!tra ||
        (rankRole(reqRole) >= rankRole('admin') &&
          sameResourceRouter(premise.routeTemplate, pf, premise.targetSubject, premise.scope)))
    if (
      !premise.file.trim() ||
      !Number.isInteger(premise.line) ||
      premise.line <= 0 ||
      !premise.symbol.trim() ||
      (premise.scope !== 'target' && !sib) ||
      !containsToken(premise.guardPattern, reqRole) ||
      (!sib && premise.routeTemplate !== undefined && premise.routeTemplate !== pf.pathTemplate) ||
      (!sib &&
        premise.effectKind !== undefined &&
        (!ROLE_DEFINING_KINDS.has(premise.effectKind) || pf.isReadOperation))
    ) {
      return no('invalid_whitebox_guard_premise', 'guard must bind target route and role')
    }
  } else if (premise.kind === 'schema_role_annotation') {
    if (
      !premise.schemaRef.trim() ||
      !premise.annotation.trim() ||
      !containsToken(premise.annotation, reqRole) ||
      (premise.operationRef !== pf.opId && premise.operationRef !== pf.operationKey)
    ) {
      return no('invalid_schema_role_premise', 'schema annotation must name role and op')
    }
  } else if (premise.kind === 'role_defining_mutation') {
    if (
      !ROLE_DEFINING_KINDS.has(premise.effectKind) ||
      pf.isReadOperation ||
      !premise.changedField.trim() ||
      !EFFECT_FIELD_RE[premise.effectKind].test(premise.changedField)
    ) {
      return no('invalid_role_defining_mutation_premise', 'effectKind/changedField mismatch')
    }
  } else if (premise.kind === 'calibrated_capability') {
    const r = calibratedCapabilityFailure(premise, reqRole, dynCtx(reqRole), view)
    if (r) return no(r.code, r.reason)
  } else if (isDynamicRolePremise(premise)) {
    const r = validateDynamicPremise(premise, dynCtx(reqRole))
    if (!r.ok) return r
  } else return no('unknown_premise_kind', 'unsupported premise kind')
  return { ok: true, requiredRole: reqRole }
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

/** Intra-tenant RBAC/BFLA proof (member runs owner-only op). */
export function evaluateIntraTenantRbac(input: IntraTenantRbacInput): IntraTenantRbacVerdict {
  const v = rbacCore(input)
  return priorRunGrantVeto(input, v, v.evidence.tenant)
}
type PrivBinding = PrivControlScope & {
  readonly probe: Ex
  readonly principals: PrincipalRelation
  readonly markerSwap: (f: FactExchange) => boolean
}
/** K3 privileged control (support kernel) bound to this oracle's exact-target, peer-analog and twin readings. */
function privControl(input: IntraTenantRbacInput, c: PrivBinding): PrivControlResult {
  const { view, graph, probe, pf, tenant } = c,
    priv = input.privilegedControlExchange,
    br = input.beforeReadExchange
  return verifyPrivilegedControl({
    ...c,
    priv,
    windowBefore: input.capabilityUnlockBeforeExchange ?? input.beforeReadExchange,
    beforeRead: input.beforeReadExchange,
    before: (a, b) => orderedIds(view, a, b),
    sameTarget: f => sameCreditTarget(view, f, pf) || c.markerSwap(f),
    peerAnalog: f =>
      bindEvidence([operationRequirement(f, pf)]).bound &&
      [f, pf].every(x => hasUnambiguousQuery(x.pathAndQuery) && unambiguousPeerBody(view, x)),
    disposableTwin: f =>
      priv && disposableTwinPair(f, pf)
        ? evaluateDisposableTwin(
            graph,
            priv,
            f,
            probe,
            pf,
            tenant,
            proberIdentityValues(graph, pf, tenant),
            c.principals,
            (br && graph.exchangesById.get(oracleFactId(br))) ?? null,
          )
        : null,
    targetHint: extractTargetHint(probe, pf),
  })
}

/**
 * K3: an effective share / grant not surely outside control -> probe re-scopes the probe actor (fail closed); a
 * declared before-arm is exempt only as a safe read or a benign field-only PATCH (no role, privilege or probe field).
 * So is a baseline reset: the probe's request rewriting only its readback field, surely before the before-read (whose
 * baseline observes it like any prior target state) and naming no attested prober identity (ambiguous: fail closed).
 */
function inWindowGrant(
  input: IntraTenantRbacInput,
  view: View,
  graph: EvidenceFactGraph,
  pf: FactExchange,
  tenant: string,
): { readonly msg: string; readonly typed: TypedReject } | null {
  const pk = oracleFactId(input.privilegedControlExchange!),
    probeKey = pf.exchangeId,
    br = input.beforeReadExchange,
    ids = proberIdentityValues(graph, pf, tenant)
  const reset = (f: FactExchange): boolean =>
    ids !== null &&
    br !== undefined &&
    isReadbackFieldReset(view, f, pf, (input.readbackField ?? '').trim()) &&
    orderedIds(view, f.exchangeId, oracleFactId(br)) &&
    !namesProber(f, ids)
  const benignArm = (x: Ex | undefined, f: FactExchange): boolean =>
    x !== undefined &&
    oracleFactId(x) === f.exchangeId &&
    (f.isReadOperation || isBenignFieldOnlyPatch(x, f, pf, (input.readbackField ?? 'role').trim()))
  const grant = graph.exchanges.find(
    f =>
      f.exchangeId !== pk &&
      f.exchangeId !== probeKey &&
      !benignArm(input.beforeReadExchange, f) &&
      !benignArm(input.capabilityUnlockBeforeExchange, f) &&
      isEffectiveGrant(f) &&
      !reset(f) &&
      !orderedIds(view, f.exchangeId, pk) &&
      !orderedIds(view, probeKey, f.exchangeId),
  )
  if (!grant) return null
  const msg = `share/grant ${grant.exchangeId}`
  return { msg, typed: { citations: citationOf('grant', grant.exchangeId, 'in_window') } }
}

function rbacCore(input: IntraTenantRbacInput): IntraTenantRbacVerdict {
  const mk = (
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

  if (!input || typeof input !== 'object' || !input.probeExchange)
    return mk(false, 'invalid_input', 'invalid_input: probeExchange required')
  const probe = input.probeExchange,
    probeFact0 = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  const tenant = normStr(probe.actorTenant),
    actorRole = normStr(probe.actorRole)
  const fail = (
    code: string,
    msg: string,
    ev?: Partial<IntraTenantRbacVerdict['evidence']>,
    typed: TypedReject = {},
  ): IntraTenantRbacVerdict => ({
    ...mk(
      false,
      code,
      msg.startsWith(code) ? msg : `${code}: ${msg}`,
      probeFact0.transport,
      probeFact0.operationKey,
      ev,
    ),
    ...typed,
  })
  if (isAnonExchange(probe) || !isNamedTenant(tenant) || NO_ROLE_RE.test(actorRole)) {
    return fail('invalid_actor_attribution', 'authenticated same-tenant actor required', {
      tenant: tenant || null,
      actorRole: actorRole || null,
    })
  }
  const all = [
    probe,
    ...[
      input.beforeReadExchange,
      input.afterReadExchange,
      input.capabilityUnlockBeforeExchange,
      input.capabilityUnlockAfterExchange,
      input.privilegedControlExchange,
    ].flatMap(x => (x ? [x] : [])),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...(input.transcript ?? []),
  ]
  // A finite numeric seq is exactly what keys a fact `exchangeId#seq` (an unsequenced id stays bare).
  if (all.some(ex => oracleFactId(ex) === ex.exchangeId))
    return fail('missing_exchange_sequence', 'numeric seq required')
  if (!Array.isArray(input.transcript))
    return fail('missing_host_transcript', 'host-complete transcript required')
  const graph = buildOracleFactGraph(all)
  if (!graph.integrity.ok) return fail('transcript_integrity_failed', 'transcript integrity failed')
  const principals = principalRelationOf(graph, all)
  const probeKey = oracleFactId(probe),
    probeFact = graph.exchangesById.get(probeKey)!,
    view = sealFactTranscript(graph.exchanges)
  const controls = [
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...input.transcript,
  ]
  const { actor, over, order, atLeast, lat } = actorRoleOrder(graph, probeFact, tenant, actorRole)
  const dynCtx = (reqRole: string): DynamicPremiseContext => ({
    graph,
    transcript: input.transcript!,
    probe,
    pf: probeFact,
    tenant,
    atLeast: atLeast(reqRole),
    privControlKey: input.privilegedControlExchange
      ? oracleFactId(input.privilegedControlExchange)
      : null,
    readbackMarker: HOST_MARKER_RE.test(input.readbackMarker ?? '') ? input.readbackMarker! : null,
    principals,
  })
  const prem = validatePremise(input.premise, order, probeFact, dynCtx, view)
  if (!prem.ok) {
    const crossOnly =
      input.premise?.hostVerified !== true &&
      (prem.code === 'missing_role_restriction_premise' ||
        prem.code === 'unverified_role_restriction_premise') &&
      hasCrossTenantDenial(graph, controls, tenant, probeFact.operationKey)
    return fail(
      crossOnly ? 'cross_tenant_denial_not_role_premise' : prem.code,
      crossOnly ? 'cross-tenant denial is not a role premise' : prem.reason,
      { tenant, actorRole, premiseKind: input.premise?.kind ?? null },
      windowed(prem),
    )
  }
  const premiseKind = input.premise!.kind,
    eff = (input.premise as { effectKind?: string }).effectKind
  const isDynPremise =
    premiseKind === 'server_page_gate' || premiseKind === 'dynamic_sibling_denial'
  const evBase = { tenant, actorRole, requiredRole: prem.requiredRole, premiseKind }
  if (!input.targetTenant)
    return fail('missing_target_tenant_binding', 'targetTenant required', evBase)
  if (normStr(input.targetTenant) !== tenant)
    return fail('target_tenant_mismatch', 'target tenant mismatch', evBase)
  const isOrgDelete =
    (premiseKind === 'role_defining_mutation' || premiseKind === 'whitebox_guard') &&
    input.premise!.hostVerified === true &&
    eff === 'org_delete' &&
    !probeFact.isReadOperation
  const windowBefore = input.capabilityUnlockBeforeExchange ?? input.beforeReadExchange
  const mark = input.readbackMarker
  const deleteEffectProbe =
    isOrgDelete || (premiseKind === 'role_defining_mutation' && eff === 'owner_invite_or_remove')
  // Marker-swap twin (never delete effects) only while no non-probe exchange carries the marker.
  const twin = (f: FactExchange) =>
    !deleteEffectProbe &&
    markerSwapControl(f, probeFact, mark) &&
    !graph.exchanges.some(g => g.exchangeId !== probeKey && hasReflectionInRequest(g, mark!))
  const slotGone = restDeleteSlotGone(view, graph, input, probe, probeFact)
  const privRes = privControl(input, {
    view,
    graph,
    lattice: lat,
    probe,
    pf: probeFact,
    tenant,
    atLeast: atLeast(prem.requiredRole),
    allowPeerOrgDelete: isOrgDelete,
    allowTwin: !deleteEffectProbe && (!eff || slotGone),
    markerSwap: twin,
    principals,
  })
  if (privRes.kind !== 'ok') return fail(privRes.code, privRes.reason, evBase)
  const usedPeerControl = privRes.usedPeerControl,
    dTwin = privRes.twin ?? undefined
  // C26-W2: disposable-twin control proves only via delete custody on its own minted target.
  const dynDel = isDynamicDeleteProbe(input.premise!, probeFact)
  const delProbe = deleteEffectProbe || dTwin !== undefined || dynDel
  if (!isOk(probeFact) && (delProbe || !committed4xxWrite(view, input, graph, probeFact)))
    return fail('probe_not_ok', `probe "${probeFact.semanticOutcome}"`, evBase)
  if (lowerRoleControlServed(graph, input, probeFact, tenant, atLeast(prem.requiredRole)))
    return fail('public_operation_veto', 'lower-role control served the probed route', evBase)

  const allAnon = [
    ...(input.anonExchanges ?? []),
    ...(input.controlExchanges ?? []).filter(isAnonExchange),
    ...input.transcript.filter(isAnonExchange),
  ]
  // R3-05 N7: anon denial must be ordered with the probe (a read probe also takes a quiet earlier one).
  const anonControlSeqOk = (cand: Ex): boolean =>
    delProbe
      ? !!windowBefore && ordered(view, windowBefore, cand) && ordered(view, cand, probe)
      : ordered(view, probe, cand) || quietEarlierReadAnon(view, graph, input, probeFact, cand)
  const pubVeto = anonPublicAccessVeto(graph, probeKey, allAnon)
  if (!pubVeto.ok)
    return fail(
      'public_operation_veto',
      `anonymous public access veto (${pubVeto.rejectedBy})`,
      evBase,
    )
  let anonControlId: string | null = null
  const seenAnon = new Set<string>()
  for (const anon of allAnon) {
    const aKey = oracleFactId(anon)
    if (seenAnon.has(aKey) || aKey === probeKey) continue
    seenAnon.add(aKey)
    const aFact = graph.exchangesById.get(aKey)
    if (!aFact) continue
    if (
      !probeFact.isReadOperation &&
      isOk2xx(aFact) &&
      aFact.operationKey === probeFact.operationKey
    ) {
      return fail(
        'public_operation_veto',
        `anonymous ${anon.exchangeId} succeeded on overlapping op`,
        evBase,
      )
    }
    if (
      !anonControlId &&
      bindEvidence([operationRequirement(probeFact, aFact)]).bound && // C-BIND-2 decoded operation
      (anonControlOnTarget(view, aFact, probeFact) || twin(aFact)) &&
      sealedAnonDenied(anon, aFact, probeFact) &&
      anonControlSeqOk(anon)
    )
      anonControlId = anon.exchangeId
  }
  if (!anonControlId)
    return fail(
      'missing_anon_denied_control',
      `no denied anonymous control on the probed object for ${probeFact.operationKey}`,
      evBase,
    )

  let verified: RbacReadbackPair | null = null
  if (!probeFact.isReadOperation) {
    const evRb = { ...evBase, anonControlId }
    if (eff === 'tenant_resource_admin') {
      // C21: tenant resource state = host-marker readback bound to the non-self subject, not actor rows.
      const { targetSubject: ts = '', actorSubject: as = '' } = input.premise as {
        targetSubject?: string
        actorSubject?: string
      }
      const unbound = (x: Ex | undefined) => {
        const f = x && graph.exchangesById.get(oracleFactId(x))
        return (
          !f ||
          !f.isReadOperation ||
          !requestContainsLiteral(f, ts) ||
          requestContainsLiteral(f, as)
        )
      }
      if (
        !HOST_MARKER_RE.test(input.readbackMarker ?? '') ||
        unbound(input.beforeReadExchange) ||
        unbound(input.afterReadExchange)
      ) {
        return fail(
          'tenant_resource_readback_unbound',
          'marker readback must bind the shared resource subject',
          evRb,
        )
      }
    }
    const peerFail = () =>
      fail(
        'peer_privileged_control_requires_delete_effect',
        'peer control needs delete proof',
        evRb,
      )
    /** C78-W1B branch-final gate (after every legacy branch check: it only adds rejections). */
    const settlePair = (c: ReadbackChain): IntraTenantRbacVerdict | RbacReadbackPair =>
      !c.result.ok
        ? fail(c.result.code, 'readback origin unbound', evRb)
        : c.reader === null
          ? fail('readback_persona_mismatch', 'readback reader is not one principal', evRb)
          : { proofs: c.result.proofs, reader: c.reader }
    const hasExplicitUnlock =
      input.capabilityUnlockBeforeExchange !== undefined ||
      input.capabilityUnlockAfterExchange !== undefined
    const allowEnumOrUnlock =
      !input.readbackMarker?.trim() &&
      (premiseKind === 'role_defining_mutation' || premiseKind === 'whitebox_guard')
    const checkUnlock = (uB: Ex, uA: Ex): IntraTenantRbacVerdict | RbacReadbackPair => {
      if (
        isAnonExchange(uB) ||
        isAnonExchange(uA) ||
        normStr(uB.actorTenant) !== tenant ||
        normStr(uA.actorTenant) !== tenant
      ) {
        return fail('readback_tenant_mismatch', 'unlock tenant mismatch', evRb)
      }
      const tgt = normStr(uB.actorPersona)
      if (!UNLOCK_EFFECTS.has(eff ?? ''))
        return fail('capability_unlock_effect_unbound', 'unlock needs capability effect', evRb)
      const ubK = oracleFactId(uB),
        uaK = oracleFactId(uA),
        noMid = new Set([ubK, probeKey, uaK])
      const ubF = graph.exchangesById.get(ubK)!,
        uaF = graph.exchangesById.get(uaK)!,
        sess = principalCredParity(ubF, uaF)
      if (
        tgt !== normStr(probe.actorPersona) &&
        (eff === 'role_change' || eff === 'owner_invite_or_remove')
      ) {
        // K3: one keyed non-actor target session, provably distinct from the actor's; 401 = session loss.
        if (
          uaF.status === 401 ||
          sess !== 'same' ||
          principalCredParity(probeFact, uaF) !== 'distinct'
        ) {
          return fail('capability_unlock_credential_mismatch', 'target cred mismatch', evRb)
        }
        const r = evaluateSuperiorTargetMutation({
          facts: graph.exchanges,
          actor,
          target: tgt,
          mutationExchangeId: probeKey,
          beforeExchangeId: ubK,
          afterExchangeId: uaK,
        })
        if (!r.ok) return fail(r.rejectedBy, r.failedStage, evRb)
        const chain = traceReadbackChain(view, graph, uB, probe, uA)
        if (!chain) return fail('readback_sequence_invalid', 'before < probe < after', evRb)
        const mid = findInterveningMutationId(view, graph, input.transcript!, [uB], uA, noMid)
        if (mid) return fail('intervening_role_mutation', `intervening ${mid}`, evRb, cited(mid))
        return settlePair(chain)
      }
      if (
        normStr(uB.actorPersona) !== normStr(probe.actorPersona) ||
        normStr(uA.actorPersona) !== normStr(probe.actorPersona)
      ) {
        return fail('capability_unlock_persona_mismatch', 'unlock actor mismatch', evRb)
      }
      const chain = traceReadbackChain(view, graph, uB, probe, uA)
      if (!chain) return fail('readback_sequence_invalid', 'before < probe < after required', evRb)
      if (!sameReadbackObject(view, ubF, uaF) || ubF.operationKey === probeFact.operationKey) {
        return fail('capability_unlock_target_mismatch', 'sibling endpoint mismatch', evRb)
      }
      if (!(isHttpAuthDenied(ubF.status) || isAuthDenied(ubF)))
        return fail('capability_unlock_before_not_denied', 'before must be 401/403', evRb)
      if (sess !== 'same' && !(sess === 'none' && ubF.status === 403)) {
        return fail('capability_unlock_credential_mismatch', 'unlock cred mismatch', evRb)
      }
      if (!isOk2xx(uaF) || !isSubstantiveSuccess(uaF)) {
        return fail('capability_unlock_after_not_ok', 'after must be substantive 2xx', evRb)
      }
      const sibAnonOk = allAnon.some(a => {
        const af = graph.exchangesById.get(oracleFactId(a))
        return Boolean(af && isOk2xx(af) && af.operationKey === uaF.operationKey)
      })
      if (!hasPublicAccessVeto(graph, { probeExchangeId: uaK }).ok || sibAnonOk)
        return fail('public_operation_veto', 'sibling public', evRb)
      const mid = findInterveningMutationId(view, graph, input.transcript!, [uB], uA, noMid)
      return mid
        ? fail('intervening_role_mutation', `intervening ${mid}`, evRb, cited(mid))
        : settlePair(chain)
    }
    if (hasExplicitUnlock) {
      if (usedPeerControl) return peerFail()
      if (!input.capabilityUnlockBeforeExchange || !input.capabilityUnlockAfterExchange) {
        return fail('missing_capability_unlock_pair', 'unlock pair required', evRb)
      }
      if (!allowEnumOrUnlock)
        return fail('invalid_capability_unlock_premise', 'unlock premise invalid', evRb)
      const res = checkUnlock(
        input.capabilityUnlockBeforeExchange,
        input.capabilityUnlockAfterExchange,
      )
      if (!('proofs' in res)) return res
      verified = res
    } else {
      const before = input.beforeReadExchange,
        after = input.afterReadExchange
      if (!before || !after)
        return fail('missing_state_readback', 'before/after readback required', evRb)
      if (normStr(before.actorTenant) !== tenant || normStr(after.actorTenant) !== tenant)
        return fail('readback_tenant_mismatch', 'tenant mismatch', evRb)
      const chain = traceReadbackChain(view, graph, before, probe, after)
      if (!chain) return fail('readback_sequence_invalid', 'before < probe < after required', evRb)
      const bKey = oracleFactId(before),
        aKey = oracleFactId(after),
        bFact = graph.exchangesById.get(bKey)!,
        aFact = graph.exchangesById.get(aKey)!
      if (
        allowEnumOrUnlock &&
        (isHttpAuthDenied(bFact.status) || isAuthDenied(bFact)) &&
        isHttp2xx(aFact.status)
      ) {
        if (usedPeerControl) return peerFail()
        const res = checkUnlock(before, after)
        if (!('proofs' in res)) return res
      } else {
        const delEffect =
          delProbe &&
          (slotGone ||
            ((dTwin
              ? twinReadbackBound(bFact, aFact, probeFact, dTwin, principals)
              : deleteReadbackBound(
                  bFact,
                  aFact,
                  probeFact,
                  extractTargetHint(probe, probeFact),
                  isOrgDelete,
                  principals,
                )) &&
              isOk(bFact) &&
              sameReadbackObject(view, bFact, aFact) &&
              // C70-W1A: a non-wire `not_found` credits only on a structured code, never English prose.
              (isNotFoundOutcome(aFact) ||
                (aFact.semanticOutcome === 'not_found' && aFact.semanticOutcomeBasis === 'code') ||
                isGraphqlNullDelete(before, bFact, after, aFact, principals.same))))
        // Twin control proves only target delete custody (never marker / enum-role readbacks).
        if (dTwin && !delEffect)
          return fail(
            'readback_operation_mismatch',
            'twin control needs target delete custody',
            evRb,
          )
        if (dynDel && !delEffect && premiseKind === 'dynamic_sibling_denial') {
          return fail(
            'non_monotonic_sibling_effect_rank',
            'rank-2 delete probe requires durable delete readback',
            evRb,
          )
        }
        const roleField = (input.readbackField ?? 'role').trim()
        if (
          !delEffect &&
          deleteEffectProbe &&
          !input.readbackMarker?.trim() &&
          bFact.transport === 'graphql' &&
          aFact.transport === 'graphql'
        ) {
          return fail('graphql_null_delete_unproven', 'GraphQL null deletion unproven', evRb)
        }
        if (usedPeerControl && !delEffect) return peerFail()
        const isEnumRole =
          !delEffect &&
          input.readbackMarker === undefined &&
          allowEnumOrUnlock &&
          readsAttestedRole(graph.exchanges, tenant, roleField, [bFact, aFact]) &&
          ((premiseKind === 'role_defining_mutation' && eff === 'role_change') ||
            (premiseKind === 'whitebox_guard' &&
              (input.readbackField !== undefined ||
                findFieldValue(bFact.responseJson, roleField) !== undefined ||
                findFieldValue(aFact.responseJson, roleField) !== undefined)))
        if (isEnumRole) {
          // The chain bound one reader; an enum-role delta additionally needs its credential observed.
          if (chain.reader !== 'keyed' && chain.reader !== 'credential_free')
            return fail('readback_persona_mismatch', 'readback persona/cred mismatch', evRb)
          if (!isOk2xx(bFact)) {
            return fail('readback_operation_mismatch', 'beforeRead not ok', evRb)
          }
          if (!isOk2xx(aFact)) {
            return fail('readback_no_state_delta', 'afterRead not ok', evRb)
          }
          if (
            !bFact.isReadOperation &&
            !isBenignFieldOnlyPatch(before, bFact, probeFact, roleField)
          )
            return fail('before_read_patch_not_benign', 'before PATCH not benign', evRb)
          const afterIsPatch = !aFact.isReadOperation
          if (afterIsPatch && !isBenignFieldOnlyPatch(after, aFact, probeFact, roleField))
            return fail('after_read_patch_not_benign', 'after PATCH not benign', evRb)
          const hint = extractTargetHint(probe, probeFact)
          const samePath = samePathAndQuery(bFact, aFact) && sameDecodedQuery(bFact, aFact)
          if (enumReadPairMismatch(view, bFact, aFact))
            return fail('readback_operation_mismatch', 'enum readback target mismatch', evRb)
          const sameOpOrRest =
            bFact.operationKey === aFact.operationKey ||
            (bFact.transport === 'rest' && aFact.transport === 'rest')
          const boundSamePath =
            samePath &&
            sameOpOrRest &&
            Boolean(
              hint &&
              collectSubjectIds(bFact.responseJson).has(hint) &&
              collectSubjectIds(aFact.responseJson).has(hint),
            )
          const beforeOnProbe =
            (samePathAndQuery(bFact, probeFact) && sameDecodedQuery(bFact, probeFact)) ||
            Boolean(hint && pathHasSegment(bFact.pathAndQuery, hint)) ||
            boundSamePath
          const sameSubj =
            !samePath &&
            bFact.isReadOperation &&
            afterIsPatch &&
            samePathAndQuery(probeFact, aFact) &&
            sameDecodedQuery(probeFact, aFact) &&
            beforeOnProbe &&
            [...collectSubjectIds(bFact.responseJson)].some(id =>
              collectSubjectIds(aFact.responseJson).has(id),
            )
          if (!beforeOnProbe || (!samePath && !sameSubj))
            return fail('readback_operation_mismatch', 'enum readback target mismatch', evRb)
          const bHit = extractBoundRole(bFact.responseJson, roleField, hint),
            aHit = extractBoundRole(aFact.responseJson, roleField, hint)
          if (!bHit || !aHit)
            return fail('enum_role_not_observed', 'unambiguous role required', evRb)
          const sharedId =
            bHit.ids.size > 0 && aHit.ids.size > 0 && [...bHit.ids].some(id => aHit.ids.has(id))
          if ((!hint && !sharedId) || (bHit.ids.size > 0 && aHit.ids.size > 0 && !sharedId)) {
            return fail('readback_operation_mismatch', 'role readback subject mismatch', evRb)
          }
          if (!editsObservedFields(before, bFact, [probeFact, aFact]))
            return fail(
              'before_read_patch_not_benign',
              'before PATCH adds an unobserved field',
              evRb,
            )
          if (!editsObservedFields(after, aFact, [probeFact, bFact]))
            return fail('after_read_patch_not_benign', 'after PATCH adds an unobserved field', evRb)
          const bR = normStr(bHit.role),
            aR = normStr(aHit.role)
          // K3: superior-subject demotion to actor role (authoritative `order` enforces reverse-edge & overflow vetoes).
          // WRU-K4c r2: only from the subject's last observed pre-read role (a lattice edge ranking some role's holders
          // over the actor never turns an unattested `before.role` into a demotion).
          const demoted =
            bR !== actorRole &&
            aR === actorRole &&
            over(bR) &&
            order(bR) === 'below' &&
            !enumPriorRoleContradicted(graph, bFact, probeFact, roleField, hint, bR)
          // WRU-K4c: an escalation reads the proven order only: the subject moved from the actor's own role (wire-proved
          // below `requiredRole` by `validatePremise`) to exactly `requiredRole`; a pair no witness orders never escalates.
          const escalated = bR === actorRole && aR === prem.requiredRole && aR !== bR
          if (!demoted && !escalated) {
            return fail(
              'enum_role_not_escalated',
              `role "${bHit.role}" -> "${aHit.role}" not escalated`,
              evRb,
            )
          }
          if (!probeRequestedRole(probeFact, roleField, aHit.role))
            return fail('enum_role_not_submitted', 'probe did not request role', evRb)
          if (serializedState(bFact) === serializedState(aFact))
            return fail('readback_no_state_delta', 'no durable delta', evRb)
        } else if (!delEffect) {
          if (!isOk(bFact) || !sameReadbackObject(view, bFact, aFact)) {
            return fail('readback_operation_mismatch', 'readback object mismatch', evRb)
          }
          const sb = view && sealedRequestBody(view, probeFact)
          const mb =
            bindProbeReadbackMarker(sb, aFact, bFact, input, (f, m) =>
              probeAnswersWrite(probeFact, aFact, f, m),
            ) ?? restCreateSlotMarker(view, graph, input, probeFact)
          if (!mb) return fail('missing_readback_field', 'readbackField required', evRb)
          const { marker, field } = mb
          if (!HOST_MARKER_RE.test(marker))
            return fail('readback_marker_missing_or_weak', 'readbackMarker required', evRb)
          if (!requestContainsLiteral(probeFact, marker))
            return fail('readback_marker_not_submitted', 'probe omitted marker', evRb)
          for (const ef of graph.exchanges) {
            if (ef.exchangeId !== probeKey && hasReflectionInRequest(ef, marker))
              return fail('readback_marker_provenance_tainted', 'tainted marker', evRb)
          }
          if (!isOk(aFact)) return fail('readback_no_state_delta', 'afterRead not ok', evRb)
          const unseen =
            markerReadbackReject(markerReadbackOutcome(bFact, aFact, field, marker)) ??
            proberSessionReject(chain, { before, bFact, after, aFact, probe, probeFact }, mb)
          if (unseen !== null) return fail(unseen.code, unseen.msg, evRb)
          // BH42: the marker binds a role_defining_mutation only inside the premise changedField.
          const cf =
            input.premise?.kind === 'role_defining_mutation' ? input.premise.changedField : ''
          if (
            cf &&
            (!hasFieldWithMarker(aFact.responseJson, cf, marker) ||
              hasFieldWithMarker(bFact.responseJson, cf, marker))
          )
            return fail('readback_field_not_premise_effect', 'marker not in changedField', evRb)
          if (serializedState(bFact) === serializedState(aFact))
            return fail('readback_no_state_delta', 'no durable delta', evRb)
        }
        if (isDynPremise) {
          const dynRb = verifyDynamicReadback(
            input.premise as DynamicRolePremise,
            dynCtx(prem.requiredRole),
            before,
            bFact,
            after,
            aFact,
            delEffect,
          )
          if (!dynRb.ok) return fail(dynRb.code, dynRb.reason, evRb)
        }
        const mutId = findInterveningMutationId(
          view,
          graph,
          input.transcript,
          [before],
          after,
          new Set([bKey, probeKey, aKey]),
        )
        if (mutId)
          return fail('intervening_role_mutation', `intervening ${mutId}`, evRb, cited(mutId))
      }
      const pair = settlePair(chain)
      if (!('proofs' in pair)) return pair
      verified = pair
    }
  } else if (!isSubstantiveSuccess(probeFact) && !probeFact.isMasked) {
    return fail('probe_empty_data', 'probe data not substantive', { ...evBase, anonControlId })
  } else {
    // N3 + R3-05 K5: exact parity, or within the validated premise's own `D_cal` (P0 1accfb5fee7e).
    const privFact = graph.exchangesById.get(oracleFactId(input.privilegedControlExchange!))!
    const dcal = validatedPremiseCalibration(input.premise, input.transcript, graph, probeFact)
    if (
      probeFact.isMasked ||
      !readBflaReadbackParity(privFact, probeFact, graph.exchanges, dcal, principals)
    ) {
      return fail(
        'read_only_response_mismatch',
        'probe differs from privileged control (redaction?)',
        { ...evBase, anonControlId },
      )
    }
  }
  const grant = inWindowGrant(input, view, graph, probeFact, tenant)
  if (grant) return fail('intervening_share_or_grant', grant.msg, evBase, grant.typed)
  return mk(
    true,
    null,
    `Confirmed intra-tenant RBAC/BFLA (${actorRole} < ${prem.requiredRole} in ${tenant}) via ${premiseKind} on ${probeFact.operationKey}`,
    probeFact.transport,
    probeFact.operationKey,
    { ...evBase, readbackVerified: verified !== null, anonControlId },
  )
}
