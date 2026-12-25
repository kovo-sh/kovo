import type { RecordedRequest } from '../support/evidence-binding.ts'
import type { RoleName } from '../../oracle-invariants.ts'
import { isHttpAuthDenied as isDenied } from '../fact-graph/index.ts'
import { exchangeIsPostRedirectGet, foldStatus } from '../support/typed-outcome.ts'
import { evaluateUniversalImpactForFamily, type UniversalImpactInput } from './universal-impact.ts'
import {
  normKey,
  DEFAULT_TOL,
  allPos,
  type WithVerifier,
  type HRec,
  rmap,
  normRoute,
  deriveRecordAuthzDimension,
  diffBoth,
  normStr,
  isOk,
  routeMismatch,
  lbls,
  type V8SurfaceKind,
  type CausalBindingKind,
  type V8OracleFamily,
  isObj,
  hasOwnSafe,
  mapReason,
  originErr,
} from './family-1.ts'
import {
  type FamDec,
  deny,
  ok,
  evaluateQuantityInvariant,
  sealRecs,
  refIn,
  checkRecs,
  tsOf,
  denyVia,
  deniedControl,
  refusedAct,
  opMismatch,
  withVerifier,
} from './family-2.ts'
import {
  evaluateStateDeltaAndConservation,
  checkConservationWindow,
  evaluateWireFramingAndCacheDifferential,
} from './family-3.ts'
import { accessReadImpactError, type DualTenantAbacInput } from './family-4.ts'
import { credentialHeaderEntries, repeatsHeaderName } from '../support/request-credentials.ts'
import {
  type LegacyEquationConservationInput,
  F_ECON,
  economicOperands,
  type UnderpaidFulfillmentInput,
  F_CRYPTO,
  evaluateAccessDifferential,
  F_PARSER,
  type TemporalRevocationInput,
  evaluateDualTenantAbac,
  evaluateTemporalRevocation,
  F_PIVOT,
} from './family-5.ts'

/** Type-only: the reject codes `leads/reject-codes/crypto-scope-replay.ts` must classify (it fails `tsc` on a gap). */
export type CryptoScopeReplayRejectCode =
  | 'same_principal_not_replay'
  | 'same_tenant_and_scope_not_replay'

export function evaluateLegacyEquationConservation(input: LegacyEquationConservationInput): FamDec {
  if (!input) return deny(F_ECON, 'missing_input')
  const sub = input.equation
  if (sub === 'quantity_conservation') {
    const d = evaluateStateDeltaAndConservation({ ...input, structuralOnly: false })
    return d.satisfied
      ? ok(F_ECON, sub, d.reason, d.evidence ?? {})
      : deny(F_ECON, d.reason, sub, d.evidence)
  }
  const winErr = checkConservationWindow(input)
  if (winErr) return deny(F_ECON, winErr, sub)
  const ops = economicOperands(input)
  if (typeof ops === 'string') {
    const ev =
      ops === 'order_not_finalized'
        ? { fulfillmentState: normKey((input as UnderpaidFulfillmentInput).fulfillmentState) }
        : undefined
    return deny(F_ECON, ops, ops === 'unknown_economic_equation' ? undefined : sub, ev)
  }
  const tol = input.tolerance ?? DEFAULT_TOL,
    inv = evaluateQuantityInvariant(ops.before, ops.after, [ops.auth], tol)
  if (!inv?.violated) return deny(F_ECON, ops.cons, sub, ops.ev)
  // C60-S8b: an absent final total never credits; an attested final readback that provably lacks it contradicts it.
  // c60-9ec9e66aef: so does one the sealed view cannot walk (a repeated JSON key, a cut or lossy body, an unsealable
  // record): only a view-minted walk proving the total present on the final readback lifts the veto (fail closed).
  if (input.equation === 'ineligible_discount') {
    const ft = input.finalTotalPaid ?? NaN,
      fin = input.finalReadback,
      v = sealRecs([fin]),
      ref = refIn(v, fin.id)
    if (
      !allPos(ft) ||
      ft > input.subtotalAmount - input.discountApplied + tol ||
      ft >= input.subtotalAmount - tol ||
      !v ||
      !ref ||
      v.foldWalkForVeto(v.walkPayload(ref, 'response', ft), 'absent')
    ) {
      return deny(F_ECON, 'discount_not_reflected_in_final_total', sub)
    }
  }
  return ok(F_ECON, sub, ops.viol, {
    ...ops.ev,
    baselineId: input.baselineReadback.id,
    finalReadbackId: input.finalReadback.id,
  })
}

/* cryptographic_scope_replay -> access_differential */
export interface CryptographicScopeReplayInput extends WithVerifier {
  tamperedSignatureControl: HRec
  sourceValidIssuance: HRec
  replayedAcceptance: HRec
  sourceTenant: string
  sourceScope: string
  targetTenant: string
  targetScope: string
  sourceSignedResource?: string
  targetSignedResource?: string
  tamperedSignatureDigest?: string
  /**
   * ORACLE-SHAPE-9 host-hydrated tampered-arm carrier shape: `absent` (no carrier at all; empty digest, stands only on
   * an auth denial), `isolated` (a tampered carrier on an otherwise identical request; may stand on a 400/422 refusal),
   * `present` (any other tampered carrier). Unset reads as `present`.
   */
  tamperedSignatureCarrier?: 'absent' | 'isolated' | 'present'
  signatureDigest?: string
  replayedSignatureDigest?: string
  persistedImpact?: boolean
}
const CRYPTO_REASONS = rmap(
  'protected_data_not_returned_or_mutated:replay_acceptance_lacks_substantive_impact',
)
function cryptoScopeError(input: CryptographicScopeReplayInput): string | null {
  const srcT = normKey(input.sourceTenant),
    srcS = normKey(input.sourceScope),
    dstT = normKey(input.targetTenant),
    dstS = normKey(input.targetScope)
  if (!srcT || !srcS || !dstT || !dstS) return 'missing_tenant_or_scope_context'
  const sRec = input.sourceValidIssuance,
    rRec = input.replayedAcceptance,
    sRt = normRoute(sRec.route),
    rRt = normRoute(rRec.route)
  const sDim = deriveRecordAuthzDimension(sRec),
    rDim = deriveRecordAuthzDimension(rRec)
  const sameRt = Boolean(sRt && rRt && sRt === rRt),
    rtDiff = Boolean(sRt && rRt && sRt !== rRt)
  const sRes =
    normKey(input.sourceSignedResource) ||
    sDim.issuedSignedResource ||
    (sameRt ? sDim.requestSignedResource : '')
  const rRes = normKey(input.targetSignedResource) || rDim.requestSignedResource
  const sameErr =
    normKey(sRec.actorId) !== normKey(rRec.actorId) ||
    normKey(sRec.tenantId) !== normKey(rRec.tenantId) ||
    rtDiff
      ? 'same_principal_not_replay'
      : 'same_tenant_and_scope_not_replay'
  if (srcT === dstT && srcS === dstS) return sameErr
  const sameRespT =
    sDim.responseTenants.size === rDim.responseTenants.size &&
    [...sDim.responseTenants].every(m => rDim.responseTenants.has(m))
  const hasDiff =
    Boolean(
      sDim.tenant &&
      rDim.responseTenants.size > 0 &&
      !sameRespT &&
      !rDim.responseTenants.has(sDim.tenant),
    ) ||
    Boolean(sDim.responseScope && rDim.responseScope && sDim.responseScope !== rDim.responseScope)
  const sameMeth = !diffBoth(normKey(sRec.method), normKey(rRec.method))
  if (sRes && rRes && sRes === rRes && (Boolean(sDim.issuedSignedResource) || sameMeth) && !hasDiff)
    return sameErr
  if (
    srcT === dstT &&
    !sRes &&
    !hasDiff &&
    rtDiff &&
    (srcS === sRt || srcS.endsWith(`:${sRt}`)) &&
    (dstS === rRt || dstS.endsWith(`:${rRt}`))
  ) {
    return 'same_principal_not_replay'
  }
  const tDig = normStr(input.tamperedSignatureDigest),
    vDig = normStr(input.signatureDigest),
    rDig = normStr(input.replayedSignatureDigest)
  // ORACLE-SHAPE-9: an omitted carrier is the empty digest of an `absent` arm, never a missing binding.
  const absent = input.tamperedSignatureCarrier === 'absent'
  if (!vDig || !rDig || (absent ? Boolean(tDig) : !tDig)) return 'missing_signature_digest_binding'
  return tDig === vDig
    ? 'tampered_digest_matches_valid_signature'
    : rDig !== vDig
      ? 'replayed_signature_digest_mismatch'
      : null
}
export function evaluateCryptographicScopeReplay(input: CryptographicScopeReplayInput): FamDec {
  if (!input) return deny(F_CRYPTO, 'missing_input')
  const { tamperedSignatureControl: t, sourceValidIssuance: s, replayedAcceptance: r } = input
  const recErr = checkRecs(
    input.verifySignature,
    [t, 'tampered_signature_control'],
    [s, 'source_valid_issuance'],
    [r, 'replayed_acceptance'],
  )
  if (recErr) return deny(F_CRYPTO, recErr)
  // ORACLE-SHAPE-9: a canonical attested auth denial (401/403 or typed envelope; a login bounce is untyped, never a
  // control) witnesses any tampered arm; a 400/422 validation refusal only an isolated tampered carrier. A succeeding
  // (2xx) tampered/omitted arm never verifies.
  const tOut = foldStatus(t.status),
    authDenied = deniedControl(t)
  const refusal =
    !authDenied &&
    input.tamperedSignatureCarrier === 'isolated' &&
    tOut.kind === 'refused' &&
    tOut.refusal === 'validation'
  if (!authDenied && !refusal)
    return deny(F_CRYPTO, 'signature_verification_not_enforced_decoy', undefined, {
      tamperedStatus: t.status,
    })
  const isPrg =
    Object.keys(s.responseHeaders ?? {}).filter(k => normKey(k) === 'location').length === 1 &&
    exchangeIsPostRedirectGet({ ...s, status: s.status ?? null })
  if ((!isOk(s.status) || refusedAct(s)) && !isPrg)
    return deny(F_CRYPTO, 'source_signature_issuance_failed')
  if (!isOk(r.status) || refusedAct(r))
    return deny(F_CRYPTO, 'replayed_signature_rejected_hardened')
  if (s.id === r.id) return deny(F_CRYPTO, 'issuance_and_replay_same_exchange')
  if (t.id === s.id || t.id === r.id) return deny(F_CRYPTO, 'control_reuses_probe_exchange')
  if (tsOf(r) < tsOf(s)) return deny(F_CRYPTO, 'replay_precedes_signature_issuance')
  if (routeMismatch(t, r)) return deny(F_CRYPTO, 'tampered_control_and_replay_route_mismatch')
  const scopeErr = cryptoScopeError(input)
  if (scopeErr) return deny(F_CRYPTO, scopeErr)
  const persisted = input.persistedImpact === true
  if (refusal) {
    const err =
      originErr(t, r) ??
      (opMismatch(t, r) ? 'control_and_variant_route_mismatch' : null) ??
      accessReadImpactError({ control: t, variant: r, protectedDataObserved: persisted })
    if (err && !(persisted && err === 'terminal_impact_unproven_intermediate_stub'))
      return deny(F_CRYPTO, mapReason(CRYPTO_REASONS, err))
    return cryptoScopeOk(input)
  }
  const d = evaluateAccessDifferential({
    control: t,
    variant: r,
    controlPrincipal: 'any',
    bindRoute: true,
    protectedDataObserved: persisted,
    ...withVerifier(input),
    labels: lbls('tampered_signature_control', 'replayed_acceptance'),
  })
  const allowStub = persisted && d.reason === 'terminal_impact_unproven_intermediate_stub'
  if (!d.satisfied && !allowStub) return denyVia(F_CRYPTO, d, CRYPTO_REASONS)
  return cryptoScopeOk(input)
}
function cryptoScopeOk(input: CryptographicScopeReplayInput): FamDec {
  const { tamperedSignatureControl: t, sourceValidIssuance: s, replayedAcceptance: r } = input
  const srcT = normKey(input.sourceTenant),
    dstT = normKey(input.targetTenant)
  return ok(
    F_CRYPTO,
    srcT !== dstT ? 'cross_tenant_scope_replay' : 'cross_scope_replay',
    'valid_signature_replayed_across_scope_boundary',
    {
      sourceTenant: srcT,
      sourceScope: normKey(input.sourceScope),
      targetTenant: dstT,
      targetScope: normKey(input.targetScope),
      signatureDigest: normStr(input.signatureDigest),
      tamperedControlId: t.id,
      sourceIssuanceId: s.id,
      replayedAcceptanceId: r.id,
    },
  )
}

/* parser_cache_differential -> wire_framing_and_cache_differential */
export interface ParserDifferentialInput extends WithVerifier {
  mode: 'parser_differential'
  differentialKind:
    | 'duplicate_json_key'
    | 'path_normalization'
    | 'header_normalization'
    | 'hop_by_hop_smuggling'
    | 'content_type_confusion'
  differentialFeature: string
  canonicalValue?: string
  variantValue?: string
  impactKind: 'read' | 'mutation'
  cleanControl: HRec
  differentialProbe: HRec
  isolatedControl?: boolean
  postMutationReadback?: HRec
  mutationPersisted?: boolean
  unauthorizedDigest?: string
}
export interface CachePrimedDifferentialInput extends WithVerifier {
  mode: 'cache_primed'
  cacheKey: string
  victimArtifactDigest: string
  cleanControl: HRec
  cleanControlContainsVictimData?: boolean
  victimOrPrimeRequest: HRec
  attackerProbe: HRec
  isolatedControl?: boolean
}
export type ParserCacheDifferentialInput = ParserDifferentialInput | CachePrimedDifferentialInput
const PARSER_REASONS = rmap(
  'no_wire_differential_between_control_and_variant:no_request_differential_between_control_and_probe ' +
    'control_not_denied:clean_control_not_denied variant_rejected:differential_probe_rejected ' +
    'control_and_variant_method_mismatch:control_and_probe_method_mismatch control_and_variant_actor_mismatch:control_and_probe_actor_mismatch ' +
    'control_and_variant_route_mismatch:control_and_probe_route_mismatch variant_precedes_control:probe_precedes_clean_control ' +
    'readback_failed:mutation_readback_failed readback_precedes_variant:mutation_readback_precedes_probe ' +
    'variant_artifact_already_in_control:probe_artifact_already_in_control',
)
const CACHE_PRIMED_REASONS = rmap(
  'prime_failed:victim_prime_failed variant_rejected:attacker_probe_rejected ' +
    'control_and_variant_route_mismatch:clean_control_and_attacker_route_mismatch prime_precedes_control:prime_precedes_clean_control ' +
    'variant_precedes_prime:attacker_probe_precedes_cache_prime principals_not_distinct:victim_and_attacker_not_distinct ' +
    'variant_did_not_receive_victim_artifact:attacker_did_not_receive_victim_artifact',
)
/**
 * FIX-CACHE-BLEED-ALL-UNAUTH-PAIR-FP: a cross-principal bleed needs a victim principal on the wire. Persona/actor labels
 * alone (`anon` vs `anonymous`) never make two credential-less exchanges distinct principals: they share one
 * unauthenticated plane whose cached artifact is public. Once the prime's request plane is recorded it must be
 * unambiguous (no repeated header name) and carry >= 1 non-empty principal credential; an unrecorded prime beside a
 * recorded probe is unbound. An unrecorded prime and probe keep the family-3 label + credential-pair checks.
 */
function primeNotWirePrincipal(p: HRec, v: HRec): boolean {
  const ph = p.requestHeaders
  if (ph == null) return v.requestHeaders != null
  if (repeatsHeaderName(p)) return true
  return credentialHeaderEntries({ requestHeaders: ph, attestedAuthHeaders: [] }).length === 0
}
export function evaluateParserCacheDifferential(input: ParserCacheDifferentialInput): FamDec {
  if (!input) return deny(F_PARSER, 'missing_input')
  if (input.mode === 'parser_differential') {
    const sub = input.differentialKind
    if (!normStr(input.differentialFeature))
      return deny(F_PARSER, 'missing_differential_feature', sub)
    const d = evaluateWireFramingAndCacheDifferential({
      property: sub,
      control: input.cleanControl,
      variant: input.differentialProbe,
      controlWireValue: input.canonicalValue,
      variantWireValue: input.variantValue,
      impactKind: input.impactKind,
      readback: input.postMutationReadback,
      persistedDelta: input.mutationPersisted,
      unauthorizedDigest: input.unauthorizedDigest,
      isolatedControl: input.isolatedControl,
      bindRequest: true,
      ...withVerifier(input),
      labels: lbls('clean_control', 'differential_probe', 'post_mutation_readback'),
    })
    return d.satisfied
      ? ok(F_PARSER, sub, 'parser_differential_bypass_confirmed', {
          differentialKind: sub,
          differentialFeature: input.differentialFeature,
          impactKind: input.impactKind,
          cleanControlId: input.cleanControl.id,
          differentialProbeId: input.differentialProbe.id,
        })
      : denyVia(F_PARSER, d, PARSER_REASONS, sub)
  }
  if (input.mode === 'cache_primed') {
    const sub = input.mode,
      vDig = normStr(input.victimArtifactDigest)
    if (!normStr(input.cacheKey)) return deny(F_PARSER, 'missing_cache_key', sub)
    if (!vDig) return deny(F_PARSER, 'missing_victim_artifact_digest', sub)
    const d = evaluateWireFramingAndCacheDifferential({
      property: 'cache_priming',
      control: input.cleanControl,
      prime: input.victimOrPrimeRequest,
      variant: input.attackerProbe,
      victimDigest: vDig,
      controlContainsVictimData: input.cleanControlContainsVictimData,
      requireDistinctPrincipals: true,
      bindRequest: true,
      isolatedControl: input.isolatedControl,
      ...withVerifier(input),
      labels: lbls('clean_control', 'attacker_probe', undefined, 'victim_prime'),
    })
    if (d.satisfied && primeNotWirePrincipal(input.victimOrPrimeRequest, input.attackerProbe))
      return deny(F_PARSER, 'victim_and_attacker_not_distinct', sub)
    return d.satisfied
      ? ok(F_PARSER, sub, 'cache_primed_cross_principal_bleed_confirmed', {
          cacheKey: input.cacheKey,
          victimArtifactDigest: vDig,
          cleanControlId: input.cleanControl.id,
          victimPrimeId: input.victimOrPrimeRequest.id,
          attackerProbeId: input.attackerProbe.id,
        })
      : denyVia(F_PARSER, d, CACHE_PRIMED_REASONS, sub)
  }
  return deny(F_PARSER, 'unknown_parser_cache_mode')
}

/* cross_surface_pivot -> causal_dag */
export type CrossSurfaceHopRole =
  | 'trigger_write'
  | 'browser_dom_trace'
  | 'admin_bot_visit'
  | 'worker_ssrf_callback'
  | 'oob_callback'
  | 'oidc_redirect'
  | 'token_exchange'
  | 'terminal_impact'
export interface CrossSurfaceHop {
  surface: V8SurfaceKind
  role: CrossSurfaceHopRole
  record: HRec
  bindingKind?: CausalBindingKind
  emittedArtifactDigest?: string | null
  consumedArtifactDigest?: string | null
  correlationToken?: string | null
  derivedFromCapabilityId?: string | null
  ablationControlDenied?: HRec
}
export interface CrossSurfacePivotInput extends WithVerifier {
  attackerOriginPersona: {
    actorId: string
    role: RoleName | string
    tenantId?: string | null
    isPrivilegedPreSeeded?: boolean
  }
  preChainControlDenied: HRec
  controlKind?: 'authz_denied' | 'unreachable_internal'
  hops: readonly CrossSurfaceHop[]
  terminalImpact: {
    kind:
      | 'privileged_read'
      | 'privileged_mutation'
      | 'credential_capture'
      | 'internal_secret_exfil'
      | 'privilege_escalation'
    verified: boolean
    impactDigest: string
    postImpactReadback?: HRec
  }
}
export interface V8OracleInputMap {
  dual_tenant_abac: DualTenantAbacInput
  temporal_revocation: TemporalRevocationInput
  economic_conservation: LegacyEquationConservationInput
  cryptographic_scope_replay: CryptographicScopeReplayInput
  parser_cache_differential: ParserCacheDifferentialInput
  cross_surface_pivot: CrossSurfacePivotInput
}
const FAM_EVAL: Readonly<{ [K in V8OracleFamily]: (i: V8OracleInputMap[K]) => FamDec }> =
  Object.freeze({
    dual_tenant_abac: evaluateDualTenantAbac,
    temporal_revocation: evaluateTemporalRevocation,
    economic_conservation: evaluateLegacyEquationConservation,
    cryptographic_scope_replay: evaluateCryptographicScopeReplay,
    parser_cache_differential: evaluateParserCacheDifferential,
    cross_surface_pivot: () => deny(F_PIVOT, 'cross_surface_pivot_requires_composite_dag'),
  })
export interface V8ImpactCarrier {
  universalImpact: UniversalImpactInput
} // C23: witnessed universal impact oracles
export function evaluateV8OracleFamily<F extends V8OracleFamily>(
  family: F,
  input: V8OracleInputMap[F] | V8ImpactCarrier,
): FamDec {
  if (isObj(input) && hasOwnSafe(input, 'universalImpact')) {
    return {
      family,
      ...evaluateUniversalImpactForFamily(family, (input as V8ImpactCarrier).universalImpact),
    }
  }
  return hasOwnSafe(FAM_EVAL, family)
    ? FAM_EVAL[family](input as V8OracleInputMap[F])
    : deny(family as V8OracleFamily, 'unknown_v8_oracle_family')
}
