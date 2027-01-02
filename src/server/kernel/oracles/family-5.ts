import type { RecordedRequest } from '../support/evidence-binding.ts'
import { ROLE_RANK, normalizeRole, type RoleName } from '../../oracle-invariants.ts'
import { isHttpAuthDenied as isDenied } from '../fact-graph/index.ts'
import { typedOutcomeIsForbidden } from '../fact-graph/predicates.ts'
import { sameRecordOperation } from '../support/observed-operation.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { sameImpactTarget, type BindingStep } from '../invariants/impact-step-binding.ts'
import { batchControlBinds } from '../support/batch-control-binding.ts'
import { credentialHeaderEntries, repeatsHeaderName } from '../support/request-credentials.ts'
import {
  balanceSnapshotSums,
  credHeaderPairs,
  sameBaselineCred,
} from '../support/v8-family-evidence.ts'
import { observedShortfall, type BaselineSettlement } from '../support/observed-baseline.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { observedFiniteNonNeg } from '../support/typed-baseline.ts'
import {
  clockArmOf,
  legacyClockBefore,
  strictlyBeforeByHostOrder,
  type ClockArm,
} from '../support/host-order.ts'
import {
  isOk,
  isReadVerb,
  originErr,
  normKey,
  ownStr,
  routeMismatch,
  type V8OracleFamily,
  type StrMap,
  rmap,
  mapReason,
  normStr,
  lbls,
  diffBoth,
  ownEntries,
  type WithVerifier,
  type V8SurfaceKind,
  type HRec,
  normRoute,
  isRedirect,
  allPos,
  round6,
  FINALIZED_STATES,
  DEFAULT_TOL,
} from './family-1.ts'
import {
  type PrimDec,
  pDeny,
  P_ACCESS,
  checkRecs,
  deniedControl,
  refusedAct,
  unauthenticatedControl,
  opMismatch,
  tsOf,
  checkRecord,
  rbReuseOrOriginErr,
  stubRec,
  pOk,
  type FamDec,
  deny,
  ok,
  denyVia,
  sealRecs,
  refIn,
  strictlyIn,
  withVerifier,
} from './family-2.ts'
import { evaluateWireFramingAndCacheDifferential, sameRequest } from './family-3.ts'
import {
  type AccessDifferentialInput,
  checkPrincipalScope,
  accessReadImpactError,
  type DualTenantActor,
  type DualTenantCrossOrgTransferInput,
  resolveTenantRole,
  type DualTenantCacheBleedInput,
  hasTenantRoleAtLeast,
  type DualTenantBatchPartialAuthzInput,
  type DualTenantAbacInput,
} from './family-4.ts'

/** Type-only: the reject codes `leads/reject-codes/temporal-revocation.ts` must classify (it fails `tsc` on a gap). */
export type TemporalRevocationRejectCode =
  | 'revocation_event_not_confirmed'
  | 'revocation_event_not_mutating'

export function evaluateAccessDifferential(input: AccessDifferentialInput): PrimDec {
  if (!input) return pDeny(P_ACCESS, 'missing_input')
  const lc = input.labels?.control ?? 'control',
    lv = input.labels?.variant ?? 'variant',
    lr = input.labels?.readback ?? 'readback'
  const no = (r: string) => pDeny(P_ACCESS, r)
  if (input.scope) {
    const err = checkPrincipalScope(input.scope)
    if (err) return no(err)
  }
  const recErr = checkRecs(
    input.verifySignature,
    [input.control, lc],
    [input.variant, lv],
    [input.readback, lr, Boolean(input.requireReadback)],
  )
  if (recErr) return no(recErr)
  const { control: c, variant: v, readback: rb } = input
  if (!deniedControl(c)) return no('control_not_denied')
  if (!isOk(v.status) || (input.requireMutatingVariant && isReadVerb(v.method)))
    return no('variant_rejected')
  if (c.id === v.id) return no('control_reuses_variant_exchange')
  const oErr = originErr(c, v)
  if (oErr) return no(oErr)
  if (input.requireReadback && (!isOk(rb!.status) || rb!.id === v.id))
    return no('readback_not_accepted')
  const pAct = normKey(input.principalActorId ?? input.scope?.actor.actorId),
    cAct = normKey(ownStr(input.issuers, c.id) ?? c.actorId),
    vAct = normKey(ownStr(input.issuers, v.id) ?? v.actorId)
  if (pAct && ((vAct && vAct !== pAct) || (cAct && cAct !== pAct)))
    return no('actor_record_mismatch')
  const ref = pAct || vAct
  if (
    (input.controlPrincipal ?? 'same_actor') === 'same_actor' &&
    unauthenticatedControl(c) &&
    (!cAct || !ref || cAct !== ref)
  )
    return no('unauthenticated_baseline_control')
  if (input.bindRoute && (routeMismatch(c, v) || opMismatch(c, v)))
    return no('control_and_variant_route_mismatch')
  if (input.requireChronology && !input.isolatedControl && tsOf(v) < tsOf(c))
    return no('variant_precedes_control')
  let mut = false
  if (rb) {
    if (!input.requireReadback) {
      const err = checkRecord(rb, lr, input.verifySignature)
      if (err) return no(err)
    }
    const rbErr = rbReuseOrOriginErr(
      rb,
      c,
      v,
      input.requireReadback ? 'readback_not_accepted' : 'readback_reuses_probe_exchange',
    )
    if (rbErr) return no(rbErr)
    if (stubRec(rb)) return no('terminal_impact_unproven_intermediate_stub')
    if (input.requireReadback && tsOf(rb) < tsOf(v)) return no('non_monotonic_readback_timestamp')
    mut = isOk(rb.status) && tsOf(rb) >= tsOf(v) && input.persistedDelta === true
  }
  if (input.requireReadback && !mut) return no('mutation_not_persisted')
  const readErr = mut ? null : accessReadImpactError(input)
  if (readErr) return no(readErr)
  const mode = mut ? 'mutation' : 'read'
  return pOk(P_ACCESS, mode, 'access_boundary_crossed', {
    controlId: c.id,
    variantId: v.id,
    ...(rb ? { readbackId: rb.id } : {}),
    impactMode: mode,
  })
}

const F_DUAL: V8OracleFamily = 'dual_tenant_abac',
  F_TEMP: V8OracleFamily = 'temporal_revocation'
export const F_ECON: V8OracleFamily = 'economic_conservation',
  F_CRYPTO: V8OracleFamily = 'cryptographic_scope_replay'
export const F_PARSER: V8OracleFamily = 'parser_cache_differential',
  F_PIVOT: V8OracleFamily = 'cross_surface_pivot'
const SCOPE_CODES = ['same_tenant_not_cross_tenant', 'principal_lacks_in_scope_role'].concat(
  'principal_authorized_out_of_scope control_not_denied variant_rejected'.split(' '),
)
/** `keys`: the five reasons for `SCOPE_CODES`, in order; `extra`: further `code:reason` pairs. */
const scopeReasons = (keys: string, extra: string): StrMap =>
  rmap(`${SCOPE_CODES.map((c, i) => `${c}:${keys.split(' ')[i]}`).join(' ')} ${extra}`)
const CROSS_ORG_REASONS = scopeReasons(
  'same_tenant_transfer_not_cross_org actor_lacks_dest_tenant_privilege actor_authorized_in_source_tenant ' +
    'source_control_not_denied transfer_not_accepted',
  'mutation_not_persisted:transfer_not_persisted_to_dest_tenant',
)
const BATCH_REASONS = scopeReasons(
  'same_tenant_batch_not_cross_tenant actor_lacks_own_tenant_role actor_authorized_in_foreign_tenant ' +
    'single_foreign_control_not_denied batch_request_denied_or_failed',
  'protected_data_not_returned_or_mutated:foreign_record_not_returned_or_mutated',
)
const CACHE_BLEED_REASONS = scopeReasons(
  'same_tenant_not_cache_bleed actor_lacks_prime_tenant_privilege actor_authorized_in_target_tenant ' +
    'baseline_control_not_denied bled_access_denied_or_failed',
  'prime_failed:prime_action_failed control_and_variant_route_mismatch:baseline_control_and_bled_route_mismatch ' +
    'prime_precedes_control:non_monotonic_prime_timestamp variant_precedes_prime:non_monotonic_bled_timestamp ' +
    'variant_own_tenant_only:bled_access_own_tenant_only variant_missing_victim_tenant_marker:bled_access_missing_target_tenant_marker ' +
    'variant_missing_substantive_data:bled_access_missing_substantive_data',
)
const NOT_DUAL_TENANT_ERR =
  'actor_not_dual_tenant: dual_org_cache_bleed requires a multi-tenant actor with elevated role in primeTenant; ' +
  'for single-tenant cache bleed use parser_cache_differential or omit oracleFamily'
const dualScopeDeny = (
  actor: DualTenantActor,
  inS: string,
  outS: string,
  inR: RoleName,
  outR: RoleName,
  reasons: StrMap,
  sub: string,
): FamDec | null => {
  const err = checkPrincipalScope({
    actor,
    inScopeTenant: inS,
    outOfScopeTenant: outS,
    requiredInScopeRole: inR,
    requiredOutOfScopeRole: outR,
  })
  return err ? deny(F_DUAL, mapReason(reasons, err), sub) : null
}
/**
 * c60-0babba3aa5: the sealed request of `r` as the impact-step binder reads it (`null`: lossy or unrecorded body).
 * An absent request envelope is the wire's empty body, as `custody-view` reads it.
 */
function sealedStep(v: EvidenceView, r: HRec): BindingStep | null {
  const ref = refIn(v, r.id),
    t = ref ? v.rawBodyText(ref, 'request') : null
  if (t === null || ('kind' in t && t.suffix !== 'envelope_absent')) return null
  const { method = '', route, pathAndQuery, status = null, requestHeaders = null } = r
  return {
    method,
    ...(route === undefined ? {} : { route }),
    ...(pathAndQuery === undefined ? {} : { pathAndQuery }),
    status,
    actor: { handle: null },
    requestHeaders,
    requestBody: 'kind' in t ? '' : v.read(t),
  }
}
/**
 * c60-0babba3aa5: the source-tenant denied control refuses the transfer's own object ({@link sameImpactTarget}: same
 * method, exact target, decoded operation and canonical arguments, REST body included). A refusal of a sibling entity
 * behind the same route (another body / path id) is no source-tenant denial of this transfer. Unread bodies fail closed.
 */
function controlOffTransferObject(c: HRec, x: HRec): boolean {
  const v = sealRecs([c, x]),
    [sc, sx] = v ? [sealedStep(v, c), sealedStep(v, x)] : [null, null]
  return sc === null || sx === null || !sameImpactTarget(sc, sx)
}
const controlPrecedesTransfer = (c: HRec, x: HRec): boolean =>
  strictlyIn(sealRecs([c, x], true), x, c, null) && spanPrecedes(c, x)
function evaluateCrossOrgTransfer(input: DualTenantCrossOrgTransferInput): FamDec {
  const sub = input.mode,
    src = normKey(input.sourceTenantId),
    dst = normKey(input.destTenantId)
  if (!src || !dst) return deny(F_DUAL, 'missing_tenant_scope', sub)
  if (src === dst) return deny(F_DUAL, 'same_tenant_transfer_not_cross_org', sub)
  if (!normStr(input.entityId)) return deny(F_DUAL, 'missing_entity_id', sub)
  const [dR, sR] = [input.requiredDestRole ?? 'admin', input.requiredSourceRole ?? 'admin']
  const sDeny = dualScopeDeny(input.actor, dst, src, dR, sR, CROSS_ORG_REASONS, sub)
  if (sDeny) return sDeny
  const d = evaluateAccessDifferential({
    control: input.sourceControlDenied!,
    variant: input.transferRecord,
    readback: input.postTransferReadback,
    requireReadback: true,
    requireMutatingVariant: true,
    persistedDelta:
      normKey(input.observedOwnerTenantId) === dst && normKey(input.baselineOwnerTenantId) === src,
    principalActorId: input.actor.actorId,
    bindRoute: true,
    requireChronology: true,
    ...withVerifier(input),
    labels: lbls('source_control', 'transfer', 'post_transfer_readback'),
  })
  if (d.satisfied && controlOffTransferObject(input.sourceControlDenied!, input.transferRecord))
    return deny(F_DUAL, 'control_and_variant_route_mismatch', sub)
  // c60-a6642de9bb: a source 403 at or after the transfer (tie, straddle) may only reflect the moved object.
  if (d.satisfied && !controlPrecedesTransfer(input.sourceControlDenied!, input.transferRecord))
    return deny(F_DUAL, 'variant_precedes_control', sub)
  return d.satisfied
    ? ok(F_DUAL, sub, 'cross_org_transfer_without_source_tenant_authorization', {
        actorId: input.actor.actorId,
        sourceTenantId: src,
        destTenantId: dst,
        entityId: input.entityId,
        sourceRole: resolveTenantRole(input.actor, src),
        destRole: resolveTenantRole(input.actor, dst),
        transferId: input.transferRecord.id,
        readbackId: input.postTransferReadback.id,
      })
    : denyVia(F_DUAL, d, CROSS_ORG_REASONS, sub)
}
/**
 * C60-S8b principal binding: a denied control or bled read recorded for another actor, or a bled read whose wire
 * credentials contradict the denied control's (`view.bind` principal), is another principal's access, never this bleed.
 * QA-a306-family5: `view.bind` reads an anonymous arm or a repeated-header arm as missing, never contradicted, so a
 * recorded credential-less 403 beside a credentialed bled read (or the reverse), a malformed/repeated header plane, or
 * differing wire credentials across the full kernel credential vocabulary (`CREDENTIAL_HEADERS` + `KERNEL_CRED_FLOOR`)
 * is never this actor's bleed. The prime may run on the account's other-tenant session; an unrecorded plane never vetoes
 * when neither arm recorded headers.
 * QA-A306F7B55: with credentials on both arms the sealed `principal` bind must also hold (any miss is unbound); the
 * recorded actor ids agree with each other (a blank beside a recorded id is unbound) and with the actor.
 */
/** Wire credential headers only: a prime-minted capability handle the pre-prime control cannot carry is no principal. */
type CredPlane =
  | { readonly kind: 'unrecorded' }
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'credentialed'; readonly pairs: readonly string[] }
  | { readonly kind: 'malformed' }
function credPlane(r: HRec): CredPlane {
  if (r.requestHeaders == null) return { kind: 'unrecorded' }
  const base = credHeaderPairs(r)
  if (base === null || repeatsHeaderName(r)) return { kind: 'malformed' }
  const pairs = [...base],
    seen = new Set(base.map(p => p.slice(0, p.indexOf(':'))))
  for (const [k, v] of credentialHeaderEntries({
    requestHeaders: r.requestHeaders,
    attestedAuthHeaders: [],
  })) {
    const lk = k.trim().toLowerCase()
    if (lk === 'cookie' || seen.has(lk)) continue
    const checked = credHeaderPairs({ requestHeaders: { 'x-api-key': v } })
    if (checked === null) return { kind: 'malformed' }
    if (checked.length) pairs.push(`${lk}:${v.trim()}`)
  }
  return pairs.length ? { kind: 'credentialed', pairs: pairs.sort() } : { kind: 'anonymous' }
}
function cacheBleedPrincipalUnbound(i: DualTenantCacheBleedInput): boolean {
  const { baselineDeniedControl: c, bledAccess: b } = i,
    v = sealRecs([c, b]),
    [rc, rb] = [refIn(v, c.id), refIn(v, b.id)],
    bound =
      v && rc && rb && c.id !== b.id ? v.bind(rb, rc, ['principal'], { baseline: null }) : null
  if (bound !== null && 'fact' in bound && bound.fact.kind === 'contradicted') return true
  const pc = credPlane(c),
    pb = credPlane(b)
  if (pc.kind === 'malformed' || pb.kind === 'malformed' || pc.kind !== pb.kind) return true
  if (
    pc.kind === 'credentialed' &&
    pb.kind === 'credentialed' &&
    (bound === null ||
      'fact' in bound ||
      pc.pairs.length !== pb.pairs.length ||
      pc.pairs.some((p, k) => p !== pb.pairs[k]))
  )
    return true
  const [cAct, bAct] = [normKey(c.actorId), normKey(b.actorId)]
  return cAct !== bAct || diffBoth(cAct, normKey(i.actor.actorId))
}
function evaluateDualCacheBleed(input: DualTenantCacheBleedInput): FamDec {
  const sub = input.mode,
    prime = normKey(input.primeTenantId),
    target = normKey(input.targetTenantId),
    req = input.requiredRole ?? 'admin'
  if (!prime || !target) {
    const re = ownEntries(input.actor.rolesByTenant)
      .map(([t, r]) => [normKey(t), normalizeRole((r as string | undefined) ?? undefined)] as const)
      .filter(([t, r]) => Boolean(t && r))
    const hi = prime
      ? hasTenantRoleAtLeast(input.actor, prime, req)
      : re.some(([, r]) => r !== null && ROLE_RANK[r] >= ROLE_RANK[req])
    const lo = re.some(([, r]) => r !== null && ROLE_RANK[r] < ROLE_RANK[req])
    return deny(
      F_DUAL,
      new Set(re.map(([t]) => t)).size < 2 || !hi || !lo
        ? NOT_DUAL_TENANT_ERR
        : 'missing_tenant_scope',
      sub,
    )
  }
  const sDeny = dualScopeDeny(input.actor, prime, target, req, req, CACHE_BLEED_REASONS, sub)
  if (sDeny) return sDeny
  const d = evaluateWireFramingAndCacheDifferential({
    property: 'cache_priming',
    control: input.baselineDeniedControl,
    prime: input.primeAction,
    variant: input.bledAccess,
    victimTenant: target,
    primeTenant: prime,
    observedTenant: input.observedTenantId,
    targetRecordId: input.targetRecordId,
    isolatedControl: input.isolatedControl,
    principalActorId: input.actor.actorId,
    ...withVerifier(input),
    labels: lbls('baseline_control', 'bled_access', undefined, 'prime_action'),
  })
  if (d.satisfied && cacheBleedPrincipalUnbound(input))
    return deny(F_DUAL, 'actor_record_mismatch', sub)
  return d.satisfied
    ? ok(F_DUAL, sub, 'dual_org_permission_cache_bleed_confirmed', {
        actorId: input.actor.actorId,
        primeTenantId: prime,
        targetTenantId: target,
        baselineControlId: input.baselineDeniedControl.id,
        primeActionId: input.primeAction.id,
        bledAccessId: input.bledAccess.id,
      })
    : denyVia(F_DUAL, d, CACHE_BLEED_REASONS, sub)
}
function evaluateBatchPartialAuthz(input: DualTenantBatchPartialAuthzInput): FamDec {
  const sub = input.mode,
    ownT = normKey(input.ownTenantId),
    foreignT = normKey(input.foreignTenantId),
    req = input.requiredRole ?? 'member'
  const sDeny = dualScopeDeny(input.actor, ownT, foreignT, req, req, BATCH_REASONS, sub)
  if (sDeny) return sDeny
  const ownId = normStr(input.ownRecordId),
    foreignId = normStr(input.foreignRecordId),
    reqSet = new Set((input.requestedIds ?? []).map(normStr))
  if (!ownId || !foreignId || ownId === foreignId)
    return deny(F_DUAL, 'invalid_batch_record_pair', sub)
  if (!reqSet.has(ownId) || !reqSet.has(foreignId))
    return deny(F_DUAL, 'batch_missing_own_and_foreign_ids', sub)
  // BH46: the batch is issued by the judged principal itself; a blank or other actor never stands in.
  const iss = input.capabilityIssuers
  if (
    normKey(ownStr(iss, input.batchRequest?.id) ?? input.batchRequest?.actorId) !==
    normKey(input.actor.actorId)
  )
    return deny(F_DUAL, 'actor_record_mismatch', sub)
  const access: AccessDifferentialInput = {
    control: input.singleForeignControlDenied,
    variant: input.batchRequest,
    ...(input.postMutationReadback === undefined ? {} : { readback: input.postMutationReadback }),
    persistedDelta: input.foreignMutationPersisted === true,
    protectedRecordId: foreignId,
    protectedRecordReturned: new Set((input.returnedForeignIds ?? []).map(normStr)).has(foreignId),
    protectedDataObserved: input.foreignDataObserved === true,
    principalActorId: input.actor.actorId,
    ...(iss === undefined ? {} : { issuers: iss }),
    ...withVerifier(input),
    labels: lbls('single_foreign_control', 'batch_request', 'post_mutation_readback'),
  }
  // c60-6278ec4627: the denied control is this very batch request, narrowed at most to the foreign id. The bound pass
  // runs last, so a stubbed or masked foreign record keeps its own reject reason.
  const unbound = evaluateAccessDifferential(access),
    d = unbound.satisfied ? evaluateAccessDifferential({ ...access, bindRoute: true }) : unbound
  const [c, b] = [input.singleForeignControlDenied, input.batchRequest],
    v = d.satisfied ? sealRecs([c, b]) : null,
    [sc, sb] = v ? [sealedStep(v, c), sealedStep(v, b)] : [null, null],
    ids = { own: ownId, foreign: foreignId, requested: reqSet },
    ctl = sc && { ...sc, responseHeaders: c.responseHeaders ?? null },
    key = input.controlIdempotencyKey
  if (
    d.satisfied &&
    !(ctl && sb && batchControlBinds(ctl, sb, ids, new Set([ownT, foreignT]), key))
  )
    return deny(F_DUAL, 'control_and_variant_route_mismatch', sub)
  return d.satisfied
    ? ok(F_DUAL, sub, 'batch_partial_authorization_bypass_confirmed', {
        actorId: input.actor.actorId,
        ownTenantId: ownT,
        foreignTenantId: foreignT,
        foreignRecordId: foreignId,
        impactMode: d.subRule === 'mutation' ? 'mutation' : 'read',
        controlId: input.singleForeignControlDenied.id,
        batchRequestId: input.batchRequest.id,
      })
    : denyVia(F_DUAL, d, BATCH_REASONS, sub)
}
export function evaluateDualTenantAbac(input: DualTenantAbacInput): FamDec {
  if (!input?.actor || !normStr(input.actor.actorId)) return deny(F_DUAL, 'missing_actor_identity')
  if (input.mode === 'cross_org_transfer') return evaluateCrossOrgTransfer(input)
  if (input.mode === 'dual_org_cache_bleed') return evaluateDualCacheBleed(input)
  return input.mode === 'batch_partial_authz'
    ? evaluateBatchPartialAuthz(input)
    : deny(F_DUAL, 'unknown_dual_tenant_mode')
}

/* temporal_revocation -> access_differential */
export interface TemporalRevocationInput extends WithVerifier {
  credentialKind: 'token' | 'session' | 'role' | 'invite' | 'pat' | 'async_job' | 'webhook_callback'
  credentialHandle?: string | null
  actorId?: string | null
  primarySurface: V8SurfaceKind
  secondarySurface: V8SurfaceKind
  preRevocationBaseline?: HRec
  revocationEvent: HRec
  primaryDeniedCheck: HRec
  secondarySuccess: HRec
  elevatedRoleGranted?: boolean
}
const TEMPORAL_REASONS = rmap(
  'variant_precedes_control:secondary_access_precedes_verified_revocation ' +
    'terminal_impact_unproven_intermediate_stub:secondary_success_lacks_substantive_impact ' +
    'protected_data_not_returned_or_mutated:secondary_success_lacks_substantive_impact',
)
const TEMPORAL_DYN_SEG_RE =
  /^(?:\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|(?=[a-z0-9]*\d)(?=[a-z0-9]*[a-z])[a-z0-9]{8,}|[a-z]+[-_][\w-]*\d[\w-]*)$/i
const TEMPORAL_VER_SEG_RE = /^(?:v\d+|api|oauth\d*|http\d*|sha\d+|aes\d+)$/i
function temporalRouteParts(rt: string): { tpl: string; dyn: string[] } {
  if (!rt) return { tpl: '', dyn: [] }
  const dyn: string[] = []
  return {
    tpl: rt
      .split('/')
      .map(s =>
        s && TEMPORAL_DYN_SEG_RE.test(s) && !TEMPORAL_VER_SEG_RE.test(s) ? (dyn.push(s), ':id') : s,
      )
      .join('/'),
    dyn,
  }
}
// Host order over hydrated spans (as `checkConservationWindow`): a spanned pair orders only by `x.done < y.sent`, so a
// request sent while the other was still in flight straddles it; a malformed or mixed spanned/untimed pair fails
// closed. A wholly untimed pair adds nothing here: its order is the sealed `timestampMs` rank (`strictlyIn`).
const spanArm = (r: HRec): ClockArm => clockArmOf({ ...r, exchangeId: r.id, step: { method: '' } })
const spanPrecedes = (x: HRec, y: HRec): boolean => {
  const a = spanArm(x),
    b = spanArm(y)
  if (a.span === 'unstamped' && b.span === 'unstamped') return true
  return strictlyBeforeByHostOrder(a, b, legacyClockBefore)
}
const recRt = (r: HRec): string => normRoute(r.route ?? r.pathAndQuery)
// Structural revocation proof: a 2xx baseline (checked upstream) by the same actor/handle on the denied request.
const sameRecKey = (a: HRec, b: HRec, k: 'actorId' | 'capabilityHandle'): boolean =>
  Boolean(normStr(a[k])) && normStr(a[k]) === normStr(b[k])
const isRevocationProven = (b: HRec | undefined, prim: HRec): boolean =>
  Boolean(b && (sameRecKey(b, prim, 'actorId') || sameRecKey(b, prim, 'capabilityHandle'))) &&
  sameRequest(b!, prim) &&
  recRt(b!) === (recRt(prim) || null) // and the same non-empty raw route (no alias sibling)
function isStaleGenSplit(
  input: TemporalRevocationInput,
  actor: string,
  handle: string,
  revKey: string,
  pRt: string,
  sRt: string,
): boolean {
  const { primaryDeniedCheck: prim, secondarySuccess: sec, preRevocationBaseline: base } = input
  if (!actor || !base || !pRt || pRt !== sRt) return false
  const sameOp = normKey(prim.method) === normKey(sec.method) && sameRecordOperation(prim, sec)
  if (!sameOp) return false // BH87: the denied operation is the accepted one
  const pCred = credHeaderPairs(prim),
    sCred = credHeaderPairs(sec),
    bCred = credHeaderPairs(base)
  if (!pCred || !sCred || !bCred) return false
  const pHdr = pCred.join('|'),
    sHdr = sCred.join('|'),
    pCap = normStr(prim.capabilityHandle),
    sCap = normStr(sec.capabilityHandle)
  const pGen = pCap || pHdr,
    sGen = sCap || sHdr,
    bGen = normStr(base.capabilityHandle) || bCred.join('|')
  const [pT, sT, bT] = [prim, sec, base].map(r => normKey(r.tenantId))
  if (pT !== sT || (bT && sT && bT !== sT) || !pGen || !sGen || pGen === sGen) return false
  if (bGen !== sGen || (handle && handle !== sCap)) return false
  if ((pHdr && sHdr && pHdr === sHdr) || pCred.some(pair => sCred.includes(pair))) return false
  return (
    [prim, sec, base].every(r => normStr(r.actorId) === actor) &&
    Boolean(revKey) &&
    (revKey === actor ||
      revKey === sCap ||
      (revKey === normStr(prim.entityId) && revKey === normStr(sec.entityId)))
  )
}
/**
 * c60-e01171f34c: a 401 primary shows the credential stopped authenticating; a 403 shows only that it lost that one
 * permission. After a partial update (PATCH / PUT, or an unrecorded / unknown method, which proves no extent) it may still
 * hold the secondary's permission, so the secondary must be the denied access on another surface: the same operation, or a
 * read at or below the denied read's own path. DELETE ends the grant; POST names no extent and stays as before.
 */
function revocationReachesSecondary(i: TemporalRevocationInput, pRt: string, sRt: string): boolean {
  const { primaryDeniedCheck: prim, secondarySuccess: sec } = i
  const revMethod = normStr(i.revocationEvent.method).toUpperCase()
  if (!typedOutcomeIsForbidden(foldStatus(prim.status))) return true // `isDenied` upstream: a 401
  if (revMethod === 'DELETE' || revMethod === 'POST') return true
  if (i.primarySurface === i.secondarySurface || !pRt) return false
  // `recRt` folds letter case, which a case-insensitive router ignores and the operation key keeps (R3-05 review).
  if (sRt !== pRt && !(isReadVerb(prim.method) && sRt.startsWith(`${pRt}/`))) return false
  // The served request, readdressed to the denied path, is the denied operation: only the path spelling or depth differs.
  const readdressed = { ...sec, route: prim.route, pathAndQuery: prim.pathAndQuery }
  return sameRecordOperation(prim, readdressed)
}
export function evaluateTemporalRevocation(input: TemporalRevocationInput): FamDec {
  if (!input) return deny(F_TEMP, 'missing_input')
  const { credentialKind: sub, revocationEvent: rev, primaryDeniedCheck: prim } = input
  const { secondarySuccess: sec, preRevocationBaseline: base } = input
  const recErr = checkRecs(
    input.verifySignature,
    [rev, 'revocation_event'],
    [prim, 'primary_denied_check'],
    [sec, 'secondary_success'],
    [base, 'pre_revocation_baseline', Boolean(base)],
  )
  if (recErr) return deny(F_TEMP, recErr, sub)
  const ids = [rev.id, prim.id, sec.id, ...(base ? [base.id] : [])],
    reused = new Set(ids).size < ids.length
  // C60-S8b: baseline < revocation < primary / secondary strictly in host order (a tie or straddle never orders); an
  // unkeyed revocation (no entityId) binds to the primary only through this window.
  const v = sealRecs([base, rev, prim, sec], true)
  if (base) {
    if (!isOk(base.status)) return deny(F_TEMP, 'baseline_not_active', sub)
    if (!reused && (!strictlyIn(v, base, null, rev) || !spanPrecedes(base, rev)))
      return deny(F_TEMP, 'non_monotonic_revocation_timestamp', sub)
  }
  const acked = (isOk(rev.status) || isRedirect(rev.status)) && !refusedAct(rev)
  if (!acked) return deny(F_TEMP, 'revocation_event_not_confirmed', sub)
  if (reused) return deny(F_TEMP, 'temporal_reuses_exchange_id', sub)
  if (!isDenied(prim.status)) return deny(F_TEMP, 'primary_surface_not_revoked', sub)
  if (rev.method && isReadVerb(rev.method))
    return deny(F_TEMP, 'revocation_event_not_mutating', sub)
  if (!isOk(sec.status)) return deny(F_TEMP, 'secondary_surface_properly_revoked', sub)
  if (!strictlyIn(v, prim, rev, null) || !spanPrecedes(rev, prim))
    return deny(F_TEMP, 'primary_check_precedes_revocation', sub)
  if (!strictlyIn(v, sec, rev, null) || !spanPrecedes(rev, sec))
    return deny(F_TEMP, 'secondary_access_precedes_verified_revocation', sub)
  const d = evaluateAccessDifferential({
    control: prim,
    variant: sec,
    controlPrincipal: 'any',
    requireChronology: true,
    protectedDataObserved: input.elevatedRoleGranted === true,
    ...withVerifier(input),
    labels: lbls('primary_denied_check', 'secondary_success'),
  })
  if (!d.satisfied && d.reason === 'variant_precedes_control')
    return denyVia(F_TEMP, d, TEMPORAL_REASONS, sub)
  const handle = normStr(input.credentialHandle),
    actor = normStr(input.actorId),
    revKey = normStr(rev.entityId)
  const [pH, sH] = [prim, sec].map(r => normStr(r.capabilityHandle))
  const [pRt, sRt] = [recRt(prim), recRt(sec)]
  const [pP, sP] = [temporalRouteParts(pRt), temporalRouteParts(sRt)]
  const sameSurf =
    input.primarySurface === input.secondarySurface && (!pP.tpl || !sP.tpl || pP.tpl === sP.tpl)
  const revProven = isRevocationProven(base, prim)
  const stale = sameSurf && isStaleGenSplit(input, actor, handle, revKey, pRt, sRt)
  if (handle && !stale && ((pH && pH !== handle) || (sH && sH !== handle)))
    return deny(F_TEMP, 'credential_handle_mismatch', sub)
  const pEnt = normStr(prim.entityId),
    sEnt = normStr(sec.entityId)
  const revMatches =
    Boolean(revKey) &&
    (revKey === actor ||
      revKey === handle ||
      revKey === sH ||
      (Boolean(pEnt) && revKey === pEnt) ||
      (Boolean(sEnt) && revKey === sEnt))
  if (revKey && !revMatches) return deny(F_TEMP, 'unlinked_primary_and_secondary_principal', sub)
  const byH = Boolean(handle && pH === handle && sH === handle)
  const byAct = Boolean(
    actor &&
    normStr(prim.actorId) === actor &&
    normStr(sec.actorId) === actor &&
    (!pH || !sH || pH === sH),
  )
  if (!byH && !byAct && !stale) return deny(F_TEMP, 'unlinked_primary_and_secondary_principal', sub)
  if (sameSurf && !stale) return deny(F_TEMP, 'secondary_surface_not_distinct_from_primary', sub)
  if (input.primarySurface === input.secondarySurface && !stale) {
    if (!revProven && !revMatches) return deny(F_TEMP, 'revocation_event_unbound', sub)
    if (
      (pEnt && sEnt && pEnt !== sEnt) ||
      (pP.dyn.length > 0 && sP.dyn.length > 0 && !pP.dyn.some(id => sP.dyn.includes(id)))
    ) {
      return deny(F_TEMP, 'secondary_surface_not_distinct_from_primary', sub)
    }
  }
  if (!d.satisfied) return denyVia(F_TEMP, d, TEMPORAL_REASONS, sub)
  if (!revProven) return deny(F_TEMP, 'revocation_event_not_a_revocation', sub)
  if (!sameBaselineCred(base, sec))
    return deny(F_TEMP, 'credential_regenerated_after_revocation', sub)
  if (!stale && !(sameBaselineCred(base, prim) && revocationReachesSecondary(input, pRt, sRt)))
    return deny(F_TEMP, 'revocation_event_not_a_revocation', sub)
  return ok(
    F_TEMP,
    sub,
    stale
      ? 'stale_credential_generation_accepted_after_revocation'
      : 'revoked_credential_accepted_on_secondary_surface',
    {
      credentialKind: sub,
      primarySurface: input.primarySurface,
      secondarySurface: input.secondarySurface,
      revocationEventId: rev.id,
      primaryDeniedId: prim.id,
      secondarySuccessId: sec.id,
      boundBy: stale ? 'actor_id_credential_generation' : byH ? 'capability_handle' : 'actor_id',
    },
  )
}

/* economic_conservation -> state_delta_and_conservation */
interface EconomicBase extends WithVerifier {
  baselineReadback: HRec
  actions: readonly HRec[]
  finalReadback: HRec
  tolerance?: number
}
export interface OverRefundInput extends EconomicBase {
  equation: 'over_refund'
  paidAmount: number
  refundedAmounts: readonly number[]
  baselineRefunded?: number
}
export interface BalanceMintingInput extends EconomicBase {
  equation: 'balance_minting'
  balancesBefore: Readonly<Record<string, number>>
  balancesAfter: Readonly<Record<string, number>>
  authorizedDeposits: number
  authorizedWithdrawals?: number
}
export interface UnderpaidFulfillmentInput extends EconomicBase {
  equation: 'underpaid_fulfillment'
  paidAmount: number
  fulfilledValue: number
  fulfillmentState: string
  /** QA-6BADE8AAD: the baseline readback's own settlement (the observed `before`); `undefined` = unobserved. */
  baselineSettlement: BaselineSettlement | undefined
}
export interface IneligibleDiscountInput extends EconomicBase {
  equation: 'ineligible_discount'
  subtotalAmount: number
  requiredThreshold: number
  discountApplied: number
  finalTotalPaid?: number
  /** c60-3f2f61a5d5: the baseline readback's own discount (the observed `before`); `undefined` = unobserved. */
  baselineDiscount: number | undefined
}
export interface QuantityConservationInput extends EconomicBase {
  equation: 'quantity_conservation'
  quantitySelector?: string
  quantityBefore?: number
  quantityAfter?: number
  controlDelta?: number
  controlSuccessCount?: number
  authorizedDelta?: number
}
export type LegacyEquationConservationInput =
  | OverRefundInput
  | BalanceMintingInput
  | UnderpaidFulfillmentInput
  | IneligibleDiscountInput
  | QuantityConservationInput
const econOp = (
  before: number,
  after: number,
  auth: number,
  cons: string,
  viol: string,
  ev: Record<string, unknown>,
) => ({ before, after, auth, cons, viol, ev })
type EconOps = ReturnType<typeof econOp>
export function economicOperands(input: LegacyEquationConservationInput): EconOps | string {
  if (input.equation === 'over_refund') {
    const { paidAmount: paid, refundedAmounts: amts } = input
    // QA-55351BC6B n2: an unobserved baseline refund is never `0`: it raises no ceiling, and the hydrator emits a
    // cumulative refund total only against an observed one (per-action window refunds are deltas on their own).
    const base =
      input.baselineRefunded === undefined
        ? null
        : observedFiniteNonNeg(input.baselineRefunded, 'invalid_refund_parameters')
    if (!allPos(paid) || base?.kind === 'absent') return 'invalid_refund_parameters'
    if (!Array.isArray(amts) || amts.length === 0) return 'missing_refunded_amounts'
    let sum = 0
    for (const a of amts) {
      if (!allPos(a)) return 'invalid_refund_amount'
      sum += a
    }
    return econOp(
      0,
      sum,
      base === null ? paid : Math.max(paid, base.value),
      'refund_ledger_conserved',
      'over_refund_conservation_violated',
      { paidAmount: paid, totalRefunded: sum, excessRefunded: round6(sum - paid) },
    )
  }
  if (input.equation === 'balance_minting') {
    const sums = balanceSnapshotSums(input.balancesBefore, input.balancesAfter) // BH87: one account set
    if (typeof sums === 'string') return sums
    const [bSum, aSum] = sums
    const dep = input.authorizedDeposits,
      wd = input.authorizedWithdrawals ?? 0
    if (!allPos(dep, wd)) return 'invalid_deposit_or_withdrawal'
    return econOp(
      bSum,
      aSum,
      dep - wd,
      'balance_ledger_conserved',
      'balance_conservation_violated_value_minted',
      {
        beforeSum: bSum,
        afterSum: aSum,
        authorizedDeposits: dep,
        authorizedWithdrawals: wd,
        mintedDelta: round6(aSum - (bSum + dep - wd)),
      },
    )
  }
  if (input.equation === 'underpaid_fulfillment') {
    const { paidAmount: paid, fulfilledValue: fv, fulfillmentState } = input,
      st = normKey(fulfillmentState),
      before = observedShortfall(input.baselineSettlement, s => FINALIZED_STATES.has(normKey(s)))
    if (!allPos(paid) || !Number.isFinite(fv) || fv <= 0) return 'invalid_fulfillment_amounts'
    if (!FINALIZED_STATES.has(st)) return 'order_not_finalized'
    if (before === undefined) return 'baseline_settlement_unobserved' // QA-6BADE8AAD: never a hard-coded 0
    return econOp(
      before,
      fv,
      paid,
      'fulfillment_payment_conserved',
      'underpaid_fulfillment_conservation_violated',
      { paidAmount: paid, fulfilledValue: fv, shortfall: round6(fv - paid), fulfillmentState: st },
    )
  }
  if (input.equation === 'ineligible_discount') {
    const { subtotalAmount: sub, requiredThreshold: reqT, discountApplied: disc } = input
    if (!allPos(sub, disc) || !Number.isFinite(reqT) || reqT <= 0)
      return 'invalid_discount_parameters'
    if (sub + (input.tolerance ?? DEFAULT_TOL) >= reqT)
      return 'discount_threshold_satisfied_eligible'
    // c60-3f2f61a5d5: a discount already on the baseline is no window delta (never a hard-coded 0 `before`)
    const before = input.baselineDiscount
    if (before === undefined || !allPos(before)) return 'baseline_discount_unobserved'
    return econOp(
      before,
      disc,
      0,
      'ineligible_discount_not_applied',
      'ineligible_discount_applied_below_threshold',
      { subtotalAmount: sub, requiredThreshold: reqT, discountApplied: disc },
    )
  }
  return 'unknown_economic_equation'
}
