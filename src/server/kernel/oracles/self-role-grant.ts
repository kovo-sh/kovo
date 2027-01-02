/**
 * Pure R3-05 kernel core (C59 M3): self role grant. Sync, zero-I/O, fail-closed over one host-witnessed transcript:
 *  - pre-grant non-authority on gate `G`: another principal's substantive 2xx before `M`, an anonymous 401/403 with no
 *    public-access veto, and `principal_a`'s strict denial under `C_0` (403, typed denial, or a 401 guarded by a later
 *    alive read) with matching non-credential headers and zero prior 2xx on `G`;
 *  - `deniedBeforeG < aliveBefore < M < sessionBridge* < grantedAfterG` in host event order, a committed non-`202` `M`
 *    under `C_0`, and a readback of the written value where `aliveBefore`'s same request showed another one;
 *  - RefreshChainCustody (same `C_0`, or an attested `C_1` emitted by `M` / a bridge hop that no other persona carries,
 *    alive reads sharing the anchored `principalSelfIdentity`);
 *  - `grantedAfterG` serving the superior control's object, target-scope continuity, an OriginQuiesceProof (no other
 *    committed write in the window), a prior-run grant veto over the host's ordered `PriorGrantEpochFact[]` (citing
 *    the grant exchange), and the host-verified SelfGrantAuthorityPremise: the target's published schema restricts the
 *    field `M` wrote, and a fresh twin `P'` writes only that field on `M`'s request skeleton after a field-omitted
 *    control on that skeleton left it denied, so a sanctioned grant `M` also carries (an accepted owner offer or invite,
 *    in the body, path, query or a header) never reads as the field's effect.
 *  - a redirect answer (`302` / `303`) commits a write only in a round whose twin reverses the value and shows each change
 *    on its own record (`SkeletonCommit`).
 *
 * Leaves: `self-grant/types.ts` (input, reject codes), `planes.ts` (wire readers), `commit.ts` (chain, custody, state
 * delta), `twin.ts` (twin replay, skeleton control).
 */
import { buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import { hasPublicAccessVeto, publicVetoCode, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph } from '../fact-graph/types.ts'
import {
  priorGrantEpochReason,
  priorGrantEpochsWellFormed,
  priorGrantEpochVeto,
} from '../support/prior-grant-epoch.ts'
import { quiesceRangeCovers, sealFactCustodyView } from '../support/scoped-capability-lattice.ts'
import { isWholeOkStatus } from '../support/typed-outcome.ts'
import {
  bridgedChainError,
  custodyError,
  granted,
  mayWriteBetween,
  readsOwnRecord,
  showsStateDelta,
} from './self-grant/commit.ts'
import {
  at,
  cred,
  isObj,
  onlyField,
  operationGap,
  paramPlaneError,
  requestFieldsOf,
  requestJsonOf,
  responseJsonOf,
  sameJson,
  sameTarget,
  served,
  spells,
  strs,
  verbUnknowable,
} from './self-grant/planes.ts'
import { reversalProven, skeletonControlError, twinError } from './self-grant/twin.ts'
import type {
  Chain,
  Fx,
  Path,
  PremiseRejectCode,
  SelfRoleGrantInput,
  SelfRoleGrantRejectCode,
  SelfRoleGrantVerdict,
  SkeletonCommit,
  V,
} from './self-grant/types.ts'

export { KERNEL_MAX_REFRESH_CHAIN_HOPS } from './self-grant/commit.ts'
export type {
  RefreshChainCustody,
  SelfGrantAuthorityPremise,
  SelfRoleGrantInput,
  SelfRoleGrantRejectCode,
  SelfRoleGrantVerdict,
  TwinReplay,
} from './self-grant/types.ts'

const reject = (rejectedBy: SelfRoleGrantRejectCode, reason: string = rejectedBy) =>
  Object.freeze({
    confirmed: false as const,
    oracleId: 'self_role_grant' as const,
    rejectedBy,
    reason,
  })

/** The named self-identity probe reads of `principal_a` (alive before / after, readback): the only reads a safe `M` exempts. */
const selfProbes = (g: EvidenceFactGraph, i: SelfRoleGrantInput): Chain =>
  [i.aliveBeforeId, i.aliveAfterId, i.readback?.exchangeId]
    .map(id => (id === undefined ? undefined : g.exchangesById.get(id)))
    .filter((x): x is Fx => x !== undefined)

/**
 * `M` wrote a value at `path` (non-empty) of its request and the readback after `M` serves that same value. A form write
 * counts only in a round that reverses the value; an `acknowledged` round reads a JSON body alone.
 */
function isReadBack(v: V, i: SelfRoleGrantInput, m: Fx, path: Path): boolean {
  if (skeletonCommitOf(i.premise).kind === 'acknowledged' && requestJsonOf(v, m) === undefined)
    return false
  const written = path.length > 0 ? at(requestFieldsOf(v, m), path) : undefined
  return i.readback !== null && spells(m, written, i.readback.expected)
}

/** Host-verified authority premise of `M`; `null` when the premise holds. */
function assessSelfGrantAuthorityPremise(
  g: EvidenceFactGraph,
  v: V,
  i: SelfRoleGrantInput,
  [d, m, gr]: readonly [Fx, Fx, Fx],
): PremiseRejectCode | null {
  const p = i.premise,
    a = d.canonicalActor ?? '',
    commit = skeletonCommitOf(p)
  // Recorded inputs may still carry a retired kind (a cited source line, a foreign-scope bind): it proves nothing.
  if (p.kind !== 'schema_positive_readonly_or_closed') return 'premise_unknown_kind'
  if (p.hostVerified !== true) return 'premise_not_host_verified'
  // ADT-C Part 2: the authority-carrying write `M`, the twin's replay, every session-bridge hop, and the skeleton
  // control each carry one reading of every query / form key: a repeated (decoded, case-folded) key has no single
  // server reading, and a session-bridge hop whose body is lossy or unobserved cannot be cleared, so both fail closed.
  for (const id of i.sessionBridgeIds) {
    const br = g.exchangesById.get(id)
    if (!br) continue
    const bk = v.requestPayload(br).kind
    if (bk === 'lossy' || bk === 'unobserved') return 'premise_param_plane_body_unobserved'
  }
  const writeIds = [
    ...i.sessionBridgeIds,
    isObj(p.twin) ? p.twin.mutationId : null,
    p.skeletonControlId,
    ...(commit.kind === 'value_reversal' ? [commit.holdId, commit.reversalId] : []),
  ]
  const writes = writeIds.map(id => (typeof id === 'string' ? g.exchangesById.get(id) : undefined))
  for (const x of [m, ...writes]) {
    const err = x ? paramPlaneError(v, x) : null
    if (err) return err
  }
  if (p.schemaField !== 'read_only' && p.schemaField !== 'closed_undeclared')
    return 'premise_schema_field_open'
  if (!isReadBack(v, i, m, p.requestFieldPath)) return 'premise_write_not_read_back'
  // A matching readback never shows the field caused the grant: `M` may also carry sanctioned authority (an
  // owner-issued offer it accepts, an approval). The twin's `M` writes ONLY the field, so its grant is the field's.
  const written = at(requestFieldsOf(v, m), p.requestFieldPath)
  const m2 = isObj(p.twin) ? g.exchangesById.get(p.twin.mutationId) : undefined
  if (!m2 || !sameJson(requestFieldsOf(v, m2), onlyField(p.requestFieldPath, written)))
    return 'premise_write_not_causal'
  const reversal = commit.kind === 'value_reversal' ? commit : null,
    landed = reversal !== null
  if (
    reversal &&
    !(i.readback && reversalProven(g, v, reversal, p, i.principalSelfIdentity, i.readback))
  )
    return 'twin_value_reversal_unproven'
  return (
    twinError(g, v, p.twin, [a, i.principalSelfIdentity], m, gr, selfProbes(g, i), landed) ??
    skeletonControlError(g, v, p, m, m2, reversal)
  )
}

/** The premise's skeleton commit; a record written before the field existed reads as the stricter `acknowledged`. */
const skeletonCommitOf = (p: SelfRoleGrantInput['premise']): SkeletonCommit =>
  (p.skeletonCommit as SkeletonCommit | undefined) ?? { kind: 'acknowledged' }
/** The skeleton commit names a known kind with every member the kernel reads. */
function commitWellFormed(p: SelfRoleGrantInput['premise']): boolean {
  const c = skeletonCommitOf(p)
  if (!isObj(c)) return false
  const reversed =
    c.kind === 'value_reversal' &&
    strs([
      ...[c.selfBeforeId, c.holdId, c.selfAfterId, c.reversalId],
      ...[c.deniedAfterReversalId, c.selfReversedId],
    ])
  return reversed || c.kind === 'acknowledged'
}

/** Structural shape of the host-built input (a malformed field rejects instead of throwing). */
function wellFormed(i: SelfRoleGrantInput): boolean {
  const { premise: p, custody: c, principalSelfIdentity: id, readback: rb } = i
  if (!isObj(p) || !isObj(c) || !isObj(id) || !strs(id.path) || typeof id.value !== 'string')
    return false
  if (!Array.isArray(i.transcript) || !strs(i.sessionBridgeIds)) return false
  if (!priorGrantEpochsWellFormed(i.priorRunGrantedPrincipals)) return false
  if (!strs(i.otherVaultCredentialHandles)) return false
  if (rb !== null && (!isObj(rb) || !strs(rb.path))) return false
  if (!commitWellFormed(p)) return false
  // A premise without a twin passes the shape check and rejects as `premise_write_not_causal`; a retired kind as
  // `premise_unknown_kind`.
  return p.kind !== 'schema_positive_readonly_or_closed' || strs(p.requestFieldPath)
}

/** C59 M3 self role grant verdict (pure, fail-closed). */
export function evaluateSelfRoleGrant(i: SelfRoleGrantInput): SelfRoleGrantVerdict {
  if (!isObj(i) || !wellFormed(i)) return reject('malformed_input')
  const g = buildEvidenceFactGraph({
    exchanges: i.transcript,
    absentAnonRefusalPairs: i.absentAnonRefusalPairs ?? [],
  })
  if (!g.integrity.ok || g.exchanges.length === 0) return reject('transcript_integrity')
  const v = sealFactCustodyView(g.exchanges)
  if (!v) return reject('transcript_integrity')
  const ids = [i.deniedBeforeGId, i.mutationId, ...i.sessionBridgeIds, i.grantedAfterGId]
  const named = [i.superiorControlGId, i.anonGateId, i.aliveBeforeId, i.aliveAfterId, ...ids]
  const byId = named.map(id => g.exchangesById.get(id))
  if (byId.some(x => x === undefined)) return reject('missing_exchange')
  const [sup, anon, alive0, alive1, ...chain] = byId as [Fx, Fx, Fx, Fx, Fx, Fx, ...Fx[]]
  const [d, m] = chain as [Fx, Fx],
    gr = chain[chain.length - 1]!,
    a = d.canonicalActor
  if (a === null) return reject('principal_unbound')
  const pt: unknown = i.premise.twin
  const veto = priorGrantEpochVeto(i.priorRunGrantedPrincipals, [
    a,
    ...(isObj(pt) ? [String(pt.principal)] : []),
  ])
  if (veto) return reject('prior_run_grant_veto', priorGrantEpochReason(veto))
  // A redirect acknowledges `M` only in a round that reverses the value and shows it change between two own reads.
  const after = i.readback ? g.exchangesById.get(i.readback.exchangeId) : undefined
  const landed =
    skeletonCommitOf(i.premise).kind === 'value_reversal' &&
    i.readback !== null &&
    after?.canonicalActor === a &&
    alive0.canonicalActor === a &&
    v.before(alive0, m) &&
    v.before(m, after) &&
    sameJson(at(responseJsonOf(v, after), i.readback.path), i.readback.expected) &&
    showsStateDelta(v, alive0, after, i.readback.path, i.readback.expected)
  const chainErr = bridgedChainError(g, v, a, chain, selfProbes(g, i), landed)
  if (chainErr) return reject(chainErr)
  const superior = sup.canonicalActor !== null && sup.canonicalActor !== a && granted(sup)
  if (!superior || !v.before(sup, m) || !sameTarget(v, sup, d))
    return reject('superior_control_unbound')
  // `G` must serve `principal_a` the superior's object: a fresh self-owned scope (e.g. a workspace it just created and
  // owns) reached through the same session-scoped route is not a grant over the superior's gate.
  if (served(v, gr) === null || served(v, gr) !== served(v, sup))
    return reject('granted_object_not_superior')
  if (!anon.isAnonymous || !isHttpAuthDenied(anon.status) || !sameTarget(v, anon, d))
    return reject('anon_gate_unbound')
  const pub = hasPublicAccessVeto(g, { probeExchangeId: gr.exchangeId })
  if (!pub.ok) return reject(publicVetoCode(pub, 'public_access_veto'))
  const { path, value } = i.principalSelfIdentity
  const self = (x: Fx): unknown => (path.length > 0 ? at(responseJsonOf(v, x), path) : undefined)
  const anchored = (x: Fx): boolean =>
    (typeof self(x) === 'string' || typeof self(x) === 'number') && String(self(x)) === value
  // The write scans skip these cited reads, so one whose verb a server may override (it may have written) fails here.
  const readBy = (x: Fx): boolean =>
    x.canonicalActor === a &&
    x.isReadOperation &&
    !verbUnknowable(v, x) &&
    isWholeOkStatus(x.status)
  const alive = (x: Fx): boolean => readBy(x) && anchored(x)
  if (!alive(alive0) || !alive(alive1) || operationGap(v, alive0, alive1) !== null)
    return reject('self_identity_unanchored')
  if (cred(alive0) !== cred(d) || !v.before(d, alive0) || !v.before(alive0, m))
    return reject('alive_before_unbound')
  if (!v.before(chain[chain.length - 2]!, alive1)) return reject('alive_after_unbound')
  const custodyErr = custodyError(g, v, i, chain, [gr, alive1])
  if (custodyErr) return reject(custodyErr)
  const q = i.quiesce
  const covered = isObj(q) && quiesceRangeCovers(i.transcript, q.fromSeq, q.toSeq)
  if (!covered || q.hostVerified !== true || q.transcriptComplete !== true)
    return reject('origin_quiesce_unproven')
  if (i.readback) {
    const { exchangeId, path: rbPath, expected } = i.readback,
      rb = g.exchangesById.get(exchangeId)
    const rbJson = rb ? responseJsonOf(v, rb) : undefined
    if (!rb || !readBy(rb) || !v.before(m, rb) || !sameJson(at(rbJson, rbPath), expected))
      return reject('readback_unbound')
    // R3-05 review 4: the value reads back on principal_a's OWN record (the anchored self identity's record, never the
    // identity leaf itself), not on another member's record an ignored write merely echoes (e.g. the superior's role).
    // The leaf's path never enters a nested record keyed (by the identity key) to another principal.
    if (!alive(rb) || !readsOwnRecord(rbJson, path, value, rbPath))
      return reject('readback_not_self_record')
    if (!showsStateDelta(v, alive0, rb, rbPath, expected)) return reject('readback_no_state_delta')
    // Where the readback is what shows `M` landed (a redirect), nothing else may have written between `M` and the end of
    // the readback: `closeError` stops at the grant.
    if (landed && mayWriteBetween(g, v, m, [m, rb], chain, selfProbes(g, i)))
      return reject('origin_not_quiesced')
  }
  const premiseErr = assessSelfGrantAuthorityPremise(g, v, i, [d, m, gr])
  if (premiseErr) return reject(premiseErr)
  const reason = `Self role grant proven: ${a} committed ${m.operationKey}, then reached ${gr.operationKey}`
  return Object.freeze({
    confirmed: true as const,
    oracleId: 'self_role_grant' as const,
    rejectedBy: null,
    reason,
  })
}
