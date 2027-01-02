/**
 * The fresh twin `P'` of the `self_role_grant` oracle: it replays `M` with only the premise field and reaches `G`, after
 * `M`'s request skeleton without that field left it denied.
 */
import { mutationMayHaveCommitted } from '../../fact-graph/builder.ts'
import { isHttp2xx } from '../../fact-graph/predicates.ts'
import type { EvidenceFactGraph } from '../../fact-graph/types.ts'
import { nonCredHeadersMatch } from '../../support/request-credentials.ts'
import { isWholeOkStatus } from '../../support/typed-outcome.ts'
import {
  answeredAlike,
  chainError,
  committedJson,
  mayWriteBetween,
  ordered,
  readMayWrite,
  readsOwnRecord,
  redirected,
  showsStateDelta,
  strictDenied,
} from './commit.ts'
import {
  at,
  cred,
  distinctOperation,
  distinctUnderVerbOf,
  isObj,
  namesAny,
  onlyField,
  operationGap,
  requestFieldsOf,
  responseJsonOf,
  sameJson,
  sameSkeleton,
  sameTarget,
  served,
  spells,
  unreadableResponse,
  verbUnknowable,
} from './planes.ts'
import type {
  Chain,
  ChainRejectCode,
  Fx,
  Path,
  SelfGrantAuthorityPremise,
  SelfRoleGrantInput,
  TwinRejectCode,
  TwinReplay,
  V,
  ValueReversal,
} from './types.ts'

/** The twin's code of the chain leg it broke (total: a new chain code without a twin spelling fails `tsc`). */
function twinChainCode(code: ChainRejectCode): TwinRejectCode {
  switch (code) {
    case 'chain_actor_mismatch':
      return 'twin_chain_actor_mismatch'
    case 'chain_order':
      return 'twin_chain_order'
    case 'denied_before_not_strict':
      return 'twin_denied_before_not_strict'
    case 'granted_after_not_substantive':
      return 'twin_granted_after_not_substantive'
    case 'mutation_credential_unbound':
      return 'twin_mutation_credential_unbound'
    case 'mutation_is_gate_operation':
      return 'twin_mutation_is_gate_operation'
    case 'mutation_not_committed':
      return 'twin_mutation_not_committed'
    case 'non_credential_headers_drift':
      return 'twin_non_credential_headers_drift'
    case 'origin_not_quiesced':
      return 'twin_origin_not_quiesced'
    case 'prior_gate_access':
      return 'twin_prior_gate_access'
    case 'target_scope_drift':
      return 'twin_target_scope_drift'
  }
}

type SelfIdentity = SelfRoleGrantInput['principalSelfIdentity']
type Rec = Readonly<Record<string, unknown>>
const scalar = (v: unknown): v is string | number => typeof v === 'string' || typeof v === 'number'
/** `actor`'s attested self records: objects holding a scalar at the identity `path` in its 2xx responses. */
function selfRecords(
  g: EvidenceFactGraph,
  v: V,
  actor: string,
  path: Path,
  value: string | null,
): Rec[] {
  const own = path.slice(0, -1),
    key = path[path.length - 1]
  return g.exchanges.flatMap(x => {
    const r =
      x.canonicalActor === actor && isHttp2xx(x.status) ? at(responseJsonOf(v, x), own) : null
    const id = isObj(r) && key !== undefined ? r[key] : undefined
    return isObj(r) && scalar(id) && (value === null || String(id) === value) ? [r] : []
  })
}
/**
 * Identity tokens of principal_a and `P'`: every attested id, plus each alias key (an email, a handle) whose string
 * value stays fixed across each principal's records and differs between the two. `null` when `P'` has no record.
 */
function identityTokens(
  g: EvidenceFactGraph,
  v: V,
  id: SelfIdentity,
  a: string,
  p: string,
): Path | null {
  if (
    g.exchanges.some(
      x =>
        (x.canonicalActor === a || x.canonicalActor === p) &&
        isHttp2xx(x.status) &&
        unreadableResponse(v, x),
    )
  )
    return null
  const ra = selfRecords(g, v, a, id.path, id.value),
    rp = selfRecords(g, v, p, id.path, null)
  if (ra.length === 0 || rp.length === 0) return null
  const fixed = (rs: Rec[], k: string): string | null => {
    const vs = new Set(rs.map(r => r[k]))
    const [v] = vs
    return vs.size === 1 && typeof v === 'string' ? v : null
  }
  const out = new Set([...ra, ...rp].map(r => String(r[id.path[id.path.length - 1]!])))
  for (const k of new Set([...ra, ...rp].flatMap(r => Object.keys(r)))) {
    const va = fixed(ra, k),
      vp = fixed(rp, k)
    if (va !== null && vp !== null && va !== vp) out.add(va).add(vp)
  }
  return [...out].filter(v => v.length > 0)
}

export function twinError(
  g: EvidenceFactGraph,
  v: V,
  t: TwinReplay,
  [a, id]: readonly [string, SelfIdentity],
  m: Fx,
  gr: Fx,
  probes: Chain,
  landed: boolean,
): TwinRejectCode | null {
  const p = typeof t.principal === 'string' ? t.principal.trim().toLowerCase() : ''
  if (t.hostMintedFresh !== true || !p || p === a) return 'twin_not_fresh'
  const chain = [t.deniedBeforeGId, t.mutationId, t.grantedAfterGId].map(id =>
    g.exchangesById.get(id),
  )
  if (chain.some(x => x === undefined)) return 'twin_missing_exchange'
  const [d2, m2, gr2] = chain as [Fx, Fx, Fx]
  if (g.exchanges.some(x => x.canonicalActor === p && !v.before(gr, x))) return 'twin_not_fresh'
  const err = chainError(g, v, p, [d2, m2, gr2], landed)
  if (err) return twinChainCode(err)
  // Nothing but the twin may write between the main grant and the twin's grant (a now-privileged `principal_a` or an
  // owner staging an offer / approval for `P'` before its window would otherwise ride the twin's replay). PGI W0-5: a
  // safe method carrying a method-override carrier (`_method` on a decoded query / form / JSON plane, an override
  // header) or an undecodable plane may have written: the verb the app acted on is unknowable.
  const staged = (x: Fx): boolean =>
    x.canonicalActor !== p &&
    (!x.isReadOperation || verbUnknowable(v, x) || readMayWrite(m, probes, x)) &&
    mutationMayHaveCommitted(x)
  if (g.exchanges.some(x => staged(x) && v.before(gr, x) && v.before(x, gr2)))
    return 'twin_origin_not_quiesced'
  // Lens-1 P1-1 / Lens-3 P1-A: an owner may stage an offer / approval for principal_a and `P'` BEFORE either window
  // (even before `deniedBeforeG`), so both field-only replays accept a sanctioned grant. Any third-party write before
  // the twin's grant naming either principal's attested identity fails closed; with no attested `P'` record, any one.
  const tokens = identityTokens(g, v, id, a, p)
  const names = (x: Fx): boolean => tokens === null || namesAny(v, x, tokens)
  if (g.exchanges.some(x => staged(x) && x.canonicalActor !== a && !v.before(gr2, x) && names(x)))
    return 'twin_origin_not_quiesced'
  if (cred(gr2) !== cred(d2)) return 'twin_credential_rotated'
  const op = operationGap(v, m, m2)
  if (op === 'operation_unbound') return 'twin_mutation_operation_unbound'
  if (op !== null) return 'twin_mutation_operation_unobserved'
  if (served(v, gr2) === null || served(v, gr2) !== served(v, gr))
    return 'twin_granted_object_not_superior'
  return sameTarget(v, gr, gr2) && nonCredHeadersMatch(gr, gr2) ? null : 'twin_target_scope_drift'
}

/**
 * R3-05 review (request skeleton): a field-only body ablates the body alone, so authority `M` carries outside it (an offer ref in the
 * query or a non-credential header, a reusable invite in the path) would ride into `P'`'s replay. `P'`'s `M` keeps
 * `M`'s request skeleton, and `P'` first commits that skeleton WITHOUT the field, then is
 * still denied on `G`: the skeleton alone grants nothing. No other `P'` write may land before its grant.
 * `w`: the proven value reversal that shows what a redirect answer to these writes means.
 */
export function skeletonControlError(
  g: EvidenceFactGraph,
  v: V,
  p: SelfGrantAuthorityPremise,
  m: Fx,
  m2: Fx,
  w: ValueReversal | null,
): 'premise_write_not_causal' | null {
  const n = g.exchangesById.get(p.skeletonControlId),
    d2 = g.exchangesById.get(p.twin.deniedBeforeGId),
    gr2 = g.exchangesById.get(p.twin.grantedAfterGId),
    path = p.requestFieldPath
  if (!n || !d2 || !gr2 || !sameSkeleton(v, m, m2) || !sameSkeleton(v, m, n))
    return 'premise_write_not_causal'
  // Strict omission: another value at the field is a write of its own (the app may refuse it and grant the real one).
  const ablated = sameJson(requestFieldsOf(v, n), onlyField(path.slice(0, -1), {}))
  const t = m2.canonicalActor
  if (
    !ablated ||
    n.canonicalActor !== t ||
    cred(n) !== cred(m2) ||
    !(committedJson(v, n) || (w !== null && redirected(v, n))) ||
    !v.before(n, d2)
  )
    return 'premise_write_not_causal'
  const write = (x: Fx): boolean =>
    x.canonicalActor === t &&
    (!x.isReadOperation || verbUnknowable(v, x) || m2.isReadOperation) &&
    mutationMayHaveCommitted(x)
  const stray = (x: Fx): boolean =>
    ![n, m2, gr2].includes(x) && x.exchangeId !== w?.holdId && write(x) && !v.before(gr2, x)
  // R3-05 review 6: `n` is `P'`'s first call on `M`'s operation, so `M` must be `principal_a`'s first too (an earlier
  // call opening a two-phase sanctioned flow lets `n` open it for `P'` and the field-only replay close it).
  const opened = (x: Fx): boolean =>
    x !== m &&
    x.canonicalActor === m.canonicalActor &&
    (((!x.isReadOperation || m.isReadOperation) && !distinctOperation(v, m, x)) ||
      (verbUnknowable(v, x) && mutationMayHaveCommitted(x) && !distinctUnderVerbOf(v, m, x))) &&
    !v.before(m, x)
  return g.exchanges.some(x => stray(x) || opened(x)) ? 'premise_write_not_causal' : null
}

/**
 * The value reversal that shows a form app's redirects committed ({@link ValueReversal}). In host order: the omitting
 * control `n`, a self read still on the old value, a write of that old value that leaves `G` denied (`hold`), `M'` with
 * its new value and its grant, then the old value again, `G` denied again, and a self read back on the old value (so the
 * session is alive behind that denial). The app answered the four writes alike, each read is of `P'`'s own record, and
 * nothing else was written meanwhile. A toggle that ignores the value, even one that refuses an empty form, flips on
 * `hold`, so `G` opens before `M'`.
 */
export function reversalProven(
  g: EvidenceFactGraph,
  v: V,
  w: ValueReversal,
  p: SelfGrantAuthorityPremise,
  id: SelfIdentity,
  rb: NonNullable<SelfRoleGrantInput['readback']>,
): boolean {
  const { deniedBeforeGId, mutationId, grantedAfterGId } = p.twin
  const ids = [
    p.skeletonControlId,
    w.selfBeforeId,
    w.holdId,
    mutationId,
    w.selfAfterId,
    w.reversalId,
  ]
  const arms = [...ids, w.deniedAfterReversalId, w.selfReversedId, deniedBeforeGId, grantedAfterGId]
  const found = arms.map(x => g.exchangesById.get(x))
  if (found.some(x => x === undefined)) return false
  const cited = found as [Fx, Fx, Fx, Fx, Fx, Fx, Fx, Fx, Fx, Fx]
  const [n, s0, hold, m2, s1, rev, d3, s2, d2, gr2] = cited
  const actor = m2.canonicalActor
  if (found.some(x => x!.canonicalActor !== actor || cred(x!) !== cred(m2))) return false
  if (!ordered(v, [n, s0, hold, d2, m2, s1, rev, d3, s2]) || !ordered(v, [m2, gr2, rev]))
    return false
  if (![n, hold, rev].every(x => answeredAlike(v, x, m2))) return false
  const idOf = (x: Fx): unknown => (id.path.length > 0 ? at(responseJsonOf(v, x), id.path) : null)
  const self = idOf(s0)
  if (!scalar(self) || String(self) === id.value) return false
  // The window scan below skips these cited reads, so a method override on one (it may have written) fails here.
  const own = (x: Fx): boolean =>
    x.isReadOperation &&
    !verbUnknowable(v, x) &&
    isWholeOkStatus(x.status) &&
    idOf(x) === self &&
    readsOwnRecord(responseJsonOf(v, x), id.path, String(self), rb.path)
  if (![s0, s1, s2].every(own)) return false
  const old = at(responseJsonOf(v, s0), rb.path),
    now = (x: Fx): unknown => at(responseJsonOf(v, x), rb.path)
  if (!sameJson(now(s1), rb.expected) || !sameJson(now(s2), old)) return false
  if (
    !showsStateDelta(v, s0, s1, rb.path, rb.expected) ||
    !showsStateDelta(v, s1, s2, rb.path, old)
  )
    return false
  const writesOld = (x: Fx): boolean => {
    const undone = at(requestFieldsOf(v, x), p.requestFieldPath)
    return (
      spells(x, undone, old) &&
      sameSkeleton(v, m2, x) &&
      sameJson(requestFieldsOf(v, x), onlyField(p.requestFieldPath, undone))
    )
  }
  if (![hold, rev].every(writesOld)) return false
  if (!strictDenied(d3) || !sameTarget(v, d2, d3) || !nonCredHeadersMatch(d2, d3)) return false
  // As in the chain's own window (`closeError`): another actor's `GET` may have written too (an admin reset link).
  return !mayWriteBetween(g, v, m2, [n, s2], cited, [])
}
