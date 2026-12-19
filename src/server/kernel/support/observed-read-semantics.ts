/**
 * Track 4A (R3-05): credit-only observed read semantics for a REST `POST` query (a search / report endpoint whose verb is
 * not `GET`). The decoder classes every `POST` as a write; this module may credit ONE exchange, the RBAC probe, as a
 * `provenReadOnlyQuery` so the oracle settles it on the read-BFLA disclosure arm. It never re-classes any other exchange:
 * every mutation-window, grant and write veto keeps reading the decoded `isReadOperation` (credit-only, never a veto).
 *
 * The credit holds ONLY when ALL hold on sealed wire facts:
 * - the operator-declared premise binds the operation as a `read` (`declared_policy`, `effect: 'read'`);
 * - the probe is one REST `POST` operation (no batch / override), HTTP `200`, a complete JSON body, and no `Location`,
 *   `Set-Cookie` or framework redirect header;
 * - the privileged control `priorPriv` sent the byte-identical request strictly before the probe, answered `200` with no
 *   custody header, and the probe's response names >= 1 primary id, every one already in `priorPriv`'s response
 *   (no newly minted primary id);
 * - an exact same-actor replay (same canonical actor and bound principal, same sealed origin, operation, object, query
 *   pairs and request body bytes, sealed-ordered against the probe) answered `200` with the identical canonical state.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { assessDecodedValue, type EvidenceView } from '../evidence-view/types.ts'
import { type OracleExchangeLike, oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { evaluateObligationTree, need } from '../primitives/index.ts'
import { isSingleOperation } from './declared-policy-binding.ts'
import {
  collectCollectionItemPrimaryIds,
  custodyResponseHdrs,
  readOwnPrimaryId,
  serializedState,
} from './rbac-premise-helpers.ts'
import { isMethodOverridden } from './tenancy-visibility-helpers.ts'
import { foldStatus, outcomeHttpStatus } from './typed-outcome.ts'

type ExRef = Pick<OracleExchangeLike, 'exchangeId' | 'seq'>
/** The oracle input slice the credit reads (the RBAC input satisfies it structurally). */
export interface ReadOnlyQueryClaim {
  readonly probeExchange: ExRef
  readonly privilegedControlExchange?: ExRef | undefined
  readonly premise?: { readonly kind: string; readonly effect?: unknown } | null | undefined
}

const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'readback_sequence_invalid')
const before = (v: EvidenceView, a: FactExchange, b: FactExchange): boolean =>
  evaluateObligationTree(BEFORE, v, { arms: { a: a.exchangeId, b: b.exchangeId }, groups: {} }).ok

/** A clean `200` JSON answer to one REST `POST` operation: no redirect, cookie, cut, mask or job stub. */
const cleanPostAnswer = (f: FactExchange): boolean =>
  f.transport === 'rest' &&
  f.method.toUpperCase() === 'POST' &&
  !f.isReadOperation &&
  isSingleOperation(f) &&
  !isMethodOverridden(f) &&
  outcomeHttpStatus(foldStatus(f.status)) === 200 &&
  f.semanticOutcome === 'ok' &&
  !f.hasTypedDenialError &&
  !f.isMasked &&
  !f.isJobStub &&
  f.responseJson !== undefined &&
  custodyResponseHdrs(f) === ''

type BindDimension = 'origin' | 'operation' | 'object' | 'principal'
/**
 * The same sealed request: `a` binds `b` on every `dims` dimension through the view, both decode one identical query
 * pair list (wire order, repeated keys kept) and both carry the same raw request body bytes. Anything unsealed,
 * unobserved or contradicted never matches.
 */
function sameSealedRequest(
  v: EvidenceView,
  a: FactExchange,
  b: FactExchange,
  dims: readonly BindDimension[],
): boolean {
  const ra = v.ref(a.exchangeId),
    rb = v.ref(b.exchangeId)
  if ('kind' in ra || 'kind' in rb || 'kind' in v.bind(ra, rb, dims, { baseline: null }))
    return false
  const qa = assessDecodedValue(v.queryPairs(ra)),
    qb = assessDecodedValue(v.queryPairs(rb)),
    ta = v.rawBodyText(ra, 'request'),
    tb = v.rawBodyText(rb, 'request')
  return (
    qa.kind === 'decoded' &&
    qb.kind === 'decoded' &&
    JSON.stringify(qa.value) === JSON.stringify(qb.value) &&
    !('kind' in ta) &&
    !('kind' in tb) &&
    v.read(ta) === v.read(tb)
  )
}

/** Primary ids the response names (its own top-level id plus collection item ids). */
function responsePrimaryIds(f: FactExchange): Set<string> {
  const ids = collectCollectionItemPrimaryIds(f.responseJson)
  const j = f.responseJson
  const own =
    j && typeof j === 'object' && !Array.isArray(j)
      ? readOwnPrimaryId(j as Record<string, unknown>)
      : null
  if (own) ids.add(own)
  return ids
}

/** Track 4A: whether the RBAC probe is a proven read-only `POST` query (see the module contract). */
export function provenReadOnlyQuery(
  view: EvidenceView | null,
  graph: EvidenceFactGraph,
  claim: ReadOnlyQueryClaim,
): boolean {
  const { premise, privilegedControlExchange: privEx } = claim
  if (!view || !privEx || premise?.kind !== 'declared_policy' || premise.effect !== 'read')
    return false
  const pf = graph.exchangesById.get(oracleFactId(claim.probeExchange)),
    priv = graph.exchangesById.get(oracleFactId(privEx))
  if (!pf || !priv || !cleanPostAnswer(pf) || !cleanPostAnswer(priv) || pf.canonicalActor === null)
    return false
  const sameTarget: readonly BindDimension[] = ['origin', 'operation', 'object']
  if (!sameSealedRequest(view, priv, pf, sameTarget) || !before(view, priv, pf)) return false
  const probeIds = responsePrimaryIds(pf),
    privIds = responsePrimaryIds(priv)
  if (probeIds.size === 0 || [...probeIds].some(id => !privIds.has(id))) return false
  const state = serializedState(pf)
  return (
    state !== '' &&
    graph.exchanges.some(
      r =>
        r.exchangeId !== pf.exchangeId &&
        r.canonicalActor === pf.canonicalActor &&
        cleanPostAnswer(r) &&
        sameSealedRequest(view, r, pf, [...sameTarget, 'principal']) &&
        (before(view, r, pf) || before(view, pf, r)) &&
        serializedState(r) === state,
    )
  )
}
