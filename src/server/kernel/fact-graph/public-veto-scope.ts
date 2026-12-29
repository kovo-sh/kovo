/**
 * What each anonymous sighting says about the probe's operation (VETO polarity, pure: zero I/O, zero clock, zero
 * randomness, zero module state). `hasPublicAccessVeto` folds these decisions into its one outcome.
 *
 * Monotone across transports: a transport is read off the request body, so the caller picks it (`"jsonrpc":"2.0"` beside
 * a public REST body). Two transports on one method and path are therefore one address, and only wire evidence about the
 * operation itself (a correlated batch, an absent-object pair, an exact anonymous replay) scopes a sighting out.
 */
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { scopeByExactAnonRefusal } from './anon-twin-scope.ts'
import { jsonRpcBatchVetoScopedOut } from './jsonrpc-batch-veto-scope.ts'
import { absentObjectRefusalScopedOut, dynSibling } from './rest-veto-scope.ts'
import type {
  EvidenceFactGraph,
  FactExchange,
  PublicAccessVetoQuery,
  PublicVetoFact,
  PublicVetoScopeDecision,
  PublicVetoWitness,
} from './types.ts'

/** Whether two requests of one structured transport ran one served operation (`predicates.ts` reads the raw replies). */
export type ServedOperationsOverlap = (sighting: FactExchange, probe: FactExchange) => boolean

/** Method and path as a reader of neither body nor headers keys them: no framing the caller adds can move it. */
const addressOf = ({ origin, method, pathAndQuery }: FactExchange): string =>
  decodeProtocolRequest({
    ...{ origin, method, headers: {} },
    path: pathAndQuery.split('?', 1)[0]!.split('#', 1)[0]!,
  }).operationKey

const scopedOut = (witness: PublicVetoWitness): PublicVetoScopeDecision => ({
  kind: 'scoped_out',
  witness,
})
const normToken = (v: string | null | undefined): string => v?.trim().toLowerCase() ?? ''

/** The arms and object one public-veto query names, resolved in its graph. */
interface VetoScene {
  readonly probe: FactExchange
  readonly anchor: FactExchange | undefined
  /** The queried object id, lower-cased (`''`: none). */
  readonly want: string
  readonly overlaps: ServedOperationsOverlap
}

/** How the sighting's operation meets the probe's, on their addresses and decoded operations alone. */
function operationMeeting(
  graph: EvidenceFactGraph,
  veto: PublicVetoFact,
  sighting: FactExchange,
  { probe, overlaps }: VetoScene,
): 'same_operation' | 'cross_transport_same_path' | 'distinct_operation' | 'dynamic_sibling' {
  if (veto.transport !== probe.transport)
    return addressOf(sighting) === addressOf(probe)
      ? 'cross_transport_same_path'
      : 'distinct_operation'
  switch (probe.transport) {
    case 'graphql':
    case 'trpc':
    case 'jsonrpc':
      return overlaps(sighting, probe) ? 'same_operation' : 'distinct_operation'
    default:
      if (veto.operationKey !== probe.operationKey) return 'distinct_operation'
      return dynSibling(graph, veto.exchangeId, probe) ? 'dynamic_sibling' : 'same_operation'
  }
}

/** Whether the sighting behind `veto` is one of the probe's operation or object. */
function evaluateSighting(
  graph: EvidenceFactGraph,
  scene: VetoScene,
  veto: PublicVetoFact,
  sighting: FactExchange,
): PublicVetoScopeDecision {
  const { probe, anchor, want } = scene
  // recall-f31f77a32d (B): a correlated JSON-RPC batch whose served members never name the target refused it.
  if (
    !veto.linksTruncated &&
    jsonRpcBatchVetoScopedOut(sighting, probe, want, graph.mintedCanaries)
  )
    return scopedOut({ kind: 'batch_member_refused' })
  // recall-53d3ebc908: an untyped anonymous refusal that two absent objects get too.
  const soft = veto.linksTruncated ? null : absentObjectRefusalScopedOut(graph, sighting, want)
  if (soft?.kind === 'scoped_out') return scopedOut({ kind: 'absent_object_refused' })
  if (want !== '' && (veto.objectIds.includes(want) || veto.linksTruncated))
    return soft?.kind === 'undecidable' ? soft : { kind: 'keep_veto', reason: 'object_id_sighted' }
  const meeting = operationMeeting(graph, veto, sighting, scene)
  if (meeting === 'distinct_operation' || meeting === 'dynamic_sibling')
    return scopedOut({ kind: meeting })
  const twin = scopeByExactAnonRefusal(graph, { probe, anchor, sighting }, veto, want)
  if (twin.kind === 'scoped_out')
    return scopedOut({
      kind: 'anon_twin_refused',
      anonRefusalExchangeId: twin.anonRefusalExchangeId,
    })
  if (soft?.kind === 'undecidable') return soft
  return twin.kind === 'undecidable' ? twin : { kind: 'keep_veto', reason: meeting }
}

/** One anonymous sighting `query` had to rule on, and the ruling. */
export interface PublicVetoReading {
  /** The sighting and the probe decode to two transports: only their method and path were compared. */
  readonly crossTransport: boolean
  readonly decision: PublicVetoScopeDecision
}

/** The scope decision of every public sighting `query` must rule on, in graph order (lazy: a reader may stop early). */
export function* evaluatePublicVetoScope(
  graph: EvidenceFactGraph,
  query: PublicAccessVetoQuery,
  overlaps: ServedOperationsOverlap,
): Generator<PublicVetoReading, void, void> {
  const probe = graph.exchangesById.get(query.probeExchangeId)
  if (!probe) return
  const anchor = query.anchorExchangeId
    ? graph.exchangesById.get(query.anchorExchangeId)
    : undefined
  const scene: VetoScene = { probe, anchor, want: normToken(query.targetObjectId), overlaps }
  const early =
    query.afterAnchorOnly && anchor
      ? (f: FactExchange) => sealFactCustodyView([f, anchor])?.before(f, anchor) === true
      : () => false
  for (const veto of graph.publicVetoes) {
    const sighting = graph.exchangesById.get(veto.exchangeId)
    if (sighting === probe || sighting === anchor || veto.origin !== probe.origin) continue
    const crossTransport = veto.transport !== probe.transport
    // A veto fact always names a graph exchange; one that does not is a sighting nobody can scope.
    if (sighting === undefined) {
      yield { crossTransport, decision: { kind: 'keep_veto', reason: 'same_operation' } }
      continue
    }
    if (early(sighting)) continue // QA-55351BC6B
    yield { crossTransport, decision: evaluateSighting(graph, scene, veto, sighting) }
  }
}
