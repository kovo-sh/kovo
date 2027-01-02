/**
 * A proof round as the AuthZ cores read it (`layer: verify`, sync, zero sends): every recorded hop on one attested fork
 * of the frozen `S_0`, or on a live target that can never fork (`live-universe.ts`), as one sighting ledger over one
 * sealed view. A round whose universe the host cannot attest whole has no such reading (`null`): the cores never see it
 * and the round keeps its own settlement.
 */
import { attestedForkIds } from '../../../core/ids/state-plane.ts'
import type { StateUniverse } from '../../../kernel/authz/types.ts'
import type { PolicyOpenReason } from '../../../kernel/authz/composite-authz-adapter.ts'
import type {
  DbRowDiffBracket,
  DbRowDiffStageInput,
  HostCanary,
} from '../../../kernel/causal/db-row-diff-types.ts'
import { sealLiveEvidenceView } from '../../../kernel/evidence-view/seal.ts'
import type { EvidenceView } from '../../../kernel/evidence-view/types.ts'
import { buildEvidenceFactGraph } from '../../../kernel/fact-graph/builder.ts'
import { publicVetoReadings } from '../../../kernel/fact-graph/predicates.ts'
import type { EvidenceFactGraph, RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import type { SightingExchange } from '../../../kernel/support/first-sight.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../../kernel/support/typed-outcome.ts'
import { sealRoundSightings, type SealedSighting } from '../prove-auto-infer.ts'
import { hostCanaryLeafOf, hostCanaryOf } from '../prove-db-bracket-scope.ts'
import { buildDbRowDiffBracket } from '../prove-db-row-bracket.ts'
import { sealForkIsolationAttestation, type ForkIsolationFacts } from '../prove-fork-isolation.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { evidenceFactLog } from '../prove-host-ports.ts'
import { probeSlotOf } from '../prove-probe-tag.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { authzRoundFacts, sealRoundEnvelope } from '../prove-round-envelope.ts'
import type { RoundState } from '../prove-round-state.ts'
import { canonicalLiveUniverseOf, liveWitnessOf } from './live-universe.ts'

/** Live counter: rounds whose whole wire is one attested fork's (`sealForkIsolationAttestation` -> the AuthZ cores). */
export const AUTHZ_UNIVERSE_ATTESTED = 'coding_prove.authz.hermetic_universe_sealed'
/** Live counter: live rounds of a target that can never fork, sealed with their sibling control and quiet window. */
export const AUTHZ_LIVE_UNIVERSE_ATTESTED = 'coding_prove.authz.canonical_live_universe_sealed'

/** Live counter: anonymous sightings on the probe's origin whose request decodes to another transport than its own. */
export const PUBLIC_VETO_CROSS_TRANSPORT = 'kernel.public_veto.cross_transport_checked'
/** Live counter: anonymous sightings on the probe's address scoped out by its refused exact anonymous replay. */
export const PUBLIC_VETO_ANON_TWIN = 'kernel.public_veto.anon_twin_scoped_out'

export interface AttestedRound {
  readonly view: EvidenceView
  /** The exact fact inputs `view` was sealed over, in host send order: what a capsule of the round records. */
  readonly rawExchanges: readonly RawFactExchangeInput[]
  readonly universe: StateUniverse
  /** Every hop of the round in host send order. */
  readonly hops: readonly SealedSighting[]
  readonly ledger: readonly SightingExchange[]
  readonly probe: SealedSighting
  /** Whether the hop's decoded operation only reads (a GraphQL query `POST` does; an undecodable one does not). */
  readonly isRead: (hop: SealedSighting) => boolean
  /** The draws of the round's host canaries, oldest first. */
  readonly canaries: readonly HostCanary[]
  /** The same canaries as an app stores them, whole. */
  readonly canaryLeaves: readonly HostCanary[]
  /** The signed DB bracket the host closed around this probe, on the arms this very view seals (`null`: none). */
  readonly dbWrite: DbWriteStage | null
}

/** A DB bracket as the row-diff stage judges it. */
export interface DbWriteStage {
  readonly bracket: DbRowDiffBracket
  readonly stage: Omit<DbRowDiffStageInput, 'bracket'>
}

/** What a builder made of the round: a core's input, a policy no wire control settles, or no claim of that core. */
export type AuthzCoreBuild<I> =
  | { readonly kind: 'input'; readonly input: I }
  | { readonly kind: 'effect_policy_open'; readonly reason: PolicyOpenReason }
  | { readonly kind: 'not_applicable'; readonly reason: string }

/** The round sealed as every authz kernel reads it: its credentials are the broker's attested fingerprints. */
function roundProjectionOf(
  core: ProveHostCore,
  state: RoundState,
  exchanges: readonly RecordedProveExchange[],
): Pick<AttestedRound, 'rawExchanges'> & {
  readonly graph: EvidenceFactGraph
  readonly p: FactEvidenceProjection | null
} {
  // A reading of its own, not a settlement: it counts no sealed envelope.
  const envelope = sealRoundEnvelope({ ...core, onCounter: () => {} }, state)
  const { mintedCanaries } = envelope
  // The absent-object controls are the tenancy kernels' own reading of a round; no fact graph (so no view) holds them.
  const rawExchanges = authzRoundFacts(envelope, exchanges).map(
    ({ absentAnonControls: _unread, ...fact }): RawFactExchangeInput => fact,
  )
  const graph = buildEvidenceFactGraph({ exchanges: rawExchanges, mintedCanaries })
  return { rawExchanges, graph, p: projectFactEvidence(graph.exchanges, sealLiveEvidenceView) }
}

/** Counts how the kernel's public-access veto scopes the round's anonymous sightings (telemetry, no verdict input). */
export function countPublicVetoScopes(
  graph: EvidenceFactGraph,
  probeExchangeId: string,
  onCounter: ProveHostCore['onCounter'],
): void {
  for (const { crossTransport, decision } of publicVetoReadings(graph, { probeExchangeId })) {
    if (crossTransport) onCounter?.(PUBLIC_VETO_CROSS_TRANSPORT)
    if (decision.kind === 'scoped_out' && decision.witness.kind === 'anon_twin_refused')
      onCounter?.(PUBLIC_VETO_ANON_TWIN)
  }
}

/** The round's armed DB write bracket on the arms `p` seals (`null`: none, or one of its arms is not sealed here). */
function dbWriteOf(
  state: RoundState,
  p: FactEvidenceProjection,
  hops: readonly SealedSighting[],
  probe: SealedSighting,
): DbWriteStage | null {
  const { armed, signingKey } = state.dbRowSnapshots
  if (armed === null || armed.bracket.probeId !== probe.ex.exchangeId) return null
  const bracket = buildDbRowDiffBracket(state, armed.bracket)
  const byId = new Map(p.facts.map(f => [f.exchangeId, p.arm(f)]))
  const armsOf = (ids: readonly string[]): readonly CustodyArm[] | null => {
    const arms = ids.flatMap(id => byId.get(id) ?? [])
    return arms.length === ids.length ? arms : null
  }
  const round = armsOf(hops.map(h => h.ex.exchangeId))
  const cited = armsOf([probe.ex.exchangeId, ...armed.bracket.controlIds])
  if (bracket === null || round === null || cited === null) return null
  const [probed, ...controls] = cited
  const { victimTenancy } = armed
  // The universe served nothing but this round, so the round is the whole run the bracket is judged beside.
  const stage = { p, probe: probed!, controls, round, run: round, victimTenancy, signingKey }
  return { bracket, stage }
}

/** The fork seal an AuthZ core may read (`null`: refused, or no exchange rode a session to judge access by). */
function authzForkOf(round: ForkIsolationFacts) {
  const fork = sealForkIsolationAttestation(round)
  if (fork.kind === 'refused') return null
  const { sessionCustody } = fork
  return sessionCustody === 'anonymous_only' ? null : { ...fork, sessionCustody }
}

export function sealAttestedRound(core: ProveHostCore, state: RoundState): AttestedRound | null {
  const fork = authzForkOf(state)
  const slot = probeSlotOf(state.exchanges)
  if (fork === null && liveWitnessOf(state) === null) return null
  if (slot.kind !== 'one') return null
  const sentAt = (id: string): number => state.hostClock.byId.get(id)?.sentOrder ?? 0
  const inOrder = [...state.exchanges].sort((a, b) => sentAt(a.exchangeId) - sentAt(b.exchangeId))
  const { rawExchanges, graph, p } = roundProjectionOf(core, state, inOrder)
  const hops = p && sealRoundSightings(evidenceFactLog(core.evidence) ?? null, inOrder, p.view)
  const probe = hops?.find(h => h.ex === slot.probe)
  if (!p || !hops || !probe) return null
  countPublicVetoScopes(graph, slot.probe.exchangeId, core.onCounter)
  const { view } = p
  const isRead = (h: SealedSighting): boolean => {
    const operation = view.decodedOperation(h.at.ref)
    return operation.ok && operation.value.isReadOperation
  }
  const ledger = hops.map(h => h.at)
  const universe: StateUniverse | null =
    fork !== null
      ? {
          kind: 'hermetic_s0_fork',
          ...attestedForkIds(fork),
          ...{ heapEpoch: fork.heapEpoch, sessionCustody: fork.sessionCustody },
          ledgerDispatches: ledger.map(x => x.ref),
        }
      : canonicalLiveUniverseOf(core, state, hops, probe, isRead)
  if (universe === null) return null
  core.onCounter?.(
    universe.kind === 'canonical_live' ? AUTHZ_LIVE_UNIVERSE_ATTESTED : AUTHZ_UNIVERSE_ATTESTED,
  )
  return {
    ...{ view, rawExchanges, isRead, universe, hops, ledger, probe },
    canaries: state.canaries.flatMap(c => hostCanaryOf(c.plaintext) ?? []),
    canaryLeaves: state.canaries.flatMap(c => hostCanaryLeafOf(c.plaintext) ?? []),
    dbWrite: dbWriteOf(state, p, hops, probe),
  }
}
