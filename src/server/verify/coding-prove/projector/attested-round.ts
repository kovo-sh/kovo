/**
 * A proof round as the AuthZ cores read it (`layer: verify`, sync, zero sends): every recorded hop on one attested fork
 * of the frozen `S_0`, as one sighting ledger over one sealed view. A round that ran live, or whose fork the host cannot
 * attest whole, has no such reading (`null`): the cores never see it and the round keeps its own settlement.
 */
import { attestedForkIds } from '../../../core/ids/state-plane.ts'
import type { StateUniverse } from '../../../kernel/authz/types.ts'
import type { PolicyOpenReason } from '../../../kernel/authz/composite-authz-adapter.ts'
import type { HostCanary } from '../../../kernel/causal/db-row-diff-types.ts'
import { sealLiveEvidenceView } from '../../../kernel/evidence-view/seal.ts'
import type { EvidenceView } from '../../../kernel/evidence-view/types.ts'
import { buildEvidenceFactGraph } from '../../../kernel/fact-graph/builder.ts'
import type { SightingExchange } from '../../../kernel/support/first-sight.ts'
import { projectFactEvidence } from '../../../kernel/support/typed-outcome.ts'
import { sealRoundSightings, type SealedSighting } from '../prove-auto-infer.ts'
import { hostCanaryLeafOf, hostCanaryOf } from '../prove-db-bracket-scope.ts'
import { sealForkIsolationAttestation } from '../prove-fork-isolation.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { evidenceFactLog } from '../prove-host-ports.ts'
import { probeSlotOf } from '../prove-probe-tag.ts'
import { isHttp2xx } from '../prove-request-targets.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { authzRoundFacts, sealRoundEnvelope } from '../prove-round-envelope.ts'
import type { RoundState } from '../prove-round-state.ts'

/** Live counter: rounds whose whole wire is one attested fork's (`sealForkIsolationAttestation` -> the AuthZ cores). */
export const AUTHZ_UNIVERSE_ATTESTED = 'coding_prove.authz.hermetic_universe_sealed'

export interface AttestedRound {
  readonly view: EvidenceView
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
}

/** What a builder made of the round: a core's input, a policy no wire control settles, or no claim of that core. */
export type AuthzCoreBuild<I> =
  | { readonly kind: 'input'; readonly input: I }
  | { readonly kind: 'effect_policy_open'; readonly reason: PolicyOpenReason }
  | { readonly kind: 'not_applicable'; readonly reason: string }

/** The round sealed as every authz kernel reads it: its credentials are the broker's attested fingerprints. */
function roundViewOf(
  core: ProveHostCore,
  state: RoundState,
  exchanges: readonly RecordedProveExchange[],
): EvidenceView | null {
  // A reading of its own, not a settlement: it counts no sealed envelope.
  const envelope = sealRoundEnvelope({ ...core, onCounter: () => {} }, state)
  const { mintedCanaries } = envelope
  const graph = buildEvidenceFactGraph({
    exchanges: authzRoundFacts(envelope, exchanges),
    mintedCanaries,
  })
  return projectFactEvidence(graph.exchanges, sealLiveEvidenceView)?.view ?? null
}

export function sealAttestedRound(core: ProveHostCore, state: RoundState): AttestedRound | null {
  const fork = sealForkIsolationAttestation(state)
  const slot = probeSlotOf(state.exchanges)
  if (fork.kind === 'refused' || slot.kind !== 'one') return null
  const sentAt = (id: string): number => state.hostClock.byId.get(id)?.sentOrder ?? 0
  const inOrder = [...state.exchanges].sort((a, b) => sentAt(a.exchangeId) - sentAt(b.exchangeId))
  const view = roundViewOf(core, state, inOrder)
  const hops = view && sealRoundSightings(evidenceFactLog(core.evidence) ?? null, inOrder, view)
  const probe = hops?.find(h => h.ex === slot.probe)
  if (!view || !hops || !probe) return null
  core.onCounter?.(AUTHZ_UNIVERSE_ATTESTED)
  const ledger = hops.map(h => h.at)
  const { heapEpoch, sessionCustody } = fork
  return {
    view,
    isRead: h => {
      const operation = view.decodedOperation(h.at.ref)
      return operation.ok && operation.value.isReadOperation
    },
    universe: {
      kind: 'hermetic_s0_fork',
      ...attestedForkIds(fork),
      ...{ heapEpoch, sessionCustody, ledgerDispatches: ledger.map(x => x.ref) },
    },
    ...{ hops, ledger, probe },
    canaries: state.canaries.flatMap(c => hostCanaryOf(c.plaintext) ?? []),
    canaryLeaves: state.canaries.flatMap(c => hostCanaryLeafOf(c.plaintext) ?? []),
  }
}

type Requested = Pick<SealedSighting['ex'], 'method' | 'pathAndQuery' | 'requestBody'>

/** The address with every escape and empty / `.` segment read out: two spellings of one path agree on it. */
function plainAddress(pathAndQuery: string): string {
  const [path = '', ...query] = pathAndQuery.split('?')
  const segments = path.split('/').map(s => {
    try {
      return decodeURIComponent(s)
    } catch (err) {
      if (err instanceof URIError) return s
      throw err
    }
  })
  return JSON.stringify([segments.filter(s => s !== '' && s !== '.'), query])
}
/** One method on one address, whatever the spelling and the body. */
export const sameAddress = (a: Requested, b: Requested): boolean =>
  a.method === b.method && plainAddress(a.pathAndQuery) === plainAddress(b.pathAndQuery)
export const sameWire = (a: Requested, b: Requested): boolean =>
  a.method === b.method &&
  a.pathAndQuery === b.pathAndQuery &&
  (a.requestBody ?? null) === (b.requestBody ?? null)

export const served = ({ ex }: SealedSighting): boolean => isHttp2xx(ex.status)
export const isAnon = ({ at }: SealedSighting): boolean => at.principal === null
export const sameActor = (a: SealedSighting, b: SealedSighting): boolean =>
  a.at.principal !== null && a.at.principal === b.at.principal

/** The last hop before, and the first after, `pivot` that `test` picks. */
export function around(
  hops: readonly SealedSighting[],
  pivot: SealedSighting,
  test: (h: SealedSighting) => boolean,
): { readonly before: SealedSighting | undefined; readonly after: SealedSighting | undefined } {
  const at = hops.indexOf(pivot)
  return { before: hops.slice(0, at).findLast(test), after: hops.slice(at + 1).find(test) }
}
