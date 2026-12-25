/**
 * C98 M1a: raw renderings of an explore round's run-wide facts, appended to the round's host `notes` (never the
 * exchange table): the route ledger's in-round / cross-round / cross-worker differentials (`SwarmRouteLedger`) and a one-line
 * round footer of the round's personas and their host-attested role tags. Raw facts only (Harness
 * Law 3): counts and wire values, no directive.
 */
import type {
  ExploreScriptInput,
  ExploreScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from './seam-contracts.ts'
import { callerWorkerIdOf } from './seam-worker-identity.ts'
import type { RouteUniverse } from './swarm-hop-tap.ts'
import type { SwarmFloorPersona } from './swarm-floor.ts'
import type { RouteLedgerDelta, RouteSighting, SwarmRouteLedger } from './swarm-route-ledger.ts'
import type { RouteLedgerFactKind, RouteLedgerRepeat } from './swarm-route-ledger-types.ts'

const sightingOf = (s: RouteSighting): string =>
  `${s.persona} ${s.status}${s.locationTemplate === null ? '' : ` -> ${s.locationTemplate}`} ${s.workerId}:${s.roundId}`

function factLabelOf(kind: RouteLedgerFactKind): string {
  switch (kind) {
    case 'authentication_split':
      return 'authentication status split'
    case 'principal_split':
      return 'principal status split'
    case 'redirect_split':
      return 'status split'
    case 'multi_persona_write':
      return 'multi-persona 2xx write'
    default:
      return assertNever(kind, 'RouteLedgerFactKind')
  }
}

/** `PATCH /api/items/:id: multi-persona 2xx write (admin 200 w1:r1, member 200 w1:r2); ...` (`null`: no fact). */
export function renderRouteLedgerDiff(delta: RouteLedgerDelta): string | null {
  if (delta.facts.length === 0) return null
  return delta.facts
    .map(f => {
      return `${f.method} ${f.pathTemplate}: ${factLabelOf(f.kind)} (${f.sightings.map(sightingOf).join(', ')})`
    })
    .join('; ')
}

/** Raw round footer facts: the round's personas, their host-attested role tags and its repeats of earlier rounds. */
export interface RoundRawFacts {
  readonly roundId: string
  readonly personas: readonly string[]
  readonly roleTags: readonly string[]
  /** The universes its sends reached, host-attested (`[]`: none attested, no field rendered). */
  readonly universes: readonly RouteUniverse[]
  readonly seenBefore: readonly RouteLedgerRepeat[]
}

const listOrNone = (xs: readonly string[]): string => (xs.length > 0 ? xs.join(',') : 'none')

/** ` · seen_before=GET /api/b (member 403 w1:r1); ...`: where each repeated answer was first drawn (`''`: none). */
const renderSeenBefore = (rows: readonly RouteLedgerRepeat[]): string =>
  rows.length === 0
    ? ''
    : ` · seen_before=${rows.map(r => `${r.op} (${r.firstSightings.map(sightingOf).join(', ')})`).join('; ')}`

/** `[r2 facts] personas=member · role_tags=none · universe=fork` (raw facts only: no count of absent cells, no placeholder command). */
export function renderRoundRawFacts(f: RoundRawFacts): string {
  const head = `[${f.roundId} facts] personas=${listOrNone(f.personas)} · role_tags=${listOrNone(f.roleTags)}`
  const universe = f.universes.length === 0 ? '' : ` · universe=${f.universes.join(',')}`
  return `${head}${universe}${renderSeenBefore(f.seenBefore)}`
}

/**
 * Fold one finished explore round into the run's route ledger and append its raw facts to the round's host notes.
 * A round without a host archive binding has no round id or run plane: counted, returned unchanged.
 */
export function foldExploreRound(o: {
  readonly ledger: SwarmRouteLedger
  readonly input: ExploreScriptInput
  readonly outcome: ExploreScriptOutcome
  readonly personas: readonly SwarmFloorPersona[]
  readonly sessionWorkerId: string
  readonly counter: (name: string) => void
}): ExploreScriptOutcome {
  const { archive } = o.input
  if (archive === undefined) {
    o.counter('route_ledger.round_unbound')
    return o.outcome
  }
  const roundId = archive.runTag
  const delta = o.ledger.foldExplore({
    workerId: callerWorkerIdOf(o.input.caller, o.sessionWorkerId),
    roundId,
    exchanges: o.outcome.exchanges,
    personaCount: o.personas.length,
    plane: archive.shared.dir,
  })
  const personas = [...new Set(o.outcome.exchanges.map(ex => ex.persona))]
  const roleOf = new Map(o.personas.map(p => [p.id, p.role]))
  const roleTags = [...new Set(personas.flatMap(p => roleOf.get(p) ?? []))]
  const diff = renderRouteLedgerDiff(delta)
  const footer = renderRoundRawFacts({
    roundId,
    personas,
    roleTags,
    universes: delta.universes,
    seenBefore: delta.seenBefore,
  })
  return {
    ...o.outcome,
    ...(delta.prior.length > 0 ? { prior: delta.prior } : {}),
    notes: [
      ...o.outcome.notes,
      ...(diff === null ? [] : [{ label: 'host.route_ledger', detail: diff }]),
      { label: 'host.round_facts', detail: footer },
    ],
  }
}
