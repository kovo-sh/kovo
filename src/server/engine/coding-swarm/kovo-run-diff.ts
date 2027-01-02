/**
 * C98 M1a: raw renderings of an explore round's run-wide facts, appended to the round's host `notes` (never the
 * exchange table): the route ledger's in-round / cross-round / cross-worker differentials (`RunSurfaceAdapter`) and a one-line
 * round footer of the round's personas and their host-attested role tags. Raw facts only (Harness
 * Law 3): counts and wire values, no directive.
 */
import type {
  ExploreScriptInput,
  ExploreScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from './seam-contracts.ts'
import { oobCallbackAnomaliesOf } from './kovo-run-explore-sensors.ts'
import { callerWorkerIdOf } from './seam-worker-identity.ts'
import type { RouteUniverse } from './swarm-hop-tap.ts'
import type { SwarmFloorPersona } from './swarm-floor.ts'
import type { SurfaceAnswer } from '../../core/coverage/surface-ledger-types.ts'
import { isRedirect } from './mounted-source-spelling.ts'
import type { RouteLedgerDelta, RunSurfaceAdapter } from './seam-surface-adapter.ts'
import type { RouteLedgerFactKind } from './seam-surface-anomaly.ts'
import type { SinkLanding } from '../../verify/coding-prove/prove-markup-trace.ts'

const sightingOf = (s: SurfaceAnswer): string =>
  `${s.persona} ${s.status}${s.locationTemplate === null ? '' : ` -> ${s.locationTemplate}`} ${s.workerId}:${s.roundId}`

function factLabelOf(kind: RouteLedgerFactKind, sightings: readonly SurfaceAnswer[]): string {
  switch (kind) {
    case 'authentication_split':
      return 'authentication status split'
    case 'principal_split':
      return 'principal status split'
    case 'anon_2xx_write':
    case 'anon_prg_write':
      return kind
    case 'multi_persona_write':
      return sightings.some(s => isRedirect(s.status))
        ? 'multi-persona write'
        : 'multi-persona 2xx write'
    default:
      return assertNever(kind, 'RouteLedgerFactKind')
  }
}

/** `PATCH /api/items/:id: multi-persona 2xx write (admin 200 w1:r1, member 200 w1:r2); ...` (`null`: no fact). */
export function renderRouteLedgerDiff(delta: RouteLedgerDelta): string | null {
  if (delta.facts.length === 0) return null
  return delta.facts
    .map(f => {
      return `${f.route}: ${factLabelOf(f.kind, f.sightings)} (${f.sightings.map(sightingOf).join(', ')})`
    })
    .join('; ')
}

/** Raw round footer facts: the round's personas and their host-attested role tags. */
export interface RoundRawFacts {
  readonly roundId: string
  readonly personas: readonly string[]
  readonly roleTags: readonly string[]
  /** The universes its sends reached, host-attested (`[]`: none attested, no field rendered). */
  readonly universes: readonly RouteUniverse[]
}

const listOrNone = (xs: readonly string[]): string => (xs.length > 0 ? xs.join(',') : 'none')

/** `[r2 facts] personas=member · role_tags=none · universe=fork` (raw facts only: no count of absent cells, no placeholder command). */
export function renderRoundRawFacts(f: RoundRawFacts): string {
  const head = `[${f.roundId} facts] personas=${listOrNone(f.personas)} · role_tags=${listOrNone(f.roleTags)}`
  const universe = f.universes.length === 0 ? '' : ` · universe=${f.universes.join(',')}`
  return `${head}${universe}`
}

/** What a landing names beside its page: a JSON answer's field path, or that only the rendered page showed it. */
function placeLabelOf(context: SinkLanding['context']): string {
  switch (context.kind) {
    case 'json_field':
      return ` ${context.path}`
    case 'dom':
      return ' rendered_dom'
    case 'text':
    case 'raw_text':
    case 'markup':
    case 'attribute':
    case 'json':
      return ''
    default:
      return assertNever(context, 'SinkLanding context')
  }
}

/** `PATCH /api/me bio -> GET /team viewer=bob excerpt=`<td>[mint]&lt;</td>``: raw page bytes, no judgement of them. */
function renderSinkLanding(l: SinkLanding): string {
  const earlier = l.presentBeforeWrite ? ' present_before_write' : ''
  const at = placeLabelOf(l.context)
  const head = `${l.writeOp} ${l.field} -> ${l.sinkMethod} ${l.sinkPage}${at} viewer=${l.viewer ?? 'anonymous'}${earlier}`
  return `${head} excerpt=\`${l.excerpt}\``
}

/**
 * Fold one finished explore round into the run's route ledger and append its raw facts to the round's host notes.
 * A round without a host archive binding has no round id or run plane: counted, returned unchanged.
 */
export function foldExploreRound(o: {
  readonly ledger: RunSurfaceAdapter
  readonly input: ExploreScriptInput
  readonly outcome: ExploreScriptOutcome
  readonly personas: readonly SwarmFloorPersona[]
  /** The run's marker landings; the round shows those it holds an end of: a page it read, or a write another round's read showed. */
  readonly landings: readonly SinkLanding[]
  readonly sessionWorkerId: string
  readonly counter: (name: string) => void
}): ExploreScriptOutcome {
  o.ledger.noteSinkLandings(o.landings)
  const { archive } = o.input
  if (archive === undefined) {
    o.counter('route_ledger.round_unbound')
    return o.outcome
  }
  const roundId = archive.runTag
  const workerId = callerWorkerIdOf(o.input.caller, o.sessionWorkerId)
  const delta = o.ledger.foldExplore({
    workerId,
    roundId,
    exchanges: o.outcome.exchanges,
    personaCount: o.personas.length,
    plane: archive.shared.dir,
  })
  o.ledger.foldCallbacks(oobCallbackAnomaliesOf(o.outcome.sensors, { workerId, roundId }))
  const personas = [...new Set(o.outcome.exchanges.map(ex => ex.persona))]
  const roleOf = new Map(o.personas.map(p => [p.id, p.role]))
  const roleTags = [...new Set(personas.flatMap(p => roleOf.get(p) ?? []))]
  const diff = renderRouteLedgerDiff(delta)
  const own = new Set(o.outcome.exchanges.map(ex => ex.exchangeId))
  const landed = o.landings.filter(l => own.has(l.sinkExchangeId) || own.has(l.writeExchangeId))
  const footer = renderRoundRawFacts({
    roundId,
    personas,
    roleTags,
    universes: delta.universes,
  })
  return {
    ...o.outcome,
    ...(delta.prior.length > 0 ? { prior: delta.prior } : {}),
    notes: [
      ...o.outcome.notes,
      ...(diff === null ? [] : [{ label: 'host.route_ledger', detail: diff }]),
      ...landed.map(l => ({ label: 'host.sink_trace', detail: renderSinkLanding(l) })),
      { label: 'host.round_facts', detail: footer },
    ],
  }
}
