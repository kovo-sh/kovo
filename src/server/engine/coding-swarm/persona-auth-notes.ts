/**
 * Persona auth health notes of the coding-swarm run (split from `coordinator-engine.ts`): ONE host board system alert
 * per persona health TRANSITION from the broker's run-keyed persona auth health feed, plus each persona's latest health
 * kind for the `$0` custody preflight (`personaAuthPreflight`) and the host summary.
 */
import {
  personaAuthHealthFeed,
  type PersonaAuthHealthEvent,
} from '../../boundary/transport/persona-auth-custody.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmBoard } from './swarm-board.ts'
import type { MinimalSwarmRuntime } from './worker-loop.ts'

/** The board author of every persona health alert (the engine's host id). */
const PERSONA_AUTH_ALERT_AUTHOR = 'host'

/** The ONE board system alert of a persona health transition. */
function renderPersonaAuthNote(e: PersonaAuthHealthEvent): string {
  switch (e.kind) {
    case 'degraded':
      return (
        `[auth_degraded] persona=${e.persona} generation=${e.generation} reason=${e.reason}: its session is confirmed ` +
        'dead (its known-good liveness endpoint answers 401/419/440, or its re-login failed) and could not be healed; ' +
        'its sends are refused pre-wire (`persona_degraded`, retried once per refresh interval) and any 401 it got is ' +
        'NOT authorization evidence.'
      )
    case 'healed':
      return `[auth_healed] persona=${e.persona} generation=${e.generation} via=${e.via}: its session is live again.`
    default:
      return assertNever(e, 'PersonaAuthHealthEvent')
  }
}

export interface PersonaAuthNotesBinding {
  /** Unsubscribe from the run's persona auth health feed (idempotent). */
  unbind(): void
  /** Personas whose latest health event (highest generation) is `degraded`. */
  degradedActive(): number
  /** Each persona's latest health kind (read by the `$0` custody preflight). */
  health(): ReadonlyMap<string, PersonaAuthHealthEvent['kind']>
}

/**
 * Post ONE host system alert (delivered to every worker's scoped view) per persona health TRANSITION from the broker's
 * run-keyed persona auth health feed (`broker.persona_auth.degraded` / `.healed`) and track each persona's latest
 * health state. A transition is a newer generation or a kind flip at the same generation (an isolated heal keeps the
 * generation, so degrade -> heal -> degrade repeats one generation); a re-published duplicate or an older generation
 * never posts. A runtime without a run id has no feed.
 */
export function bindPersonaAuthNotes(
  srt: MinimalSwarmRuntime,
  board: SwarmBoard,
  counter: (name: string, delta?: number) => void,
): PersonaAuthNotesBinding {
  if (srt.runId === undefined) {
    counter('persona_auth.feed_unbound')
    return { unbind: () => undefined, degradedActive: () => 0, health: () => new Map() }
  }
  const latest = new Map<string, { generation: number; kind: PersonaAuthHealthEvent['kind'] }>()
  const unbind = personaAuthHealthFeed.subscribe(srt.runId, event => {
    const prior = latest.get(event.persona)
    if (prior !== undefined && !personaHealthTransition(prior, event)) return
    latest.set(event.persona, { generation: event.generation, kind: event.kind })
    counter(`persona_auth.${event.kind}`)
    board.postSystemAlert(PERSONA_AUTH_ALERT_AUTHOR, renderPersonaAuthNote(event))
  })
  return {
    unbind,
    degradedActive: () => [...latest.values()].filter(s => s.kind === 'degraded').length,
    health: () => new Map([...latest].map(([persona, s]) => [persona, s.kind])),
  }
}

function personaHealthTransition(
  prior: { readonly generation: number; readonly kind: PersonaAuthHealthEvent['kind'] },
  event: PersonaAuthHealthEvent,
): boolean {
  if (event.generation !== prior.generation) return event.generation > prior.generation
  return event.kind !== prior.kind
}
