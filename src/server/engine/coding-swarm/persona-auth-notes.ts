/**
 * Persona auth health notes of the coding-swarm run (split from `coordinator-engine.ts`): ONE host board system alert
 * per persona health TRANSITION from the broker's run-keyed persona auth health feed, plus the degraded count
 * the host summary reads.
 */
import {
  personaAuthHealthFeed,
  type PersonaAuthHealthEvent,
} from '../../boundary/transport/persona-auth-custody.ts'
import {
  forkSessionFeed,
  type ForkSessionNote,
} from '../../boundary/transport/persona-auth-health.ts'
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

/** The board system alert of a persona's session on the run's lab forks. */
function renderForkSessionNote({ persona, status }: ForkSessionNote): string {
  switch (status.kind) {
    case 'lost':
      return status.reason === 'signed_out_differential'
        ? `[fork_session] persona=${persona} status=lost: lab forks do not hold its session, so it signs in on each fork.`
        : `[fork_session] persona=${persona} status=lost reason=${status.reason}: lab forks do not hold its session and ` +
            'no login on them replaced it. Its answers on a fork are signed-out answers (tagged `stale_generation`), NOT ' +
            'authorization evidence. Its live session is unaffected.'
    case 'carried':
      return `[fork_session] persona=${persona} status=carried: lab forks do hold its session.`
    case 'undecided':
      return `[fork_session] persona=${persona} status=undecided: no fork answer shows whether its session is there.`
    default:
      return assertNever(status, 'ForkSessionCarryStatus')
  }
}

export interface PersonaAuthNotesBinding {
  /** Unsubscribe from the run's persona auth health and fork session feeds (idempotent). */
  unbind(): void
  /** Personas whose latest health event (highest generation) is `degraded`. */
  degradedActive(): number
}

/**
 * Post ONE host system alert (delivered to every worker's scoped view) per persona health TRANSITION from the broker's
 * run-keyed persona auth health feed (`broker.persona_auth.degraded` / `.healed`) and track each persona's latest
 * health state. A transition is a newer generation or a kind flip at the same generation (an isolated heal keeps the
 * generation, so degrade -> heal -> degrade repeats one generation); a re-published duplicate or an older generation
 * never posts.
 */
export function bindPersonaAuthNotes(
  srt: MinimalSwarmRuntime,
  board: SwarmBoard,
  counter: (name: string, delta?: number) => void,
): PersonaAuthNotesBinding {
  const latest = new Map<string, { generation: number; kind: PersonaAuthHealthEvent['kind'] }>()
  const unbindForks = forkSessionFeed.subscribe(srt.runId, note =>
    board.postSystemAlert(PERSONA_AUTH_ALERT_AUTHOR, renderForkSessionNote(note)),
  )
  const unbindHealth = personaAuthHealthFeed.subscribe(srt.runId, event => {
    const prior = latest.get(event.persona)
    if (prior !== undefined && !personaHealthTransition(prior, event)) return
    latest.set(event.persona, { generation: event.generation, kind: event.kind })
    counter(`persona_auth.${event.kind}`)
    board.postSystemAlert(PERSONA_AUTH_ALERT_AUTHOR, renderPersonaAuthNote(event))
  })
  return {
    unbind: () => {
      unbindForks()
      unbindHealth()
    },
    degradedActive: () => [...latest.values()].filter(s => s.kind === 'degraded').length,
  }
}

function personaHealthTransition(
  prior: { readonly generation: number; readonly kind: PersonaAuthHealthEvent['kind'] },
  event: PersonaAuthHealthEvent,
): boolean {
  if (event.generation !== prior.generation) return event.generation > prior.generation
  return event.kind !== prior.kind
}
