/**
 * Run-keyed persona auth health (split out of `persona-auth-custody.ts`): the `broker.persona_auth.degraded` /
 * `.healed` events the custody publishes and engines render as `[auth_degraded]` / `[auth_healed]` board notes.
 */
import { RunKeyedFeed } from './run-keyed-feed.ts'

export type PersonaHealVia =
  | 'refresh'
  | 'remint'
  | 'rotation_escrow'
  | 'liveness_success'
  | 'isolated_relogin'
export type PersonaAuthHealthEvent =
  | {
      readonly kind: 'degraded'
      readonly persona: string
      readonly generation: number
      readonly reason: string
    }
  | {
      readonly kind: 'healed'
      readonly persona: string
      readonly generation: number
      readonly via: PersonaHealVia
    }

/** Run-keyed persona auth health feed (`broker.persona_auth.degraded` / `.healed`) engines subscribe to by run id. */
export const personaAuthHealthFeed = new RunKeyedFeed<PersonaAuthHealthEvent>()
