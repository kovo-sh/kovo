/**
 * Which sealed effects show a principal hold more than the application had allowed it, and so what an acquittal of each has
 * to cite. Read off the witness alone: nothing else of the review says it a second time.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { MintedCredentialReachWitness } from '../../core/ports/sealed-effect-witness.ts'
import type { LiveEffectWitness } from './thin-wire-effect.ts'
import type { AcquittalObligation } from './verdict-facts-shared.ts'

type AuthorityGainWitness = Extract<LiveEffectWitness, { readonly kind: 'authority_gain' }>

/** What was refused before the probe and granted through it: to a principal, or to the holder of a credential it issued. */
type EscalatedEffectWitness =
  | Exclude<AuthorityGainWitness, { readonly change: 'read_withdrawn' }>
  | MintedCredentialReachWitness

function isEscalated(effect: LiveEffectWitness): effect is EscalatedEffectWitness {
  switch (effect.kind) {
    case 'authority_gain':
      // Another principal lost a read: nobody holds more.
      return effect.change !== 'read_withdrawn'
    case 'minted_credential_reach':
      return true
    case 'disclosure':
    case 'state_delta':
    case 'credential_takeover':
    case 'stored_sink_execution':
      return false
    default:
      return assertNever(effect, 'LiveEffectWitness')
  }
}

export const acquittalObligationOf = (effect: LiveEffectWitness): AcquittalObligation =>
  isEscalated(effect) ? 'privilege_ceiling' : 'operation_grant'
