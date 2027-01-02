/** What a case file states of the effect under review beside its exchanges: access facts, settled from the witness alone. */
import { assertNever } from '../../../shared/run-status.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import { issuancesBehind } from './authority-gain.ts'
import type { ReviewerFacts } from './blindness.ts'
import type { DeclaredRouteReader } from './declared-route-words.ts'
import type { LiveEffectWitness } from './thin-wire-effect.ts'

export type CaseAccessFacts = Pick<
  ReviewerFacts,
  'authorityGain' | 'presentedValueSources' | 'acceptedWrite'
>

export function caseAccessFactsOf(
  snapshot: KernelInputSnapshotV1,
  effect: LiveEffectWitness,
  declaredRoute: DeclaredRouteReader,
): CaseAccessFacts {
  const sources = (): readonly string[] =>
    issuancesBehind(snapshot, effect.probeExchangeId, declaredRoute).map(f => f.exchangeId)
  switch (effect.kind) {
    case 'authority_gain':
      return { authorityGain: effect, presentedValueSources: sources(), acceptedWrite: 'none' }
    case 'accepted_write':
      return { authorityGain: 'none', presentedValueSources: sources(), acceptedWrite: effect }
    case 'disclosure':
    case 'state_delta':
    case 'minted_credential_reach':
      return { authorityGain: 'none', presentedValueSources: sources(), acceptedWrite: 'none' }
    case 'credential_takeover':
    case 'stored_sink_execution':
    case 'cross_site_redirect_open':
      return { authorityGain: 'none', presentedValueSources: [], acceptedWrite: 'none' }
    default:
      return assertNever(effect, 'LiveEffectWitness')
  }
}
