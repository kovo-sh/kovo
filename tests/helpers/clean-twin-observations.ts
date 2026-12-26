/** The kernel observations the clean-twin obligation suites judge: one per verdict, and every way to reach none. */
import { observe, refusal, type Observation } from '../../scripts/lib/clean-twin-obligation.mts'

export const yes: Observation = { kind: 'confirmed', citations: ['probe'] }
export const no: Observation = { kind: 'rejected', guard: 'guard_a' }
export const NO_VERDICT: readonly Observation[] = [
  observe('stage', () => {
    throw new TypeError('boom')
  }),
  { kind: 'unsupported', reason: 'no hydrator' },
  refusal('stage', 'causal_spec_malformed'),
]
