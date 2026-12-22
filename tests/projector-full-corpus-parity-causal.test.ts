/**
 * DJBLH W1-A1 projector parity, causal shard A: every `causalSealerPins` corpus pin of every
 * `kernel.evaluateCausalProof` projector family except `small_domain_transition` (shard B,
 * `projector-full-corpus-parity-causal-small-domain.test.ts`) settles to the reference causal KIS
 * (`tests/helpers/causal-projector-parity.ts`).
 */
import { describeCausalParity } from './helpers/causal-projector-parity.ts'

describeCausalParity(family => family !== 'small_domain_transition')
