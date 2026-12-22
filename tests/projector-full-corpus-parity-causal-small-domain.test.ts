/**
 * DJBLH W1-A1 projector parity, causal shard B: every `small_domain_transition` `causalSealerPins` corpus pin (the
 * largest causal corpus family) settles to the reference causal KIS (`tests/helpers/causal-projector-parity.ts`).
 */
import { describeCausalParity } from './helpers/causal-projector-parity.ts'

describeCausalParity(family => family === 'small_domain_transition')
