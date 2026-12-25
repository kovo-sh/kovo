/**
 * DJBLH W1-A1 causal projector parity: every `causalSealerPins` corpus pin of a `kernel.evaluateCausalProof` family with
 * a host projector settles to the reference causal KIS (`tests/helpers/causal-projector-parity.ts`).
 */
import { describeCausalParity } from './helpers/causal-projector-parity.ts'

describeCausalParity()
