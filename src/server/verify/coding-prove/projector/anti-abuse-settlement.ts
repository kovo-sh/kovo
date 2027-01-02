/**
 * The pure half of an `anti_abuse_parity` settlement (`layer: verify`, synchronous, zero sends): the arms the host
 * already sealed (`oracles/anti-abuse-parity.variant.ts`, which sends the readback bracket and the form-login drive) are
 * left `effect_policy_open` for the Tier-2 policy review. It never confirms: a host gap keeps its own reject code.
 */
import { EFFECT_POLICY_OPEN } from '../../../core/ports/reject-reason-codes.ts'
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import type {
  AntiAbuseExchange,
  AntiAbuseParityInput,
} from '../oracles/anti-abuse-parity.variant.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import { rejectedSettlement } from '../prove-terminal-evidence.ts'
import type { JudgePort } from './kernel-kis-judge.ts'

/** Canonical `--prove` name of the route (route row `anti_abuse_parity.route.ts`; a `missing_authentication` variant). */
export const ANTI_ABUSE_PARITY_ORACLE = 'anti_abuse_parity'

/** An `anti_abuse_parity` round after host preparation: a host gap already settled, or the sealed arms. */
export type PreparedAntiAbuse =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | {
      readonly kind: 'sealed'
      readonly input: AntiAbuseParityInput
      /** The round's valid control (the settlement's resolved path). */
      readonly control: AntiAbuseExchange
      /** Every sealed arm of the round. */
      readonly exchangeIds: readonly string[]
    }

/** A host gap as it settled, else the sealed round left open on its control's resolved path. */
export function settlePreparedAntiAbuse(
  _core: JudgePort,
  prepared: PreparedAntiAbuse,
): RoundExecutionResult {
  if (prepared.kind === 'settled') return prepared.result
  return rejectedSettlement(
    normalizePathTemplate(prepared.control.pathAndQuery.split('?')[0]!),
    EFFECT_POLICY_OPEN,
    'anti_abuse_parity Tier-1 confirmation removed (FP41B-ANTI-ABUSE: a); routed to Tier-2 policy review.',
    ANTI_ABUSE_PARITY_ORACLE,
  )
}
