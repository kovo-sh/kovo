/**
 * The pure half of an `anti_abuse_parity` settlement (`layer: verify`, synchronous, zero sends): the arms the host
 * already sealed (`oracles/anti-abuse-parity.variant.ts`, which sends the readback bracket and the form-login drive) ->
 * the untouched `evaluateAntiAbuseParity`, the only verdict source, relayed verbatim.
 */
import { normalizePathTemplate } from '../../../core/url/path-shape.ts'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
} from '../../../kernel/index.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import { confirmedSettlement, machineCode, rejectedSettlement } from '../prove-terminal-evidence.ts'
import { judgeKernelWithKis, type JudgePort } from './kernel-kis-judge.ts'

/** Canonical `--prove` name of the route (route row `anti_abuse_parity.route.ts`; a `missing_authentication` variant). */
export const ANTI_ABUSE_PARITY_ORACLE = 'anti_abuse_parity'

/** An `anti_abuse_parity` round after host preparation: a host gap already settled, or the sealed arms to judge. */
export type PreparedAntiAbuse =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | {
      readonly kind: 'sealed'
      readonly input: AntiAbuseParityInput
      /** The judged round's valid control (the settlement's resolved path). */
      readonly control: AntiAbuseExchange
      /** Every judged arm a confirmation cites. */
      readonly exchangeIds: readonly string[]
    }

/** The settled kernel verdict on its control's resolved path (confirmed evidence cites every judged arm). */
export function settlePreparedAntiAbuse(
  core: JudgePort,
  prepared: PreparedAntiAbuse,
): RoundExecutionResult {
  if (prepared.kind === 'settled') return prepared.result
  const { verdict } = judgeKernelWithKis(core, {
    family: 'anti_abuse_parity',
    evaluate: () => evaluateAntiAbuseParity(prepared.input),
    veto: () => null,
    capture: () => ({ kind: 'direct', probeIds: prepared.exchangeIds }),
  })
  const resolvedPath = normalizePathTemplate(prepared.control.pathAndQuery.split('?')[0]!)
  if (!verdict.confirmed)
    return rejectedSettlement(
      resolvedPath,
      machineCode('anti_abuse_parity_rejected', verdict.rejectedBy),
      verdict.reason,
      ANTI_ABUSE_PARITY_ORACLE,
    )
  return confirmedSettlement(verdict, resolvedPath, 'confirmed', {
    oracle: verdict.oracleId,
    vulnClass: 'auth_bypass',
    evidence: verdict.evidence,
    decidingExchangeId: prepared.control.exchangeId,
    exchangeIds: [...prepared.exchangeIds],
  })
}
