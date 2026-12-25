/**
 * Clean-twin multipart `csrf_bypass` corpus seeds (pure read of the parity corpus, no seam pool): every TP `r6k2Pins`
 * input of `tests/parity/corpus/*.json` the untouched kernel still confirms, as a JSON-plain `oracle_input` fuzz subject.
 * Family AW (`clean-twin-mutators-r305-aw-multipart-framing.mts`) rewrites them in its scoped lane.
 */
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../../src/server/kernel/oracles/protocol-state.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const MULTIPART_CSRF_PIN_KEY = '"r6k2Pins"'

type Input = Extract<ProtocolStateOracleRequest, { oracle: 'csrf_bypass' }>['input']

/** The confirming TP multipart `csrf_bypass` inputs of one parsed corpus case (pin order). */
export function multipartCsrfSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  const pins = isRec(parsed) && Array.isArray(parsed.r6k2Pins) ? parsed.r6k2Pins : []
  return pins.flatMap(pin => {
    if (!isRec(pin) || pin.side !== 'tp' || typeof pin.id !== 'string' || !isRec(pin.input))
      return []
    const input: unknown = pin.input
    try {
      if (!evaluateProtocolStateOracle({ oracle: 'csrf_bypass', input: input as Input }).confirmed)
        return [] // a stale / rejecting pin is a parity-pin concern, not a fuzz seed
    } catch {
      return [] // a kernel throw on a pinned input is a fail-closed non-confirming seed
    }
    const subject = { kind: 'oracle_input', oracle: 'csrf_bypass', input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${pin.id}`, subject }]
  })
}
