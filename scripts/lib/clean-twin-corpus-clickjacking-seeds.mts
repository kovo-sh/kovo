/**
 * Clean-twin `browser_clickjacking` corpus seeds (pure read of the parity corpus, no seam pool): every TP
 * `browserClickjackingPins` input of `tests/parity/corpus/*.json` the untouched kernel still confirms. Families BK
 * (`clean-twin-mutators-r305-bk-root-path-bounce.mts`) and DT
 * (`clean-twin-mutators-r305-dt-clickjacking-twin-pre-state-a316122738.mts`) rewrite them in their scoped lane.
 */
import {
  evaluateBrowserClickjacking,
  type BrowserClickjackingInput,
} from '../../src/server/kernel/oracles/browser-clickjacking.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const CLICKJACKING_PIN_KEY = '"browserClickjackingPins"'

/** The confirming TP pin inputs of one parsed corpus case (pin order). */
export function clickjackingSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  if (!isRec(parsed) || !Array.isArray(parsed.browserClickjackingPins)) return []
  return parsed.browserClickjackingPins.flatMap((pin: unknown) => {
    if (!isRec(pin) || pin.side !== 'tp' || typeof pin.id !== 'string') return []
    const { input } = pin
    if (!evaluateBrowserClickjacking(input as BrowserClickjackingInput).confirmed) return []
    const subject = { kind: 'oracle_input', oracle: 'browser_clickjacking', input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${pin.id}`, subject }]
  })
}
