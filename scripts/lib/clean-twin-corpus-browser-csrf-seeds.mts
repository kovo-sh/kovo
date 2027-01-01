/**
 * Clean-twin `browser_csrf` corpus seeds (pure read of the parity corpus, no seam pool): every TP `browserCsrfPins`
 * input of `tests/parity/corpus/*.json` the untouched kernel still confirms. Family EA
 * (`clean-twin-mutators-r305-ea-csrf-unanswered-twin-d1f7bbdfac76.mts`) rewrites them in its scoped lane.
 */
import {
  evaluateBrowserCsrf,
  type BrowserCsrfInput,
} from '../../src/server/kernel/oracles/browser-csrf.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const BROWSER_CSRF_PIN_KEY = '"browserCsrfPins"'

/** The confirming TP pin inputs of one parsed corpus case (pin order). */
export function browserCsrfSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  if (!isRec(parsed) || !Array.isArray(parsed.browserCsrfPins)) return []
  return parsed.browserCsrfPins.flatMap((pin: unknown) => {
    if (!isRec(pin) || pin.side !== 'tp' || typeof pin.id !== 'string') return []
    const { input } = pin
    if (!evaluateBrowserCsrf(input as BrowserCsrfInput).confirmed) return []
    const subject = { kind: 'oracle_input', oracle: 'browser_csrf', input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${pin.id}`, subject }]
  })
}
