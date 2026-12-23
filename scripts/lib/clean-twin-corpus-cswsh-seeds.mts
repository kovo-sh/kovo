/**
 * Clean-twin `browser_cswsh` corpus seeds (pure read of the parity corpus, no seam pool): every TP
 * `browserCswshPins` input of `tests/parity/corpus/*.json` the untouched kernel still confirms, as a JSON-plain
 * `oracle_input` fuzz subject. Family Q (`clean-twin-mutators-r305-cswsh.mts`) and every generic mutator rewrite them.
 */
import {
  evaluateBrowserCswsh,
  type BrowserCswshInput,
} from '../../src/server/kernel/oracles/browser-cswsh.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const CSWSH_PIN_KEY = '"browserCswshPins"'

/** The confirming TP pin inputs of one parsed corpus case (pin order). */
export function cswshSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  const pins =
    isRec(parsed) && Array.isArray(parsed.browserCswshPins) ? parsed.browserCswshPins : []
  return pins.flatMap(pin => {
    if (!isRec(pin) || pin.side !== 'tp' || typeof pin.id !== 'string' || !isRec(pin.input))
      return []
    const input = structuredClone(pin.input)
    try {
      if (!evaluateBrowserCswsh(input as unknown as BrowserCswshInput).confirmed) return []
    } catch {
      return [] // a kernel throw on a pinned input is a fail-closed non-confirming seed
    }
    const subject = { kind: 'oracle_input', oracle: 'browser_cswsh', input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${pin.id}`, subject }]
  })
}
