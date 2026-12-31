/**
 * The dispatcher's `PREFLIGHT_FAIL` stderr block: one producer (kovo-dispatch-validate.mts) and one parser for the hosts
 * that read a refused dispatch back from its log (post-merge-p0-dispatch.mts, post-merge-p0-repeat-patch.mts). The
 * dispatcher prints its whole usage text after this block, so a log tail alone never says why it refused.
 */
import type { PreflightError } from './kovo-dispatch-preflight.mts'

const HEAD = '[kovo-dispatch] PREFLIGHT_FAIL '
const FIX_HINT = '\n  fixHint: '

export const formatPreflightErrors = (errors: readonly PreflightError[]): string =>
  errors
    .map(e => `${HEAD}code=${e.code} field=${e.field} ${e.message}${FIX_HINT}${e.fixHint}\n`)
    .join('')

export interface PreflightFail {
  readonly code: string
  /** `PREFLIGHT_FAIL code=… field=… <message>`, without the fix hint. */
  readonly text: string
}

/** Every `PREFLIGHT_FAIL` block in one attempt's log, in print order. */
export function parsePreflightFails(log: string): PreflightFail[] {
  return `\n${log}`
    .split(`\n${HEAD}`)
    .slice(1)
    .map(block => {
      const hint = block.indexOf(FIX_HINT)
      const body = (hint < 0 ? (block.split('\n', 1)[0] ?? '') : block.slice(0, hint)).trim()
      const code = /^code=(\S+)/.exec(body)?.[1] ?? ''
      return { code, text: `PREFLIGHT_FAIL ${body}` }
    })
}
