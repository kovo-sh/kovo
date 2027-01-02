/**
 * The machine code of an error a proof script let escape (`layer: verify`), when no wider class (round end, `kovo.*`
 * misuse, transport) names it. Only the host's own error behind the thrown value is read (`HOST_ERROR_OF_MIRROR`), so a
 * script-built lookalike stays `script_error`. It is read here, where the throw ends, and never where the page call
 * fails: a timeout the script catches is ordinary Playwright control flow and must not refuse the block it happened in.
 */
import { ExploreStateError, type ExploreStateReasonCode } from './prove-explore-state.ts'
import { HOST_ERROR_OF_MIRROR } from './prove-sandbox-misuse.ts'

type ScriptFaultCode =
  | ExploreStateReasonCode
  | 'auth_handshake_failed'
  | 'live_page_timeout'
  | 'live_page_locator_ambiguous'
  | 'script_error'

/**
 * Playwright gives this error no type, only its text:
 * `locator.click: Error: strict mode violation: <selector> resolved to <n> elements`.
 */
function isStrictModeViolation(message: string): boolean {
  const [, name, problem] = message.split(': ')
  return name === 'Error' && problem === 'strict mode violation'
}

export function scriptFaultCodeOf(err: unknown): ScriptFaultCode {
  const host = err !== null && typeof err === 'object' ? HOST_ERROR_OF_MIRROR.get(err) : undefined
  if (host instanceof ExploreStateError) return host.reasonCode
  // A DOM `TimeoutError` is an expired host `AbortSignal`, never a page wait.
  if (!(host instanceof Error) || host instanceof DOMException) return 'script_error'
  // `name` is the contract a script catches these by, and only the host wrote it on its own error.
  switch (host.name) {
    case 'LoginAsError':
      return 'auth_handshake_failed'
    case 'TimeoutError':
      return 'live_page_timeout'
    default:
      return isStrictModeViolation(host.message) ? 'live_page_locator_ambiguous' : 'script_error'
  }
}
