/**
 * Per-request WireTap guard of one browser visit (`layer: boundary`).
 *
 * A `guarded` visit consults its caller BEFORE every subrequest (document, script, XHR, asset) is handed to the broker,
 * and again after a response that rotates the persona jar (`Set-Cookie`, incl. a followed redirect hop) before that
 * response is mirrored into the page or fulfilled. An `abort` decision fails the request closed (`blockedbyclient`): a
 * refused request never reaches the target, a refused response never reaches Chromium. The caller owns the visit-level
 * abort (it cancels the visit signal); the WireTap only refuses the request it was asked about.
 */
import { assertNever } from '../../../shared/run-status.ts'

/** One request a guarded visit issued (pre-send: `setCookie: false`), or its jar-rotating response (`setCookie: true`). */
export interface BrowserWireGuardEvent {
  readonly method: string
  readonly url: string
  readonly setCookie: boolean
}

export type BrowserWireGuardDecision = 'proceed' | 'abort'

/** `unguarded`: every policy-admitted request proceeds; `guarded`: `consult` decides each request first. */
export type BrowserRequestGuard =
  | { readonly kind: 'unguarded' }
  | {
      readonly kind: 'guarded'
      readonly consult: (event: BrowserWireGuardEvent) => BrowserWireGuardDecision
    }

/** The guard of a visit no caller fenced (every non-sweep visit). */
export const UNGUARDED_REQUESTS: BrowserRequestGuard = Object.freeze({ kind: 'unguarded' })

/** `true` when the guard refuses the request (or its jar-rotating response); a throwing `consult` refuses too. */
export function wireGuardRefuses(
  guard: BrowserRequestGuard,
  event: BrowserWireGuardEvent,
): boolean {
  switch (guard.kind) {
    case 'unguarded':
      return false
    case 'guarded':
      try {
        return guard.consult(event) !== 'proceed'
      } catch {
        // Fail closed: an unreadable decision is a refusal (the caller's abort records the reason).
        return true
      }
    default:
      return assertNever(guard, 'BrowserRequestGuard')
  }
}
