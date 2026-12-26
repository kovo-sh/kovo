/**
 * R3-05 (`anti_abuse_parity`): the closed reading of one failed-guess answer and of the valid control's redirect.
 *
 * 1. {@link BurstAnswer}: a guess answers with an auth-denial status, a `2xx` page (the form re-rendered) or a
 *    same-origin redirect (`302 /login?error=1`). Only the first is a failed guess on its own; the other two need the host
 *    wire-parity gate (`anti-abuse-wire-parity.ts`). The host drive and the kernel share this one reading.
 * 2. {@link ControlLivenessProof}: what backs the control's redirect. A query or fragment on it may spell an error
 *    (`/dashboard?error=locked`), so it is admitted only when the gate pinned both controls to one identical redirect
 *    target and proved both minted sessions live by ablation.
 *
 * Pure: no I/O, clock or randomness.
 */
import type {
  AuthCustodyRoute,
  ObservedAuthCustodyFacts,
} from '../../core/http/auth-custody-facts.ts'
import { custodyLists, sameOriginRedirect } from './anti-abuse-readback-control.ts'
import { isAuthFailureClass } from './anti-abuse-wire-parity.ts'
import { foldStatus, outcomeIsOk } from './typed-outcome.ts'

export type BurstAnswer =
  | { readonly kind: 'auth_denied' }
  | { readonly kind: 'page_2xx' }
  /** `location`: the resolved `origin + pathname + search`. */
  | { readonly kind: 'login_redirect'; readonly location: string }

export type ControlLivenessProof =
  | { readonly kind: 'wire_parity_ablated'; readonly carrier: string }
  /** `bodyTokenLive`: the C107 body-token bracket, the one stand-in for a minted custody carrier. */
  | { readonly kind: 'redirect_without_ablation'; readonly bodyTokenLive: boolean }

/** The resolved `origin + pathname + search` of a same-origin redirect answer (`null`: no such answer). */
export function redirectLocation(
  status: number | null,
  location: string | null,
  request: Pick<AuthCustodyRoute, 'origin' | 'path'>,
): string | null {
  const url = sameOriginRedirect(status, location, { route: request, target: request.path })
  return url && `${url.origin}${url.pathname}${url.search}`
}

/** The answer class of one guess (`null`: none of them, never a failed guess). */
export function burstAnswerOf(
  status: number | null,
  location: string | null,
  request: Pick<AuthCustodyRoute, 'origin' | 'path'>,
): BurstAnswer | null {
  const wire = foldStatus(status)
  if (isAuthFailureClass(wire)) return { kind: 'auth_denied' }
  if (outcomeIsOk(wire)) return { kind: 'page_2xx' }
  const target = redirectLocation(status, location, request)
  return target === null ? null : { kind: 'login_redirect', location: target }
}

/** The proof lets the control's redirect carry a query or a fragment. */
function admitsQueryOrHash(proof: ControlLivenessProof): boolean {
  switch (proof.kind) {
    case 'wire_parity_ablated':
      return true
    case 'redirect_without_ablation':
      return false
    default:
      throw new TypeError(`unhandled control liveness proof: ${String(proof satisfies never)}`)
  }
}

/**
 * The control's redirect lands on its own origin, off the login routes (`target`, itself a verified login, included) and
 * the public ones ({@link ControlLivenessProof}).
 */
export function controlRedirectAdmitted(
  status: number | null,
  location: string | null,
  target: AuthCustodyRoute,
  custody: ObservedAuthCustodyFacts,
  proof: ControlLivenessProof,
): boolean {
  const raw = location?.trim()
  if (!raw || (!raw.startsWith('/') && !URL.canParse(raw))) return false
  const loc = sameOriginRedirect(status, raw, { route: target, target: target.path })
  return (
    loc !== null &&
    ((!loc.search && !loc.hash) || admitsQueryOrHash(proof)) &&
    !custodyLists([...custody.verifiedLoginTargets, ...custody.publicRoutes], {
      origin: loc.origin,
      path: loc.pathname,
    })
  )
}
