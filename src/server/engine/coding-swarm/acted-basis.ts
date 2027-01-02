/**
 * What one answer shows the app did with its request ({@link ActedBasis}): the one reading every list of acted operations
 * shares. Pure: it reads the ledger's answers and judges no access.
 */
import { isServedAnswer, type SurfaceAnswer } from '../../core/coverage/surface-ledger-types.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { authSinkPathKind } from '../../core/http/next-flight.ts'
import {
  classifyWriteRedirect,
  MountedAuthSinkMatcher,
} from '../../core/http/prg-write-redirect.ts'
import { isMountRedirect } from '../../core/url/mount-prefix.ts'
import type { SurfaceOperation } from '../../core/url/lead-operation-key.ts'
import { isRedirect } from './mounted-source-spelling.ts'
import { assertNever } from './seam-contracts.ts'

/**
 * What shows that the app acted on a request, off its answer alone:
 * - `served_2xx`: it served the request (`isServedAnswer`).
 * - `prg_write_3xx`: a write it carried out and answered by Post/Redirect/Get: its `Location` is no sign-in.
 * - `credential_issuing_3xx`: a redirect that stored a cookie and does not ask for a sign-in, whatever the method.
 * - `not_acted`: refused, failed, never sent, moved on, or bounced to a sign-in.
 */
export type ActedBasis =
  | { readonly kind: 'served_2xx' }
  | { readonly kind: 'prg_write_3xx' }
  | { readonly kind: 'credential_issuing_3xx' }
  | { readonly kind: 'not_acted' }

/** How many id segments a template holds. */
export const idCountOf = (template: string): number =>
  template.split('/').filter(segment => segment === ':id').length

/**
 * Whether a redirect says more than "sign in first" about the operation at `template`. A signed-in persona's always does.
 * A signed-out one does when it leaves the origin, hands over a value (a query or fragment, or an id or token segment the
 * request did not have) or stored a cookie, unless it points back at the same path or at a login challenge: many apps store
 * a visitor cookie on that bounce too, while `/auth/callback` or `/login/mfa` goes on with the sign-in. A value handed to
 * another origin always tells, an identity provider's included.
 */
export function isTellingRedirect(a: SurfaceAnswer, template: string): boolean {
  if (!isRedirect(a.status)) return false
  if (a.authenticated) return true
  const to = a.locationTemplate
  if (to === null || to === template) return false
  const carriesValue = a.locationCarriesValue === true
  const target = a.redirectTarget
  if (target?.relation === 'cross_origin' && carriesValue) return true
  const handsOver = to.includes('://') || carriesValue || idCountOf(to) > idCountOf(template)
  if (target === undefined) return handsOver
  switch (target.effect) {
    case 'sign_in_bounce':
      return false
    case 'session_cookie_issued':
      return handsOver || authSinkPathKind(to) !== 'login_challenge'
    case 'none':
      return handsOver
    default:
      return assertNever(target.effect, 'RedirectEffect')
  }
}

/** `path` without its origin and trailing slashes. */
const barePathOf = (path: string): string => {
  const { pathname } = path.includes('://') ? new URL(path) : { pathname: path }
  return `/${pathname.split('/').filter(Boolean).join('/')}`
}

/**
 * Whether a signed-out write was sent on to another page of the app, though its redirect hands nothing over: never to an
 * auth page, nor back to its own path (an anti-forgery bounce, a trailing slash, or the same route under a mount), and never
 * read off a row that holds no reading of its target.
 */
function leadsOnward(
  { locationTemplate: to, redirectTarget }: SurfaceAnswer,
  template: string,
  observedMounts: readonly string[],
): boolean {
  if (to === null || redirectTarget === undefined) return false
  const [own, target] = [barePathOf(template), barePathOf(to)]
  if (target === own || isMountRedirect(own, target)) return false
  return new MountedAuthSinkMatcher(observedMounts).kindOf(target) === null
}

/**
 * What one answer shows the app did with its request: the one reading of it every list of acted operations shares.
 * `observedMounts`: those of the origin that answered.
 */
export function actedBasisOf(
  a: SurfaceAnswer,
  { method, template }: Pick<SurfaceOperation, 'method' | 'template'>,
  observedMounts: readonly string[],
): ActedBasis {
  if (isServedAnswer(a)) return { kind: 'served_2xx' }
  const isTelling = isTellingRedirect(a, template)
  if (!isTelling && !(isStateChangingMethod(method) && leadsOnward(a, template, observedMounts)))
    return { kind: 'not_acted' }
  const effect = a.redirectTarget?.effect ?? 'unread'
  const target = { kind: 'template', path: a.locationTemplate, effect } as const
  const write = classifyWriteRedirect({ status: a.status, target }, observedMounts)
  if (isStateChangingMethod(method) && write.kind === 'prg_write') return { kind: 'prg_write_3xx' }
  const landing = new MountedAuthSinkMatcher(observedMounts).kindOf(a.locationTemplate ?? '')
  return effect === 'session_cookie_issued' && landing !== 'login_challenge'
    ? { kind: 'credential_issuing_3xx' }
    : { kind: 'not_acted' }
}

/** Whether the answer shows the app acted on its request, on any {@link ActedBasis}. */
export const hasActed = (
  a: SurfaceAnswer,
  operation: Pick<SurfaceOperation, 'method' | 'template'>,
  observedMounts: readonly string[],
): boolean => actedBasisOf(a, operation, observedMounts).kind !== 'not_acted'

/** The place of a basis in the order of {@link ActedBasis}. */
function basisOrderOf({ kind }: ActedBasis): number {
  switch (kind) {
    case 'served_2xx':
      return 0
    case 'prg_write_3xx':
      return 1
    case 'credential_issuing_3xx':
      return 2
    case 'not_acted':
      return 3
    default:
      return assertNever(kind, 'ActedBasis')
  }
}

/** The first arm of {@link ActedBasis}, in its order, that any of `answers` shows. */
export const rowBasisOf = (
  answers: readonly SurfaceAnswer[],
  operation: Pick<SurfaceOperation, 'method' | 'template'>,
  observedMounts: readonly string[],
): ActedBasis =>
  answers
    .map(a => actedBasisOf(a, operation, observedMounts))
    .reduce<ActedBasis>((first, b) => (basisOrderOf(b) < basisOrderOf(first) ? b : first), {
      kind: 'not_acted',
    })
