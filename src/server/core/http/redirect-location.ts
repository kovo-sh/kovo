/**
 * Where a `3xx` answer points, as a route (`layer: core`, RFC 9110 §10.2.2): its `Location` resolved against the request
 * URL and folded to `<path template>` on the request's own origin, `<scheme>://<host><path template>` elsewhere. The
 * query and fragment never surface (authorization codes, `next` URLs). A raw wire fact: whether the target is a sign-in
 * page or the written object is the reader's judgment.
 */
import { normalizePathTemplate } from '../url/path-shape.ts'
import { type HeaderBag, headerCI } from './header-read.ts'

/** A `Location` no URL parser reads: the redirect stays visible, its target is never guessed. */
export const UNPARSABLE_LOCATION = '(unparsable)'

/**
 * The `Location` template of one answer; `null` when it is no `3xx` or names no `Location`. `scrub` folds every
 * host-owned value of one host or pathname before it is templated.
 */
export function redirectLocationTemplateOf(
  r: { readonly status: number; readonly headers: HeaderBag; readonly requestUrl: string },
  scrub: (hostOrPath: string) => string,
): string | null {
  if (r.status < 300 || r.status > 399) return null
  const location = headerCI(r.headers, 'location')
  if (location === '') return null
  const to = URL.parse(location, r.requestUrl)
  if (to === null) return UNPARSABLE_LOCATION
  // An opaque target (`mailto:`, `data:`) has no route: its scheme alone is the fact.
  if (!to.pathname.startsWith('/') && to.host === '') return to.protocol
  const path = normalizePathTemplate(scrub(to.pathname))
  const sameOrigin = to.origin === URL.parse(r.requestUrl)?.origin
  return sameOrigin ? path : `${to.protocol}//${scrub(to.host)}${path}`
}
