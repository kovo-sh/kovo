/**
 * Per-form CSRF custody of the broker session jar: each rendered `<form>`'s anti-forgery field, keyed by the
 * `(origin, resolved form action path)` it submits to, beside the page-level slots of `broker-jar-csrf.ts`.
 *
 * A page-level slot holds one token per page, keyed by the page's own path, so a logout form rendered before an edit
 * form (or a form served at `/items/new` that posts to `/api/v1/items`) used to submit the wrong token.
 */
import type { SessionJar, StoredCsrfToken } from './broker-jar.ts'
import { csrfTokenDigest } from './broker-csrf-attestation.ts'
import { type CsrfCarrierHop, csrfMapsOf, jarSessionPairStamp, newerCsrf } from './broker-jar-csrf.ts'

const FORM_ACTION_CUSTODY_SUFFIX = '\0form_action'

/** Map key of the token a form submitting to `actionPath` on `origin` carries. */
export const formActionCsrfKey = (origin: string, actionPath: string): string =>
  `${origin}\0${actionPath}${FORM_ACTION_CUSTODY_SUFFIX}`

export const isFormActionCsrfKey = (mapKey: string): boolean =>
  mapKey.endsWith(FORM_ACTION_CUSTODY_SUFFIX)

type FormSubmitHop = Pick<CsrfCarrierHop, 'url' | 'body' | 'multipartParts' | 'callerHeaders'>

/** The request text the script wrote. A custody placeholder's hex digest survives every form / JSON encoding of it. */
function scriptTextOf(hop: FormSubmitHop): string {
  const body = Buffer.isBuffer(hop.body) ? hop.body.toString('latin1') : (hop.body ?? '')
  const parts = (hop.multipartParts ?? []).map(p => p.content ?? '')
  return [body, ...parts, ...Object.values(hop.callerHeaders ?? {})].join('\n')
}

/**
 * The per-form token `hop` submits (`undefined`: the page-level custody applies), read only from the hop's own jar:
 *   1. the one per-form token whose custody placeholder the script echoed, so a token copied out of one form and sent to
 *      a sibling object's path is that form's token, as it was when the script held the raw value;
 *   2. else the token of the form whose action is exactly this path (own worker map first), unless the session rotated
 *      since it was rendered while the page-level token (`pageField`) pairs with the current session.
 */
export function formActionCsrfOf(
  jar: SessionJar,
  hop: FormSubmitHop,
  pageField: StoredCsrfToken | undefined,
): StoredCsrfToken | undefined {
  const maps = csrfMapsOf(jar).map(([, map]) => map)
  const originPrefix = `${hop.url.origin}\0`
  const held = maps.flatMap(map =>
    [...map].filter(([k]) => isFormActionCsrfKey(k) && k.startsWith(originPrefix)),
  )
  if (held.length === 0) return undefined
  const text = scriptTextOf(hop)
  if (text.includes('sha256-')) {
    const echoed = new Map(
      held.flatMap(([, t]) => (text.includes(csrfTokenDigest(t.value)) ? [[t.value, t]] : [])),
    )
    const [only] = echoed.values()
    if (only !== undefined && echoed.size === 1) return only
  }
  const key = formActionCsrfKey(hop.url.origin, hop.url.pathname)
  const stamp = jarSessionPairStamp(jar, hop.url)
  const paired = (t: StoredCsrfToken | undefined): boolean => t?.pairStamp === stamp
  const [own, ...siblings] = maps.map(map => map.get(key))
  const newest = (tokens: readonly (StoredCsrfToken | undefined)[]): StoredCsrfToken | undefined =>
    tokens.reduce((hit, t) => (t && newerCsrf(hit, t) ? t : hit), undefined)
  const current = paired(own) ? own : newest(siblings.filter(paired))
  return current ?? (paired(pageField) ? undefined : (own ?? newest(siblings)))
}
