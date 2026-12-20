/**
 * DJ-7 S1: the one attested-redirect read shared by the auto-armer's credential-free walks (the CSRF warm-up's
 * same-origin redirect walk, the anonymous control's redirect closure).
 *
 * Fail closed: a redirect is followable only when the wire reader attested exactly one, unclipped `Location` line
 * (`headerCustody`); an absent custody, a duplicated or truncated `Location`, an unparseable target or a self-loop is
 * never followed. Origin policy stays with each caller (scope for the closure, strictly same-origin for the warm-up).
 */
import type { RuntimeResponseHeaderCustody } from '../../../core/ports/kovo-scan-runtime-http.ts'
import { headerCI, type HeaderBag } from '../../../core/http/header-read.ts'

/** The response facts an attested-redirect read needs (a host send result or a recorded round exchange). */
export interface AttestedRedirectResponse {
  readonly status: number
  readonly headers: HeaderBag
  /** Absent = no wire reader attested the raw header block: never followed. */
  readonly headerCustody?: RuntimeResponseHeaderCustody | undefined
}

/** The fragment-free target of `res`'s single attested `Location` resolved against `sourceUrl`; `null` = not followable. */
export function attestedRedirectTarget(
  res: AttestedRedirectResponse,
  sourceUrl: string,
): URL | null {
  if (res.status < 300 || res.status >= 400) return null
  const custody = res.headerCustody
  if (custody === undefined || custody.locationCount !== 1 || custody.headerTruncated) return null
  const location = headerCI(res.headers, 'location')
  if (location === '' || !URL.canParse(sourceUrl) || !URL.canParse(location, sourceUrl)) return null
  const source = new URL(sourceUrl)
  source.hash = ''
  const next = new URL(location, sourceUrl)
  next.hash = ''
  return next.href === source.href ? null : next
}
