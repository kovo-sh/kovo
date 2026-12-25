/**
 * Whether a redirect alone acknowledges the write it answered, for the advisory readers (lead intake and the thin wire):
 * the one reading both share, so neither refuses a probe the other would review.
 *
 * It is the kernel's Post-Redirect-Get reading plus one shape that reading must refuse. `POST /items -> 303
 * /projects/7/items` prepends a path to the request path exactly like a locale or mount move (`/en/items`), and a proof
 * cannot rest on telling them apart. A source review can: the segment in front of the request path names one member of a
 * parent collection, which a server that only canonicalizes the path has no reason to add. Nothing here confirms.
 */
import { normRedirectPath } from '../../core/http/canonical-path-redirect.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { canonicalLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import { exchangeIsPostRedirectGet } from '../../protocol/wire-outcome.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import { decodedRequestOf, outcomeExchangeOf } from './wire-facts.ts'

/** The same-origin Post-Redirect-Get of a write, or its redirect to the nested collection the write landed in. */
export function redirectAcknowledgesWrite(probe: KisFact): boolean {
  const exchange = outcomeExchangeOf(probe)
  if (exchangeIsPostRedirectGet(exchange)) return true
  // With the request target withheld only the canonical-move refusal falls away: origin, status and login sink still hold.
  return (
    exchangeIsPostRedirectGet({ ...exchange, pathAndQuery: null }) && entersNestedCollection(probe)
  )
}

/** The `Location` path is `<parent collection>/<member>` followed by the request path. */
function entersNestedCollection(probe: KisFact): boolean {
  const target = URL.parse(headerCI(probe.responseHeaders, 'location') ?? '', probe.origin)
  const request = URL.parse(probe.path, probe.origin)
  if (target === null || request === null) return false
  const [to, from] = [target.pathname, request.pathname].map(normRedirectPath)
  if (to === undefined || from === undefined || from === '/' || !to.endsWith(from)) return false
  // Cut from the raw path: the comparison plane is lowercased, and an id may not be.
  const parent = target.pathname.slice(0, to.length - from.length)
  const segments = parent.split('/').slice(1)
  const member = segments.at(-1)
  return segments.length >= 2 && member !== undefined && namesMember(probe, parent, member)
}

/** The segment is a concrete id, or a value the write itself sent (a slug no path canonicalizer reads off the body). */
function namesMember(probe: KisFact, parent: string, member: string): boolean {
  if (canonicalLeadOperationKey(probe.method, parent).endsWith('/:id')) return true
  const sent = Object.values(decodedRequestOf(probe).args ?? {})
  return sent.some(
    value =>
      (typeof value === 'string' || typeof value === 'number') &&
      encodeURIComponent(String(value)) === member,
  )
}
