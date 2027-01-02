/** The hop readings the AuthZ projectors share (`layer: verify`, pure): who sent a hop, what it asked, how it ended. */
import { isRedirectStatus } from '../../../core/http/redirect-location.ts'
import { credentialHeaderEntries } from '../../../kernel/support/request-credentials.ts'
import { pageTwinOf } from '../choreography/public-page-twins.ts'
import type { SealedSighting } from '../prove-auto-infer.ts'
import { isHttp2xx } from '../prove-request-targets.ts'

type Requested = Pick<SealedSighting['ex'], 'method' | 'pathAndQuery' | 'requestBody'>

/** The address with every escape and empty / `.` segment read out: two spellings of one path agree on it. */
function plainAddress(pathAndQuery: string): string {
  const [path = '', ...query] = pathAndQuery.split('?')
  const segments = path.split('/').map(s => {
    try {
      return decodeURIComponent(s)
    } catch (err) {
      if (err instanceof URIError) return s
      throw err
    }
  })
  return JSON.stringify([segments.filter(s => s !== '' && s !== '.'), query])
}
/** One method on one address, whatever the spelling and the body. */
export const sameAddress = (
  a: Pick<Requested, 'method' | 'pathAndQuery'>,
  b: Pick<Requested, 'method' | 'pathAndQuery'>,
): boolean => a.method === b.method && plainAddress(a.pathAndQuery) === plainAddress(b.pathAndQuery)
export const sameWire = (a: Requested, b: Requested): boolean =>
  a.method === b.method &&
  a.pathAndQuery === b.pathAndQuery &&
  (a.requestBody ?? null) === (b.requestBody ?? null)

export const served = ({ ex }: SealedSighting): boolean => isHttp2xx(ex.status)
export const isRedirect = ({ ex }: SealedSighting): boolean => isRedirectStatus(ex.status)

/**
 * Who sent a hop. `named`: an account the host knows. `nobody`: no account and no credential, the signed-out control of
 * a proof. `unnamed_credential`: a credential of no known account, such as a rejected token. `unread`: no account, and
 * a header name came twice, so nobody can tell. The host's own page twins send made-up or guest credentials that the
 * recorded headers leave out, so their mark tells.
 */
export type Sender = 'nobody' | 'unnamed_credential' | 'named' | 'unread'
export function senderOf({ ex, at: { principal, request } }: SealedSighting): Sender {
  if (principal !== null) return 'named'
  if (pageTwinOf(ex) !== null) return 'unnamed_credential'
  const { headers, attestedAuthHeaders } = request
  if (headers.kind === 'duplicate_key') return 'unread'
  const requestHeaders = Object.fromEntries(headers.entries)
  const sent = credentialHeaderEntries({ requestHeaders, attestedAuthHeaders })
  return sent.length === 0 ? 'nobody' : 'unnamed_credential'
}
export const sameActor = (a: SealedSighting, b: SealedSighting): boolean =>
  a.at.principal !== null && a.at.principal === b.at.principal

/** The last hop before, and the first after, `pivot` that `test` picks. */
export function around(
  hops: readonly SealedSighting[],
  pivot: SealedSighting,
  test: (h: SealedSighting) => boolean,
): { readonly before: SealedSighting | undefined; readonly after: SealedSighting | undefined } {
  const at = hops.indexOf(pivot)
  return { before: hops.slice(0, at).findLast(test), after: hops.slice(at + 1).find(test) }
}
/** How far two requests spell alike from their first byte: a request in another framing departs before the object id. */
export function sharedSpelling(a: SealedSighting, b: SealedSighting): number {
  const [x, y] = [a, b].map(({ ex }) => ex.pathAndQuery + (ex.requestBody ?? '')) as [
    string,
    string,
  ]
  const departs = [...x].findIndex((ch, i) => ch !== y[i])
  return departs === -1 ? x.length : departs
}
