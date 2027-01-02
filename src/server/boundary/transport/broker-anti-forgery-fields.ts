/**
 * The ONE rule for which hops the host binds to the app's anti-forgery check, and how: every write of a signed-in
 * persona, and a write on a round's own anonymous jar (the broker then replays only a token that jar was given), carries
 * a same-origin `Origin` / `Referer` and asks the broker for the jar's token. A hop the script sent with `csrf: 'omit'`
 * gets none of them.
 */
import { isCrudMutationMethod } from '../../core/http/crud-methods.ts'
import type { RawCallerHeaders } from '../../core/http/header-planes.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { RuntimeCsrfMode } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { BrokerHttpRequest } from './broker-types.ts'

export function brokerAntiForgeryFields(hop: {
  readonly origin: CanonicalOrigin
  readonly method: string
  /** The caller's own headers: an `Origin` or `Referer` it wrote stays as written. */
  readonly headers: RawCallerHeaders
  readonly csrf: RuntimeCsrfMode | undefined
  /** The hop has a jar that can hold a token: a persona's, or its round session's. */
  readonly hasJar: boolean
}): Pick<BrokerHttpRequest, 'headers' | 'csrfBind'> {
  const headers: Record<string, string> = { ...hop.headers }
  if (hop.csrf === 'omit' || !hop.hasJar || !isCrudMutationMethod(hop.method)) return { headers }
  const names = new Set(Object.keys(headers).map(name => name.toLowerCase()))
  if (!names.has('origin')) headers['Origin'] = hop.origin
  if (!names.has('referer')) headers['Referer'] = `${hop.origin}/`
  return { headers, csrfBind: true }
}
