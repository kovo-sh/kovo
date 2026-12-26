import { loginPageUrlOf } from '../../../domain.ts'
import { calibrationForRequest, detectSessionExpiry } from '../auth/session-liveness.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import type { RawHttpResponse } from './broker-types.ts'
import type { WireRequest } from './spi.ts'

/** Classify the response against the admitted target and request actually used by this hop. */
export function classifyBrokerSession(
  wire: Exclude<WireRequest, { protocol: 'ws' }>,
  response: RawHttpResponse,
  method: string,
  persona: ResolvedPersona | undefined,
) {
  const { url, options } = wire
  const pathAndQuery = options.rawPath ?? `${url.pathname}${url.search}`
  return detectSessionExpiry({
    ...calibrationForRequest(persona?.livenessCalibration, method, url, pathAndQuery),
    status: response.status,
    headers: response.headers,
    body: response.body,
    bodyIncomplete: response.bodyTruncated,
    requestOrigin: url.origin,
    loginUrl: loginPageUrlOf(persona?.loginConfig),
    request: {
      method,
      pathAndQuery,
      ...(options.headers ? { headers: options.headers } : {}),
      ...(typeof options.body === 'string' ? { body: options.body } : {}),
    },
  })
}
