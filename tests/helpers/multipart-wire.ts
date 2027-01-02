/** What the broker's real sealing path puts on the wire for a prove request body (shared by loopback test transports). */
import {
  stageOutboundHeaders,
  type StagedOutboundHeaders,
} from '../../src/server/boundary/transport/broker-types.ts'
import {
  brokerBodyFields,
  decodeBrokerBodyBase64,
  sealWireRequestBody,
} from '../../src/server/boundary/transport/broker-wire-body.ts'
import { valueOf } from './result-arms.ts'
import { buildMultipartParts } from '../../src/server/verify/coding-prove/prove-http-body.ts'

/** The wire body of one request, its `content-type` line set on `headers`; `undefined` when it carries none. */
export function sealedBodyOf(
  req: Parameters<typeof brokerBodyFields>[0],
  headers: StagedOutboundHeaders,
): Buffer | undefined {
  const fields = brokerBodyFields(req)
  const sealed = sealWireRequestBody(fields, decodeBrokerBodyBase64(fields, false), headers)
  if (sealed.kind === 'empty') return undefined
  return sealed.kind === 'bytes' ? sealed.wireBytes : Buffer.from(sealed.text, 'utf8')
}

/** The bytes and content type of a script's `multipart` parts. */
export function multipartWireOf(parts: unknown): {
  readonly bytes: Buffer
  readonly contentType: string
} {
  const headers = stageOutboundHeaders({})
  const bytes = sealedBodyOf({ multipartParts: valueOf(buildMultipartParts(parts)) }, headers)
  if (bytes === undefined) throw new Error('multipart parts sealed as an empty body')
  return { bytes, contentType: headers['content-type'] ?? '' }
}
