/**
 * Request-body staging for the brokered HTTP wire: structured `multipartParts` and raw `bodyBase64` become the exact
 * bytes sent (a `Buffer` for binary payloads, never re-encoded through UTF-8). In-memory only: no host path is read.
 *
 * A `bodyBase64` request also yields a byte-exact latin1 admission view so approval hashing and the destructive /
 * webshell content gates see the same bytes the wire carries.
 */
import { containsWebshellSignature } from '../../../replay-spec.ts'
import { encodeMultipartParts } from './broker-helpers.ts'
import { BrokerDenied, type BrokerHttpRequest } from './broker-types.ts'
import { hasDestructiveContent } from './request-admission.ts'

type BodyFields = Pick<BrokerHttpRequest, 'body' | 'multipartParts' | 'bodyBase64'>

/** Telemetry detail for one binary body staged for the wire (counts and media type only; never bytes). */
export interface BinaryBodyTelemetry {
  readonly bodyKind: 'multipart' | 'raw'
  readonly partCount: number
  readonly binaryPartCount: number
  readonly binaryBytes: number
  readonly contentType: string
}

export interface StagedBrokerBody {
  readonly body: string | Buffer | undefined
  readonly binary: BinaryBodyTelemetry | null
}

const hasParts = (req: BodyFields): boolean =>
  Array.isArray(req.multipartParts) && req.multipartParts.length > 0

/**
 * Strictly decode `bodyBase64` (canonical, non-empty base64; exclusive with `body` / `multipartParts`) and run the
 * content gates over both decodings. `null` when the request carries no raw binary body. A batch-pre-admitted request
 * (race burst) is refused: its batch admission never saw the decoded bytes.
 */
export function decodeBrokerBodyBase64(req: BodyFields, preAdmitted: boolean): Buffer | null {
  if (req.bodyBase64 === undefined) return null
  if (preAdmitted) {
    throw new BrokerDenied(
      'bodyBase64 is not admitted on batch-pre-admitted (race burst) requests.',
    )
  }
  if (req.body !== undefined || hasParts(req)) {
    throw new BrokerDenied('bodyBase64 is mutually exclusive with body and multipartParts.')
  }
  const encoded = req.bodyBase64.trim()
  const bytes = Buffer.from(encoded, 'base64')
  if (bytes.length === 0 || bytes.toString('base64') !== encoded) {
    throw new BrokerDenied('Invalid bodyBase64 payload: canonical non-empty base64 is required.')
  }
  const views = `${bytes.toString('utf8')}\n${bytes.toString('latin1')}`
  if (hasDestructiveContent(views)) {
    throw new BrokerDenied('Binary body blocked by Kovo destructive-payload denylist.')
  }
  if (containsWebshellSignature(views)) {
    throw new BrokerDenied('Binary body blocked by Kovo webshell signature filter.')
  }
  return bytes
}

/** The admission view of a request: a raw binary body is admitted as its byte-exact latin1 text. */
export function admissionViewOf(req: BrokerHttpRequest, binary: Buffer | null): BrokerHttpRequest {
  return binary ? { ...req, body: binary.toString('latin1') } : req
}

function setContentType(headers: Record<string, string>, value: string): void {
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === 'content-type') delete headers[key]
  }
  headers['content-type'] = value
}

/**
 * Stage the wire body, rewriting `headers` in place (multipart boundary content type; `application/octet-stream`
 * for a raw binary body without a caller content type).
 */
export function stageBrokerRequestBody(
  req: BodyFields,
  binary: Buffer | null,
  headers: Record<string, string>,
): StagedBrokerBody {
  if (binary) {
    const callerType = Object.entries(headers).find(([k]) => k.toLowerCase() === 'content-type')
    const contentType = callerType?.[1] ?? 'application/octet-stream'
    if (!callerType) setContentType(headers, contentType)
    return {
      body: binary,
      binary: {
        bodyKind: 'raw',
        partCount: 0,
        binaryPartCount: 0,
        binaryBytes: binary.byteLength,
        contentType,
      },
    }
  }
  if (!hasParts(req)) return { body: req.body, binary: null }
  const parts = req.multipartParts!
  const encoded = encodeMultipartParts(parts)
  setContentType(headers, encoded.contentType)
  return {
    body: encoded.body,
    binary: Buffer.isBuffer(encoded.body)
      ? {
          bodyKind: 'multipart',
          partCount: parts.length,
          binaryPartCount: parts.filter(p => p.contentBase64 !== undefined).length,
          binaryBytes: encoded.body.byteLength,
          contentType: encoded.contentType,
        }
      : null,
  }
}
