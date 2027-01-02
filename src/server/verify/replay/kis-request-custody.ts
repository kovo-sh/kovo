/**
 * The persisted binary upload custody of one KIS wire exchange: byte-identical when every part's headers, content and
 * archive entries scan clean, else withheld. The body is scanned part by part: as one piece, an archive between two
 * boundary lines is no readable archive, so the scan would see only its compressed bytes.
 */
import type { WireHeadersLike } from '../../kernel/evidence-view/wire-leaf-primitives.ts'
import { wireHeaderValues } from '../../kernel/wire-leaves.ts'
import { multipartPartBytes } from '../../protocol/multipart-envelope.ts'
import type { BinarySecretScanResult } from './kis-wire-fidelity.ts'

interface RequestCustodyPlanes {
  readonly requestHeaders?: WireHeadersLike | null | undefined
  readonly requestBodyBase64?: string | undefined
  readonly requestBodyTruncated?: boolean | undefined
}

/** `{}` when the exchange recorded no upload custody. */
export function sanitizeKisRequestCustody(
  e: RequestCustodyPlanes,
  scan: (bytes: Uint8Array) => BinarySecretScanResult,
): { readonly requestBodyBase64?: string; readonly requestBodyTruncated?: boolean } {
  if (typeof e.requestBodyBase64 !== 'string') return {}
  const bytes = Buffer.from(e.requestBodyBase64, 'base64')
  const contentType = wireHeaderValues(e.requestHeaders).values.get('content-type')?.[0] ?? ''
  const parts = multipartPartBytes(contentType, bytes)
  const isClean =
    e.requestBodyTruncated === false &&
    parts !== null &&
    [Buffer.from(parts.map(p => p.head).join('\n'), 'latin1'), ...parts.map(p => p.bytes)].every(
      b => scan(b).kind === 'clean',
    )
  return isClean
    ? { requestBodyBase64: e.requestBodyBase64, requestBodyTruncated: false }
    : { requestBodyBase64: '', requestBodyTruncated: true }
}
