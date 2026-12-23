/**
 * Static canary listener replies (`layer: boundary`): one complete response with explicit HTTP/1.1 framing, shared by
 * every callback / readback route of the broker's listeners (`canary-broker-listeners.ts`).
 */
import type { OutgoingHttpHeaders, ServerResponse } from 'node:http'

/** Write a complete static response with explicit HTTP/1.1 framing. */
export function writeStaticCanaryResponse(
  res: ServerResponse,
  status: number,
  body: string | Uint8Array,
  contentType: string,
  headers: Readonly<OutgoingHttpHeaders>,
  head: boolean,
): void {
  res.writeHead(status, {
    ...headers,
    'Content-Type': contentType,
    'Content-Length': String(typeof body === 'string' ? Buffer.byteLength(body) : body.byteLength),
  })
  if (head) res.end()
  else res.end(body)
}
