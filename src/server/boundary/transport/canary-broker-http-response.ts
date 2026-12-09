import type { ServerResponse } from 'node:http'

/** Write a complete static response with explicit HTTP/1.1 framing. */
export function writeStaticCanaryResponse(
  res: ServerResponse,
  status: number,
  body: string,
  contentType: string,
  headers: Record<string, string>,
  head: boolean,
): void {
  const byteLen = Buffer.byteLength(body, 'utf8')
  res.writeHead(status, {
    ...headers,
    'Content-Type': contentType,
    'Content-Length': String(byteLen),
  })
  if (head) res.end()
  else res.end(body)
}
