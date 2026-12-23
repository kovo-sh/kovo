/**
 * The HTTPS listener of the lab's `kovo-idp` service ({@link LabIdp}): the lab's egress gate sends the routed sign-in
 * hosts here by TLS name, and the certificate is the lab CA's leaf for exactly those hosts. It keeps nothing on disk;
 * `scripts/lab-idp.ts` is the container's entry point.
 */
import { createServer } from 'node:https'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { z } from 'zod'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../../run-safety-budgets.ts'
import type { ExtHttpReply } from './ext-mock-http.ts'
import type { LabIdpConfig } from './lab-idp-config.ts'
import { LabIdp } from './lab-idp.ts'

/** The file `kovo-trust` hands the service (`packages/cli/src/lab-egress.mjs` `trustDelivery`). */
export const labIdpTlsSchema = z.strictObject({
  port: z.number().int().min(0).max(65535),
  hosts: z.array(z.string().min(1)).min(1),
  cert: z.string().min(1),
  key: z.string().min(1),
})

/** The request body, or null when it exceeds the capture budget. */
async function readBody(req: IncomingMessage): Promise<Buffer | null> {
  const chunks: Buffer[] = []
  let bytes = 0
  for await (const chunk of req as AsyncIterable<Buffer>) {
    bytes += chunk.length
    if (bytes > CAPTURED_WIRE_VAULT_MAX_BYTES) return null
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

function send(res: ServerResponse, answer: ExtHttpReply): void {
  res.writeHead(answer.status, answer.headers.flat())
  res.end(answer.body)
}

const failure = (status: number, error: string): ExtHttpReply => ({
  status,
  headers: [['content-type', 'application/json']],
  body: JSON.stringify({ error }),
})

export async function startLabIdp(
  config: LabIdpConfig,
  tls: z.infer<typeof labIdpTlsSchema>,
  nowMs: () => number,
): Promise<{ port: number; close: () => Promise<void> }> {
  const idp = new LabIdp(config, { ledgerBudgetBytes: CAPTURED_WIRE_VAULT_MAX_BYTES, nowMs })
  const hosts = new Set(tls.hosts)
  const answer = async (req: IncomingMessage): Promise<ExtHttpReply> => {
    const host = URL.parse(`https://${req.headers.host ?? ''}`)?.hostname
    if (host === undefined || !hosts.has(host)) return failure(421, 'misdirected_request')
    const body = await readBody(req)
    if (body === null) return failure(413, 'request_too_large')
    const headers: Array<[string, string]> = []
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2)
      headers.push([req.rawHeaders[i] ?? '', req.rawHeaders[i + 1] ?? ''])
    return idp.handle(host, { method: req.method ?? 'GET', path: req.url ?? '/', headers, body })
  }
  const server = createServer({ cert: tls.cert, key: tls.key }, (req, res) => {
    answer(req).then(
      reply => send(res, reply),
      (error: unknown) => {
        // The request may hold a client secret or a code: log the error's own words only.
        console.error(`kovo-idp: ${error instanceof Error ? error.message : String(error)}`)
        send(res, failure(500, 'server_error'))
      },
    )
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(tls.port, () => {
      server.off('error', reject)
      resolve()
    })
  })
  return {
    port: (server.address() as AddressInfo).port,
    close: () =>
      new Promise((resolve, reject) => {
        server.closeAllConnections()
        server.close(error => (error === undefined ? resolve() : reject(error)))
      }),
  }
}
