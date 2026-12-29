/**
 * The lab copy gate as a program of its own (`layer: runtime`): `node main.ts <settings file>` (`settings.ts`), with nothing
 * installed beside it. `kovo` starts it as a service of its stack (`packages/cli/assets/docker-compose-copies.yml`), so far
 * only for Kovo's own tests.
 *
 * It must run with a restart policy: only a gate that starts again lets a lab go on that a killed one left paused.
 */
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { LabCopyAnswer } from '../../../domain/lab-copies.ts'
import { LabCopyGate } from './gate.ts'
import { readSettings } from './settings.ts'

const [settingsFile = ''] = process.argv.slice(2)
const { host, port, setup } = readSettings(settingsFile)
const gate = new LabCopyGate(setup)

async function answered(
  request: IncomingMessage,
  gone: AbortSignal,
  begins: () => void,
): Promise<LabCopyAnswer> {
  if (request.method !== 'POST' || request.url !== '/')
    return { kind: 'malformed_request', reason: 'Every request is a POST to /.' }
  const chunks: Buffer[] = []
  for await (const chunk of request) chunks.push(chunk as Buffer)
  return gate.answer(Buffer.concat(chunks).toString('utf8'), gone, begins)
}

async function serve(request: IncomingMessage, response: ServerResponse): Promise<void> {
  const gone = new AbortController()
  response.on('close', () => {
    if (!response.writableFinished) gone.abort(new Error('the caller hung up'))
  })
  const answer = await answered(request, gone.signal, () => response.writeProcessing())
  response.setHeader('content-type', 'application/json')
  response.end(JSON.stringify(answer))
}

const server = createServer((request, response) => {
  serve(request, response).catch((err: unknown) => {
    setup.log('request_lost', err)
    response.destroy()
  })
})
for (const name of ['SIGTERM', 'SIGINT'] as const)
  process.once(name, () => {
    server.close()
    void gate.stop().then(() => {
      server.closeAllConnections()
      process.exit(0)
    })
  })
// What could not be removed is no reason to take no requests: the next start, or a `remove` of the lab, tries again.
await gate.recover().catch((err: unknown) => setup.log('left_behind', err))
server.listen(port, host, () => {
  process.stdout.write(`${JSON.stringify({ kovoCopyGate: 'listening' })}\n`)
})
