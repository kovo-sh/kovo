/**
 * The lab copy gate as a program of its own (`layer: runtime`): `node main.ts <settings file>`, with nothing installed
 * beside it. It is not part of any installation yet. The settings file is one JSON object with exactly these texts:
 *
 *   host, port      where it takes requests, on the network it shares with the server alone
 *   socketPath      the engine's socket
 *   recordFile      the record of the labs Kovo booted, mounted read-only (`lab-record.ts`)
 *   stateDir        a folder on a volume of its own, for its journal
 *   helperImage     the pinned Node image its own containers run
 *   egressFile      the file `lab-egress/gate.mjs`
 *   reachNetwork    the internal network the server reaches copies on
 *
 * It must run with a restart policy: only a gate that starts again lets a lab go on that a killed one left paused.
 */
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { freemem } from 'node:os'
import type { LabCopyAnswer } from '../../../domain/lab-copies.ts'
import { LabCopyGate } from './gate.ts'
import { asRecord, asText } from './refusal.ts'

const [settingsFile = ''] = process.argv.slice(2)
const settings = asRecord(JSON.parse(readFileSync(settingsFile, 'utf8')))
const setting = (name: string): string => {
  const value = asText(settings[name])
  if (value !== '') return value
  throw new Error(`the settings of the lab copy gate name no ${name}`)
}

/** One JSON line. It may quote the engine or a lab's database, so it goes to the gate's own log and nowhere else. */
const log = (event: string, err: unknown): void => {
  const causes = err instanceof AggregateError ? err.errors.map(String) : []
  process.stderr.write(`${JSON.stringify({ kovoCopyGate: event, error: String(err), causes })}\n`)
}

const gate = new LabCopyGate({
  socketPath: setting('socketPath'),
  recordFile: setting('recordFile'),
  stateDir: setting('stateDir'),
  helperImage: setting('helperImage'),
  egressProgram: readFileSync(setting('egressFile'), 'utf8'),
  reachNetwork: setting('reachNetwork'),
  // What the machine could still give (`MemAvailable`): a container sees the memory of its engine's machine here.
  freeMemory: freemem,
  log,
})

const stopping = new AbortController()

async function answered(request: IncomingMessage, gone: AbortSignal): Promise<LabCopyAnswer> {
  if (request.method !== 'POST' || request.url !== '/')
    return { kind: 'malformed_request', reason: 'Every request is a POST to /.' }
  const chunks: Buffer[] = []
  for await (const chunk of request) chunks.push(chunk as Buffer)
  return gate.answer(Buffer.concat(chunks).toString('utf8'), gone)
}

async function serve(request: IncomingMessage, response: ServerResponse): Promise<void> {
  const gone = new AbortController()
  response.on('close', () => {
    if (!response.writableFinished) gone.abort(new Error('the caller hung up'))
  })
  const answer = await answered(request, AbortSignal.any([gone.signal, stopping.signal]))
  response.setHeader('content-type', 'application/json')
  response.end(JSON.stringify(answer))
}

await gate.recover()
const server = createServer((request, response) => {
  serve(request, response).catch((err: unknown) => {
    log('request_lost', err)
    response.destroy()
  })
})
for (const name of ['SIGTERM', 'SIGINT'] as const)
  process.once(name, () => {
    stopping.abort(new Error('the gate is stopping'))
    server.close()
    void gate.idle().then(() => {
      server.closeAllConnections()
      process.exit(0)
    })
  })
server.listen(Number(setting('port')), setting('host'), () => {
  process.stdout.write(`${JSON.stringify({ kovoCopyGate: 'listening' })}\n`)
})
