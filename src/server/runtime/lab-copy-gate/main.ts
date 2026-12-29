/**
 * The lab copy gate as a program of its own (`layer: runtime`): `node main.ts`, with nothing installed beside it. It is
 * not part of any installation yet. Its settings come from its own environment, each of them required:
 *
 *   KOVO_COPY_GATE_LISTEN          `address:port` it takes requests on, on the network it shares with the server alone
 *   KOVO_COPY_GATE_SOCKET          the engine's socket
 *   KOVO_COPY_GATE_LABS            the record of the labs Kovo booted, mounted read-only (`lab-record.ts`)
 *   KOVO_COPY_GATE_STATE           a folder on a volume of its own, for its journal
 *   KOVO_COPY_GATE_HELPER_IMAGE    the pinned Node image its own containers run
 *   KOVO_COPY_GATE_EGRESS_PROGRAM  the file `lab-egress/gate.mjs`
 *   KOVO_COPY_GATE_REACH_NETWORK   the internal network the server reaches copies on
 *
 * It must run with a restart policy: only a gate that starts again lets a lab go on that a killed one left paused.
 */
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { freemem } from 'node:os'
import type { LabCopyAnswer } from '../../../domain/lab-copies.ts'
import { LabCopyGate } from './gate.ts'

const setting = (name: string): string => {
  const value = process.env[`KOVO_COPY_GATE_${name}`]
  if (value) return value
  throw new Error(`the lab copy gate needs KOVO_COPY_GATE_${name}`)
}

/** One JSON line. It may quote the engine or a lab's database, so it goes to the gate's own log and nowhere else. */
const log = (event: string, err: unknown): void => {
  const causes = err instanceof AggregateError ? err.errors.map(String) : []
  process.stderr.write(`${JSON.stringify({ kovoCopyGate: event, error: String(err), causes })}\n`)
}

const listen = new URL(`tcp://${setting('LISTEN')}`)
const gate = new LabCopyGate({
  socketPath: setting('SOCKET'),
  recordFile: setting('LABS'),
  stateDir: setting('STATE'),
  helperImage: setting('HELPER_IMAGE'),
  egressProgram: readFileSync(setting('EGRESS_PROGRAM'), 'utf8'),
  reachNetwork: setting('REACH_NETWORK'),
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
    void gate.idle().then(() => process.exit(0))
  })
server.listen(Number(listen.port), listen.hostname, () => {
  process.stdout.write(`${JSON.stringify({ kovoCopyGate: 'listening' })}\n`)
})
