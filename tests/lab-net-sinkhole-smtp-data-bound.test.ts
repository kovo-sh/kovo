/**
 * The `kovo-net-sinkhole` host stream bounds an SMTP DATA body by the capture budget `CAPTURED_WIRE_VAULT_MAX_BYTES`:
 * an oversize body is answered `552` and never sealed into an `smtp_data` witness; an in-budget body is kept whole.
 * No Docker: a fake engine answers peer attestation; the AF_UNIX host stream and the SMTP state machine are real.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { startLabNetSinkhole } from '../src/server/runtime/lab/lab-net-sinkhole-sidecar.ts'
import type { NetSinkholeWitness } from '../src/server/runtime/lab/lab-net-sinkhole-sidecar.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-sink-smtp-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const RUN_ID = 'run-sink-smtp'
const NETWORK = 'kovo-lab-sink-smtp'
const USER = `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`

const docker: DockerRunner = async args => {
  if (args[0] === 'network' && args[1] === 'inspect')
    return JSON.stringify({ cid1: { Name: 'kovo-lab-app-1', IPv4Address: '127.0.0.1/8' } })
  if (args[0] === 'inspect') return JSON.stringify({ 'dev.kovo.lab': '1', 'dev.kovo.run': RUN_ID })
  return ''
}

function smtpPreamble(): Buffer {
  const b = Buffer.alloc(9)
  b[0] = 2
  Buffer.from([127, 0, 0, 1]).copy(b, 1)
  b.writeUInt16BE(40_000, 5)
  b.writeUInt16BE(25, 7)
  return b
}

async function withSinkhole(
  body: (socketPath: string) => Promise<void>,
): Promise<NetSinkholeWitness[]> {
  const sensorDir = mkdtempSync(join(scratch, 'n-'))
  const witnesses: NetSinkholeWitness[] = []
  const sinkhole = await startLabNetSinkhole(docker, {
    portability: ROOTFUL_DOCKER_PLAN,
    runId: RUN_ID,
    networkName: NETWORK,
    subnet: '10.220.4.0/28',
    sensorDir,
    image: 'node:24-bookworm-slim',
    user: USER,
    ownerLabels: { 'dev.kovo.owner-pid': '4242' },
    signal: undefined,
    onContainerNamed: () => undefined,
    emit: (kind, _message, detail) => {
      if (kind === 'lab.net_sinkhole.witness')
        witnesses.push(detail as unknown as NetSinkholeWitness)
    },
  })
  try {
    await body(join(sensorDir, 'sink.sock'))
  } finally {
    await sinkhole.close()
  }
  return witnesses
}

/** One SMTP session: write the whole client transcript, then collect replies until the host closes. */
function session(socketPath: string, transcript: Buffer): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = connect(socketPath)
    const chunks: Buffer[] = []
    socket.on('connect', () => socket.write(Buffer.concat([smtpPreamble(), transcript])))
    socket.on('data', (chunk: Buffer) => chunks.push(chunk))
    socket.on('close', () => resolve(Buffer.concat(chunks).toString('latin1')))
    socket.on('error', reject)
  })
}

const ENVELOPE = 'EHLO app\r\nMAIL FROM:<a@app.test>\r\nRCPT TO:<canary-m@sink.example>\r\nDATA\r\n'

describe('kovo-net-sinkhole SMTP DATA stays inside the capture budget', () => {
  test('clean twin: an in-budget body is accepted (250) and sealed as one smtp_data witness', async () => {
    let replies = ''
    const witnesses = await withSinkhole(async socketPath => {
      replies = await session(
        socketPath,
        Buffer.from(`${ENVELOPE}Subject: hi\r\n\r\nbody\r\n.\r\nQUIT\r\n`),
      )
    })
    assert.match(replies, /354 [^\n]*\n250 OK\r\n221 Bye\r\n$/)
    const data = witnesses.filter(w => w.event.kind === 'smtp_data')
    assert.equal(data.length, 1)
  })

  test('an over-budget DATA body is rejected with 552 and never sealed verbatim into a run event', async () => {
    const oversize = Buffer.alloc(CAPTURED_WIRE_VAULT_MAX_BYTES + 64 * 1024, 'A')
    let replies = ''
    const witnesses = await withSinkhole(async socketPath => {
      replies = await session(
        socketPath,
        Buffer.concat([Buffer.from(ENVELOPE), oversize, Buffer.from('\r\n.\r\nQUIT\r\n')]),
      )
    })
    const sealed = witnesses.flatMap(w => (w.event.kind === 'smtp_data' ? [w.event] : []))
    const largest = Math.max(0, ...sealed.map(e => e.text.length))
    assert.ok(
      largest <= CAPTURED_WIRE_VAULT_MAX_BYTES,
      `smtp_data witness text is ${largest} bytes (> capture budget ${CAPTURED_WIRE_VAULT_MAX_BYTES})`,
    )
    assert.match(replies, /\r\n552 /, 'over-budget DATA must be answered 552, like ext-mock-smtp')
  })
})
