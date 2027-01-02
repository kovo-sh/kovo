/**
 * How a `kovo-db-tap` connection ends on the host: one peer dials the real host socket and speaks the tee's framing by
 * hand, so the stream can stop at a chosen moment. Only the Docker CLI is a stand-in.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import type { TestContext } from 'node:test'
import { startLabDbTap } from '../src/server/runtime/lab/lab-db-tap-sidecar.ts'
import type { DbWireObservation } from '../src/server/runtime/lab/lab-tap-statement-log.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-phase-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const RUN_ID = 'run-tap-phases'
const PREAMBLE = Buffer.from([127, 0, 0, 1, 0, 80])
const frame = (dir: number, body: Buffer): Buffer => {
  const head = Buffer.from([dir, 0, 0, 0, 0])
  head.writeUInt32BE(body.length, 1)
  return Buffer.concat([head, body])
}
const startup = Buffer.concat([
  ...[Buffer.from([0, 0, 0, 18]), Buffer.from([0, 3, 0, 0])],
  Buffer.from('user\0app\0\0'),
])

/** Send `bytes` to a fresh tap, close the stream, and check that exactly `expected` was sealed. */
async function seals(
  t: TestContext,
  bytes: Buffer,
  attestDelayMs: number,
  expected: readonly string[],
): Promise<void> {
  const sensorDir = mkdtempSync(join(scratch, 's-'))
  const docker: DockerRunner = async args => {
    if (args[0] === 'network')
      return JSON.stringify({ cid1234: { Name: 'app-1', IPv4Address: '127.0.0.1/8' } })
    if (args[0] !== 'inspect') return ''
    await new Promise(r => setTimeout(r, attestDelayMs))
    return JSON.stringify({ 'dev.kovo.lab': '1', 'dev.kovo.run': RUN_ID })
  }
  const seen: DbWireObservation[] = []
  const tap = await startLabDbTap(docker, {
    ...{ runId: RUN_ID, networkName: 'kovo-lab-phases', service: 'db', aliases: ['db'] },
    ...{ protocol: 'postgres', port: 5432, upstreamContainer: 'kovo-lab-db-phases', sensorDir },
    ...{ image: 'node:24-bookworm-slim', user: '1000:1000', portability: ROOTFUL_DOCKER_PLAN },
    ...{
      ownerLabels: { 'dev.kovo.owner-pid': '4242' },
      signal: undefined,
      onContainerNamed: () => undefined,
    },
    emit: () => undefined,
    onObservation: o => void seen.push(o),
  })
  t.after(() => tap.close())
  const name = readdirSync(sensorDir).find(n => n.endsWith('.sock')) ?? assert.fail('no socket')
  await new Promise<void>((resolve, reject) => {
    const socket = connect({ path: join(sensorDir, name) }, () => socket.end(bytes))
    socket
      .resume()
      .on('close', () => resolve())
      .on('error', reject)
  })
  // The host may accept the connection only after this side closed it.
  while (seen.length < expected.length) {
    assert.equal(t.signal.aborted, false)
    await new Promise(r => setTimeout(r, 5))
  }
  assert.deepEqual(await tap.drained(t.signal), { kind: 'drained' })
  const kinds = seen.map(({ event }) =>
    'kind' in event ? event.kind : 'message' in event ? event.message : event.protocol,
  )
  assert.deepEqual(kinds, expected)
}

for (const [when, delay] of [
  ['after the peer is known', 0],
  ['while the peer is still being identified', 150],
] as const) {
  test(`a host stream that stops mid-message ${when} is sealed as truncated, after what was read`, async t => {
    const cut = Buffer.concat([PREAMBLE, frame(0, startup), frame(0, Buffer.from('Q\0'))])
    await seals(t, cut, delay, ['startup', 'stream_truncated'])
  })
  test(`a clean end frame ${when} seals no truncation, and frames after it are not read`, async t => {
    const query = Buffer.concat([Buffer.from([0x51, 0, 0, 0, 13]), Buffer.from('SELECT 1\0')])
    const whole = [PREAMBLE, frame(0, startup), frame(0, query), frame(2, Buffer.alloc(0))]
    const late = frame(0, query)
    await seals(t, Buffer.concat([...whole, late]), delay, ['startup', 'query'])
  })
}

test('an unknown frame direction is a decode failure that ends the connection', async t => {
  const bad = Buffer.concat([PREAMBLE, frame(0, startup), frame(9, startup), frame(0, startup)])
  await seals(t, bad, 0, ['startup', 'decode_failed'])
})
