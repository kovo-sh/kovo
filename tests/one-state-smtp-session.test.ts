/**
 * Rung 1 (<5s, `$0`, loopback only): one mail session of the network sinkhole, driven in the event orders its state has to
 * keep apart: a command line or a body cut between two reads, a peer that goes on talking after the session ended, and
 * a peer that hangs up in the middle. The real host stream answers; only the docker CLI is faked.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { CAPTURED_WIRE_VAULT_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { SMTP_MAX_COMMAND_LINE_OCTETS } from '../src/server/runtime/lab/lab-net-sinkhole-codecs.ts'
import {
  startLabNetSinkhole,
  type NetSinkholeWitness,
} from '../src/server/runtime/lab/lab-net-sinkhole-sidecar.ts'
import { ROOTFUL_DOCKER_PLAN } from './helpers/relay-portability-plans.ts'

const GREETING = '220 kovo-sinkhole ESMTP\r\n'
const GO_AHEAD = '354 End data with <CR><LF>.<CR><LF>\r\n'
const OK = '250 OK\r\n'
const BYE = '221 Bye\r\n'
const TOO_BIG = '552 5.3.4 Message size exceeds fixed maximum message size\r\n'
const TOO_LONG = '500 Line too long\r\n'
const SESSION_PORT = 40_000
const OTHER_PORT = 40_001

async function mailHost(t: TestContext) {
  const sensorDir = mkdtempSync(join(tmpdir(), 'kss-'))
  const witnesses: NetSinkholeWitness[] = []
  const sinkhole = await startLabNetSinkhole(async () => '{}', {
    portability: ROOTFUL_DOCKER_PLAN,
    runId: 'run-smtp-a',
    networkName: 'kovo-lab-test',
    subnet: '10.220.4.0/28',
    sensorDir,
    image: 'node:24-bookworm-slim',
    user: '1000:1000',
    ownerLabels: { 'dev.kovo.owner-pid': '1' },
    signal: undefined,
    onContainerNamed: () => undefined,
    emit: (kind, _message, detail) => {
      if (kind === 'lab.net_sinkhole.witness')
        witnesses.push(detail as unknown as NetSinkholeWitness)
    },
  })
  t.after(async () => {
    await sinkhole.close()
    rmSync(sensorDir, { recursive: true, force: true })
  })

  /** A peer that keeps its own side open after the host ended, so it can still send. */
  const dial = async (peerPort: number) => {
    const socket = connect({ path: join(sensorDir, 'sink.sock'), allowHalfOpen: true })
    t.after(() => socket.destroy())
    let text = ''
    socket.on('data', (chunk: Buffer) => (text += chunk.toString('latin1')))
    const ended = once(socket, 'end').then(() => text)
    const preamble = Buffer.from([2, 10, 220, 4, 2, 0, 0, 0, 25])
    preamble.writeUInt16BE(peerPort, 5)
    socket.write(preamble)
    const replied = async (all: string): Promise<void> => {
      while (text.length < all.length) await once(socket, 'data')
      assert.equal(text, all)
    }
    await replied(GREETING)
    return { socket, replied, ended }
  }
  /** A whole other session: when it is over, the host has read what was sent before it. */
  const hostHasRead = async (): Promise<void> => {
    const other = await dial(OTHER_PORT)
    other.socket.end('QUIT\r\n')
    assert.equal(await other.ended, GREETING + BYE)
  }
  /** What the host recorded of the session under test, one short line per witness. */
  const recorded = (): string[] =>
    witnesses
      .filter(w => w.peerPort === SESSION_PORT)
      .map(({ event }) =>
        event.kind === 'smtp_command'
          ? `${event.verb}|${event.argument}`
          : event.kind === 'smtp_data'
            ? `body|${event.text}`
            : event.kind === 'decode_failed'
              ? event.detail
              : event.kind,
      )
  return { session: await dial(SESSION_PORT), hostHasRead, recorded }
}

describe('one mail session: bytes that arrive in several reads', () => {
  it('a command line cut between two reads is recorded once, whole', async t => {
    const { session, hostHasRead, recorded } = await mailHost(t)
    session.socket.write('NOOP\r\nMAIL FR')
    await session.replied(GREETING + OK)
    session.socket.write('OM:<a@x>\r')
    await hostHasRead()
    assert.deepEqual(recorded(), ['NOOP|'])
    session.socket.write('\nQUIT\r\n')
    assert.equal(await session.ended, GREETING + OK + OK + BYE)
    assert.deepEqual(recorded(), ['NOOP|', 'MAIL|FROM:<a@x>', 'QUIT|'])
  })

  it('bodies that start in a later read than DATA stay apart, and the line after one is a command', async t => {
    const { session, recorded } = await mailHost(t)
    session.socket.write('DATA\r\n')
    await session.replied(GREETING + GO_AHEAD)
    session.socket.write('QUIT\r\n.\r\nDATA\r\n')
    await session.replied(GREETING + GO_AHEAD + OK + GO_AHEAD)
    session.socket.write('two\r\n.\r\nQU')
    await session.replied(GREETING + GO_AHEAD + OK + GO_AHEAD + OK)
    session.socket.write('IT\r\n')
    assert.equal(await session.ended, GREETING + GO_AHEAD + OK + GO_AHEAD + OK + BYE)
    assert.deepEqual(recorded(), ['DATA|', 'body|QUIT\r\n', 'DATA|', 'body|two\r\n', 'QUIT|'])
  })
})

describe('one mail session: bytes that arrive after the host ended it', () => {
  const OVER = CAPTURED_WIRE_VAULT_MAX_BYTES + 1
  const LINE = SMTP_MAX_COMMAND_LINE_OCTETS
  const cases = [
    {
      ...{ why: 'QUIT', open: 'NOOP\r\n', opened: OK, last: 'QUIT\r\nNOOP\r\n', reply: BYE },
      seen: ['NOOP|', 'QUIT|'],
    },
    {
      ...{ why: 'an endless line', open: 'NOOP\r\n', opened: OK, last: 'A'.repeat(LINE) },
      ...{ reply: TOO_LONG, seen: ['NOOP|', `SMTP command line over ${LINE} octets`] },
    },
    {
      ...{ why: 'a body over the ceiling', open: 'DATA\r\n', opened: GO_AHEAD },
      ...{ last: 'A'.repeat(OVER), reply: TOO_BIG },
      seen: ['DATA|', `SMTP DATA body over ${CAPTURED_WIRE_VAULT_MAX_BYTES} bytes (${OVER} read)`],
    },
  ]
  for (const { why, open, opened, last, reply, seen } of cases)
    it(`after ${why}: nothing more is recorded or answered`, async t => {
      const { session, hostHasRead, recorded } = await mailHost(t)
      session.socket.write(open)
      await session.replied(GREETING + opened)
      session.socket.write(last)
      assert.equal(await session.ended, GREETING + opened + reply)
      session.socket.write('\r\n.\r\nMAIL FROM:<late@x>\r\n')
      await hostHasRead()
      session.socket.end('QUIT\r\n')
      await hostHasRead()
      assert.deepEqual(recorded(), seen)
    })
})

describe('one mail session: the peer hangs up before the host ended it', () => {
  for (const [where, sent, reply, seen] of [
    ['a command line', 'NOOP\r\nMAIL FROM:<a@x>', OK, ['NOOP|']],
    ['a body', 'DATA\r\nhalf a message\r\n', GO_AHEAD, ['DATA|']],
  ] as const)
    it(`in the middle of ${where}: the unfinished part leaves no witness`, async t => {
      const { session, hostHasRead, recorded } = await mailHost(t)
      session.socket.end(sent)
      assert.equal(await session.ended, GREETING + reply)
      await hostHasRead()
      assert.deepEqual(recorded(), seen)
    })
})
