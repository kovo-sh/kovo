import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { test } from 'node:test'

// @ts-expect-error untyped zero-dependency CLI module
import { humanMonitorCommand, openQmpSession } from '../packages/cli/src/runtime/qmp.mjs'

type Command = { execute: string; arguments?: Record<string, unknown>; id: number }

/** In-memory QEMU end of the stream. `answer` scripts each command after the capabilities handshake. */
class FakeQemu extends EventEmitter {
  readonly commands: Command[] = []
  destroyed = false
  private readonly answer: (command: Command, qemu: FakeQemu) => void

  constructor(answer: (command: Command, qemu: FakeQemu) => void) {
    super()
    this.answer = answer
  }

  write(text: string): void {
    const command = JSON.parse(text) as Command
    this.commands.push(command)
    if (command.execute === 'qmp_capabilities') this.send({ return: {}, id: command.id })
    else this.answer(command, this)
  }

  send(...messages: object[]): void {
    this.emit(
      'data',
      Buffer.from(messages.map(message => `${JSON.stringify(message)}\r\n`).join('')),
    )
  }

  destroy(): void {
    if (this.destroyed) return
    this.destroyed = true
    this.emit('close')
  }
}

async function open(qemu: FakeQemu, opts: { timeoutMs?: number } = {}) {
  const opening = openQmpSession(qemu, opts)
  qemu.send({ QMP: { version: {}, capabilities: [] } })
  const opened = await opening
  assert.equal(opened.kind, 'ok')
  if (opened.kind !== 'ok') throw new Error('unreachable')
  return opened.session
}

function assertPoisoned(
  reply: { kind: string; reason?: string; poisoned?: boolean },
  reason: RegExp,
): void {
  assert.equal(reply.kind, 'error')
  assert.equal(reply.poisoned, true)
  assert.match(reply.reason ?? '', reason)
}

test('every command carries a distinct increasing id, and concurrent calls get their own replies', async () => {
  const qemu = new FakeQemu((command, q) => q.send({ return: command.execute, id: command.id }))
  const session = await open(qemu)
  const replies = await Promise.all(['a', 'b', 'c'].map(name => session.execute(name)))
  assert.deepEqual(
    replies,
    ['a', 'b', 'c'].map(value => ({ kind: 'ok', value })),
  )
  const ids = qemu.commands.map(command => command.id)
  assert.equal(ids.length, 4)
  assert.ok(ids.every((id, i) => Number.isInteger(id) && (i === 0 || id > (ids[i - 1] as number))))
  session.close()
  assert.equal(qemu.destroyed, true)
})

test('replies with a foreign or missing id never answer the command in flight', async () => {
  const qemu = new FakeQemu((command, q) => {
    q.send(
      { return: 'foreign', id: command.id - 1 },
      { return: 'no id' },
      { return: 'mine', id: command.id },
    )
  })
  const session = await open(qemu)
  assert.deepEqual(await session.execute('query-status'), { kind: 'ok', value: 'mine' })
  session.close()
})

test('a timeout destroys the stream, and the late reply never answers the next command', async () => {
  const qemu = new FakeQemu(() => {})
  const session = await open(qemu, { timeoutMs: 5 })
  const first = session.execute('slow')
  const queued = session.execute('queued')
  assertPoisoned(await first, /did not answer.*slow/)
  assert.equal(qemu.destroyed, true)

  const slow = qemu.commands.at(-1) as Command
  assert.equal(slow.execute, 'slow')
  qemu.send({ return: 'late', id: slow.id }, { return: 'late', id: slow.id + 1 })
  assertPoisoned(await queued, /did not answer.*slow/)
  assertPoisoned(await session.execute('next'), /did not answer.*slow/)
  assert.equal(qemu.commands.at(-1), slow, 'nothing is written after the timeout')
})

test('a timeout reports the last uncorrelated message', async () => {
  const qemu = new FakeQemu((_command, q) =>
    q.send({ error: { class: 'GenericError', desc: 'JSON parse error' } }),
  )
  const session = await open(qemu, { timeoutMs: 5 })
  assertPoisoned(await session.execute('query-status'), /JSON parse error/)
})

test('a missing greeting times out as a poisoned open', async () => {
  const qemu = new FakeQemu(() => {})
  assertPoisoned(await openQmpSession(qemu, { timeoutMs: 5 }), /greeting/)
  assert.equal(qemu.destroyed, true)
})

test('events before, between and after replies are surfaced in order and leave replies intact', async () => {
  const qemu = new FakeQemu((command, q) => {
    q.send(
      { event: 'STOP', data: { n: 1 } },
      { event: 'RESUME' },
      { return: 'done', id: command.id },
      { event: 'STOP', data: { n: 2 } },
    )
  })
  const session = await open(qemu)
  assert.deepEqual(await session.execute('stop'), { kind: 'ok', value: 'done' })
  assert.deepEqual(await session.waitForEvent('STOP'), {
    kind: 'ok',
    event: { event: 'STOP', data: { n: 1 } },
  })
  assert.deepEqual(await session.waitForEvent('STOP'), {
    kind: 'ok',
    event: { event: 'STOP', data: { n: 2 } },
  })
  assert.deepEqual(await session.waitForEvent('RESUME'), { kind: 'ok', event: { event: 'RESUME' } })
  session.close()
})

test('an event carrying the id of the command in flight is not its reply', async () => {
  const qemu = new FakeQemu((command, q) => {
    q.send({ event: 'STOP', id: command.id, return: 'event' }, { return: 'reply', id: command.id })
  })
  const session = await open(qemu)
  assert.deepEqual(await session.execute('stop'), { kind: 'ok', value: 'reply' })
  session.close()
})

test('a pending waitForEvent does not block commands and gets the event when it arrives', async () => {
  const qemu = new FakeQemu((command, q) => q.send({ return: 'ok', id: command.id }))
  const session = await open(qemu)
  const waiting = session.waitForEvent('SHUTDOWN')
  assert.deepEqual(await session.execute('query-status'), { kind: 'ok', value: 'ok' })
  qemu.send({ event: 'SHUTDOWN' })
  assert.deepEqual(await waiting, { kind: 'ok', event: { event: 'SHUTDOWN' } })
  session.close()
})

test('an event that never arrives poisons the session', async () => {
  const qemu = new FakeQemu(() => {})
  const session = await open(qemu, { timeoutMs: 5 })
  assertPoisoned(await session.waitForEvent('SHUTDOWN'), /SHUTDOWN/)
  assert.equal(qemu.destroyed, true)
})

test('an event received before the connection dropped is still readable; the next wait fails', async () => {
  const qemu = new FakeQemu(() => {})
  const session = await open(qemu)
  qemu.send({ event: 'SHUTDOWN' })
  qemu.destroy()
  assert.deepEqual(await session.waitForEvent('SHUTDOWN'), {
    kind: 'ok',
    event: { event: 'SHUTDOWN' },
  })
  assertPoisoned(await session.waitForEvent('SHUTDOWN'), /connection closed/)
})

test('malformed framing poisons the session and drops the rest of the chunk', async () => {
  const qemu = new FakeQemu((command, q) => {
    q.emit('data', `{broken\n${JSON.stringify({ return: 'after', id: command.id })}\n`)
  })
  const session = await open(qemu)
  assertPoisoned(await session.execute('query-status'), /malformed JSON/)
  assert.equal(qemu.destroyed, true)
})

test('a command the VM rejects fails alone and leaves the session usable', async () => {
  const qemu = new FakeQemu((command, q) => {
    if (command.execute === 'bad')
      q.send({ error: { class: 'CommandNotFound', desc: 'nope' }, id: command.id })
    else q.send({ return: command.arguments ? 'hmp failure\r\n' : {}, id: command.id })
  })
  const session = await open(qemu)
  assert.deepEqual(await session.execute('bad'), { kind: 'error', reason: 'CommandNotFound: nope' })
  assert.deepEqual(await humanMonitorCommand(session, 'hostfwd_add'), {
    kind: 'error',
    reason: 'hmp failure',
  })
  assert.deepEqual(await session.execute('good'), { kind: 'ok', value: {} })
  session.close()
})
