/**
 * What a `SocketReader` read reports for every order of socket events: a cut stream (`error`) is never read as a clean
 * end, bytes that arrived stay readable, and an abort ends only its own read. The loopback cases show which events a
 * real peer causes; the others emit them on a real, unconnected socket, so that several land in one turn.
 */
import assert from 'node:assert/strict'
import { getEventListeners, once } from 'node:events'
import { connect, Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import { SocketReader, wireFailureOf } from '../src/server/boundary/egress/wire-stream.ts'
import { listenDisposable } from './helpers/disposable.ts'

const CLOSED = /^Error: proxy closed the connection during handshake$/
const CUT = Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' })
const isCut = (err: unknown): boolean => err === CUT
/** A read nobody wakes fails with a timeout instead of hanging the file. */
const live = (): AbortSignal => {
  const limit = new AbortController()
  setTimeout(() => limit.abort(new Error('never woken')), 1_000).unref()
  return limit.signal
}
const turn = (): Promise<void> => new Promise(resolve => setImmediate(resolve))

function open() {
  const socket = new Socket()
  return { socket, reader: new SocketReader(socket) }
}

async function loopbackRead(t: TestContext, hangUp: (peer: Socket) => void): Promise<string> {
  const { server, port } = await listenDisposable(t, () => undefined)
  // A bare TCP peer: the HTTP parser never sees the socket.
  server.removeAllListeners('connection')
  server.on('connection', (peer: Socket) => {
    peer.on('error', () => {})
    peer.once('data', () => hangUp(peer))
  })
  const socket = connect(port, '127.0.0.1')
  t.after(() => socket.destroy())
  await once(socket, 'connect')
  const read = new SocketReader(socket).readExactly(2, AbortSignal.timeout(2_000))
  socket.write('go')
  return read.then(
    () => 'bytes',
    (err: NodeJS.ErrnoException) => err.code ?? String(err),
  )
}

test('a waiting read tells a real peer that ended from one that reset the connection', async t => {
  assert.match(await loopbackRead(t, peer => peer.end('1')), CLOSED)
  assert.equal(await loopbackRead(t, peer => peer.resetAndDestroy()), 'ECONNRESET')
})

for (const event of ['end', 'close'] as const)
  test(`"${event}" ends a waiting read and every later one`, async () => {
    const { socket, reader } = open()
    const read = reader.readExactly(1, live())
    socket.emit(event)
    await assert.rejects(read, CLOSED)
    await assert.rejects(reader.readUntil('\n', 16, live()), CLOSED)
  })

test('a failure stays the answer whether "end" or "close" comes before or after it', async () => {
  for (const events of [['error', 'close'], ['end', 'error', 'close'], ['error']]) {
    const emitAll = (socket: Socket) => {
      for (const event of events) socket.emit(event, ...(event === 'error' ? [CUT] : []))
    }
    const waiting = open()
    const read = waiting.reader.readExactly(1, live())
    emitAll(waiting.socket)
    await assert.rejects(read, isCut, `waiting: ${events}`)

    const idle = open()
    emitAll(idle.socket)
    await assert.rejects(idle.reader.readExactly(1, live()), isCut, `idle: ${events}`)
    await assert.rejects(idle.reader.readUntil('\n', 16, live()), isCut, `idle: ${events}`)
  }
})

test('a failure after a read already reported the end replaces the end', async () => {
  const { socket, reader } = open()
  socket.emit('end')
  await assert.rejects(reader.readExactly(1, live()), CLOSED)
  socket.emit('error', CUT)
  await assert.rejects(reader.readExactly(1, live()), isCut)
})

test('bytes that arrived before the end or the failure are read first', async () => {
  for (const [event, expected] of [
    ['end', CLOSED],
    ['error', isCut],
  ] as const) {
    const { socket, reader } = open()
    const read = reader.readExactly(2, live())
    socket.emit('data', Buffer.from('abc'))
    socket.emit(event, CUT)
    assert.equal((await read).toString(), 'ab')
    assert.equal((await reader.readExactly(1, live())).toString(), 'c')
    await assert.rejects(reader.readExactly(1, live()), expected)
  }
})

test('too few bytes and then the end or the failure is no short read', async () => {
  for (const [event, expected] of [
    ['end', CLOSED],
    ['error', isCut],
  ] as const) {
    const { socket, reader } = open()
    const read = reader.readUntil('\n', 16, live())
    socket.emit('data', Buffer.from('ab'))
    socket.emit(event, CUT)
    await assert.rejects(read, expected)
    assert.equal(reader.takeBuffered().toString(), 'ab')
  }
})

test('an abort ends the waiting read only: the next read gets the bytes', async () => {
  const { socket, reader } = open()
  const cancel = new AbortController()
  const read = reader.readExactly(1, cancel.signal)
  cancel.abort()
  await assert.rejects(read, err => wireFailureOf(err) === 'deadline_abort')
  const next = reader.readExactly(1, live())
  socket.emit('data', Buffer.from('a'))
  assert.equal((await next).toString(), 'a')
})

test('an abort in the same turn as another event: bytes win over it, it wins over the end and the failure', async () => {
  const aborted = (err: unknown) => wireFailureOf(err) === 'deadline_abort'
  for (const event of ['data', 'end', 'error']) {
    const { socket, reader } = open()
    const cancel = new AbortController()
    const read = reader.readExactly(1, cancel.signal)
    socket.emit(event, event === 'data' ? Buffer.from('a') : CUT)
    cancel.abort()
    if (event === 'data') assert.equal((await read).toString(), 'a')
    else await assert.rejects(read, aborted, event)
  }
})

test('a read that waited for several chunks leaves no abort listener behind', async () => {
  const { socket, reader } = open()
  const signal = live()
  const read = reader.readExactly(3, signal)
  for (const chunk of ['a', 'b', 'c']) {
    assert.equal(getEventListeners(signal, 'abort').length, 1)
    socket.emit('data', Buffer.from(chunk))
    await turn()
  }
  assert.equal((await read).toString(), 'abc')
  assert.equal(getEventListeners(signal, 'abort').length, 0)
})

test('of two overlapping reads the newer one is woken; aborting the older one leaves it waiting', async () => {
  const { socket, reader } = open()
  const cancel = new AbortController()
  const older = reader.readExactly(1, cancel.signal)
  const newer = reader.readExactly(1, live())
  cancel.abort()
  await assert.rejects(older, err => wireFailureOf(err) === 'deadline_abort')
  socket.emit('data', Buffer.from('a'))
  assert.equal((await newer).toString(), 'a')
})

test('a late chunk is kept but reopens neither an ended nor a failed stream', async () => {
  for (const [event, expected] of [
    ['end', CLOSED],
    ['error', isCut],
  ] as const) {
    const { socket, reader } = open()
    socket.emit(event, CUT)
    socket.emit('data', Buffer.from('a'))
    await assert.rejects(reader.readExactly(2, live()), expected)
    assert.equal(reader.takeBuffered().toString(), 'a')
  }
})
