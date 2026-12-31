/**
 * Rung 1 (<5s, `$0`, loopback only): the spare port of `TcpSentinelPorts` when `open`, `take` and `closeAll` overlap a bind
 * that is still running. Every port is a real listener; the `attachErrors` hook hands each one over as its bind finishes.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { connect, type AddressInfo, type Server, type Socket } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { setImmediate as nextTurn } from 'node:timers/promises'
import { TcpSentinelPorts } from '../src/server/boundary/transport/canary-broker-internal-sentinel.ts'

const HERE = '127.0.0.1'
const ELSEWHERE = '127.0.0.2'
const UNBINDABLE = 'fe80::1' // link-local without a scope: the kernel refuses it
const IDLE_MS = 60_000

function sentinelPorts(t: TestContext) {
  const bound: Server[] = []
  const ports = new TcpSentinelPorts({
    plan: () => ({
      ...{ mode: 'internal_tcp_sentinel', runId: 'run', carrier: 'carrier', secret: 'secret' },
    }),
    admit: () => true,
    record: () => {},
    now: () => 0,
    attachErrors: server => void bound.push(server),
  })
  t.after(() => ports.closeAll())
  /** The addresses of the ports that still listen, in the order they were bound. */
  const listening = () =>
    bound.flatMap(server => (server.listening ? [(server.address() as AddressInfo).address] : []))
  /** Wait until `count` binds have finished, and the code after each has run. */
  const binds = async (count: number) => {
    const signal = AbortSignal.timeout(5_000)
    while (bound.length < count) {
      signal.throwIfAborted()
      await nextTurn()
    }
    await nextTurn()
  }
  return { ports, bound, listening, binds }
}

/** Connect to a taken port without sending; resolves once the port has destroyed its idle side of the connection. */
async function idleOut(t: TestContext, server: Server | undefined, port: number): Promise<void> {
  assert.ok(server)
  const signal = AbortSignal.timeout(5_000)
  const accepted = once(server, 'connection', { signal }) as Promise<[Socket]>
  // The client keeps its own side open, so only the idle time ends the connection.
  const client = connect({ port, host: HERE, allowHalfOpen: true }).resume()
  t.after(() => client.destroy())
  const [socket] = await accepted
  await once(socket, 'close', { signal })
}

describe('the spare TCP sentinel port', () => {
  it('closes a first port that finishes binding after closeAll', async t => {
    const { ports, bound, listening } = sentinelPorts(t)
    const opening = ports.open(HERE, IDLE_MS)
    assert.equal(ports.take('early'), null)
    ports.closeAll()
    await opening
    assert.deepEqual([bound.length, listening()], [1, []])
    assert.equal(ports.take('late'), null)
  })

  it('closes a re-armed port that finishes binding after closeAll', async t => {
    const { ports, listening, binds } = sentinelPorts(t)
    await ports.open(HERE, IDLE_MS)
    assert.notEqual(ports.take('a'), null)
    assert.equal(ports.take('b'), null, 'the next spare is still binding')
    ports.closeAll()
    await binds(2)
    assert.deepEqual(listening(), [])
    assert.equal(ports.take('c'), null)
  })

  it('closes a port that finishes binding after the address changed', async t => {
    const { ports, bound, listening } = sentinelPorts(t)
    await Promise.all([ports.open(HERE, IDLE_MS), ports.open(ELSEWHERE, IDLE_MS)])
    assert.equal(bound.length, 2)
    assert.deepEqual(listening(), [ELSEWHERE])
    assert.notEqual(ports.take('a'), null)
  })

  it('keeps one of two binds when the same address is closed and opened again', async t => {
    const { ports, bound, listening } = sentinelPorts(t)
    const first = ports.open(HERE, IDLE_MS)
    ports.closeAll()
    await Promise.all([first, ports.open(HERE, IDLE_MS)])
    assert.equal(bound.length, 2)
    assert.deepEqual(listening(), [HERE])
  })

  it('keeps a spare that is already bound when the address changes, and re-arms on the new one', async t => {
    const { ports, listening, binds } = sentinelPorts(t)
    await ports.open(HERE, IDLE_MS)
    await ports.open(ELSEWHERE, IDLE_MS)
    assert.deepEqual(listening(), [HERE])
    assert.notEqual(ports.take('a'), null)
    await binds(2)
    assert.deepEqual(listening(), [HERE, ELSEWHERE])
  })

  it('has no spare after a failed re-arm until it is opened again', async t => {
    const { ports } = sentinelPorts(t)
    await ports.open(HERE, IDLE_MS)
    await ports.open(UNBINDABLE, IDLE_MS)
    const warned = once(process, 'warning', { signal: AbortSignal.timeout(5_000) })
    assert.notEqual(ports.take('a'), null)
    const [warning] = (await warned) as [NodeJS.ErrnoException]
    assert.equal(warning.code, 'KOVO_CANARY_TCP_SENTINEL_ARM')
    assert.equal(ports.take('b'), null)
    await assert.rejects(ports.open(UNBINDABLE, IDLE_MS))
    assert.equal(ports.take('b'), null)
    await ports.open(HERE, IDLE_MS)
    assert.notEqual(ports.take('b'), null)
  })

  it('applies the idle time of the last open, also to a port still binding or already taken', async t => {
    const binding = sentinelPorts(t)
    await Promise.all([binding.ports.open(HERE, IDLE_MS), binding.ports.open(HERE, 50)])
    const spare = binding.bound.find(server => server.listening)
    await idleOut(t, spare, binding.ports.take('a') ?? assert.fail('no spare'))

    const taken = sentinelPorts(t)
    await taken.ports.open(HERE, IDLE_MS)
    const port = taken.ports.take('a') ?? assert.fail('no spare')
    await taken.ports.open(HERE, 50)
    await idleOut(t, taken.bound[0], port)
  })
})
