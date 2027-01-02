/**
 * A fork's loopback forwarder on a host with no free port, and what its teardown leaves behind (`$0`, no Docker).
 *
 * Every `EADDRINUSE` here is the kernel's own: the `listen` fault injection sends a port-0 bind to a port another
 * listener holds. The real `exposeFork`, forwarder, fork lifetime and `checkoutFork` run; only the engine CLI is scripted.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { connect, Server } from 'node:net'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type Mock, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { labForkIds, textOf } from '../src/server/core/ids/lab-ids.ts'
import { hostRuntimeOver, liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { HostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  FORK_CHECKOUT_BIND_RETRY_BACKOFF_MS,
  LAB_LOOPBACK_BIND_RETRY_BACKOFF_MS,
} from '../src/server/run-safety-budgets.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { exposeFork } from '../src/server/runtime/lab/lab-fork-ingress-proxy.ts'
import { openForkLifetime } from '../src/server/runtime/lab/lab-fork-lifetime.ts'
import { createForkLoopbackForwarder } from '../src/server/runtime/lab/lab-proxy-relay.ts'
import {
  loopbackBindFaultOf,
  parseProcNetTcpStates,
  readHostTcpSocketStates,
} from '../src/server/boundary/transport/loopback-bind-fault.ts'
import { forwarderCensus } from '../src/server/runtime/sandbox/container-supervisor-forwarders.ts'
import { checkoutFork } from '../src/server/verify/coding-prove/prove-fork-checkout.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { fromTest } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'

const FORK = labForkIds.of('kovo_fork_a')
const NONE = { listeners: 0, sockets: 0 }
const RELAY_BINDS = LAB_LOOPBACK_BIND_RETRY_BACKOFF_MS.length + 1
/** The live reading: this process's own held listener is in it wherever `/proc/net/tcp` exists. */
const TCP_STATES =
  process.platform === 'linux'
    ? /tcp_states=(?:\w+:\d+,)*LISTEN:[1-9]\d*[,)]/
    : /tcp_states=unavailable\)/
const CHECKOUTS = FORK_CHECKOUT_BIND_RETRY_BACKOFF_MS.length + 1

async function until(what: string, done: () => boolean): Promise<void> {
  const signal = AbortSignal.timeout(5_000)
  while (!done()) await delay(5, undefined, { signal }).catch(() => assert.fail(what))
}

/** `<dir>/fork.sock` whose upstream reads and never answers or ends: `open` holds its live connections. */
async function silentForkSocket(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kfea-'))
  const open = new Set<Socket>()
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const onConnection = (socket: Socket): void => {
    socket.allowHalfOpen = true
    open.add(socket)
    socket.resume()
    socket.on('error', () => undefined)
    socket.on('close', () => open.delete(socket))
  }
  await listenDisposableStream(fromTest(t), onConnection, { socketPath: join(dir, 'fork.sock') })
  return { dir, open }
}

/** Send the first `refusals` port-0 binds to a held port; `onBind` runs as each one starts. */
async function refuseBinds(t: TestContext, refusals: number, onBind: () => void = () => {}) {
  t.mock.method(console, 'warn', () => {})
  const holder = await listenDisposableStream(fromTest(t), s => s.destroy(), { host: '127.0.0.1' })
  const held = holder.kind === 'tcp' ? holder.port : assert.fail('tcp listener expected')
  const real = Server.prototype.listen as (this: Server, ...args: unknown[]) => Server
  const servers: Server[] = []
  t.mock.method(Server.prototype, 'listen', function (this: Server, ...args: unknown[]) {
    if (args[0] !== 0) return real.apply(this, args)
    servers.push(this)
    const port = servers.length <= refusals ? held : 0
    const listening = real.call(this, port, ...args.slice(1))
    onBind()
    return listening
  })
  return { held, servers }
}

/** `exposeFork` of one fork over a scripted engine, under its own lifetime. */
function exposing(t: TestContext, proxyDir: string, signal: AbortSignal) {
  const network = 'kovo-lab-forknet-a'
  const lifetime = openForkLifetime(FORK, async () => ({ kind: 'gone', faults: [] }))
  t.after(() => lifetime.close())
  const docker = async (argv: readonly string[]) =>
    argv[0] === 'inspect' ? JSON.stringify({ [network]: { IPAddress: '10.89.0.10' } }) : ''
  const io = { pod: { endpoint: { kind: 'host' }, docker } } as unknown as Parameters<
    typeof exposeFork
  >[0]
  const input = {
    ...{ runId: 'run-a', forkId: FORK, container: 'kovo-lab-fork-a', forkNetwork: network },
    ...{ peers: [], bridges: new Map(), port: 3000, signal },
    binding: { kind: 'booted_run_proxy', proxyDir, proxyContainer: 'kovo-lab-proxy-a' },
    originBase: { scheme: 'http', host: '127.0.0.1', bind: '127.0.0.1' },
  } as const
  return { lifetime, exposed: exposeFork(io, input, { runId: 'run-a', created: [] }, lifetime) }
}

const refused = (port: number): Promise<boolean> =>
  new Promise(resolve => {
    const socket = connect({ host: '127.0.0.1', port })
    socket.once('connect', () => (socket.destroy(), resolve(false)))
    socket.once('error', () => resolve(true))
  })

describe('a fork forwarder leaves nothing behind', () => {
  it('teardown closes the listener, held clients, and the upstream of a half-closed client', async t => {
    const upstream = await silentForkSocket(t)
    const { lifetime, exposed } = exposing(t, upstream.dir, t.signal)
    const port = Number(new URL((await exposed).origin).port)
    const clients = [0, 1].map(() => connect({ host: '127.0.0.1', port, allowHalfOpen: true }))
    for (const client of clients) client.on('error', () => undefined).resume()
    clients[0]!.write('GET / HTTP/1.1\r\nConnection: keep-alive\r\n\r\n')
    clients[1]!.end('GET / HTTP/1.0\r\n\r\n')
    await until('both relays open', () => upstream.open.size === 2)
    assert.deepEqual(forwarderCensus(), { listeners: 1, sockets: 4 })
    await lifetime.close()
    await until('every socket is closed', () => forwarderCensus().sockets === 0)
    assert.deepEqual(forwarderCensus(), NONE)
    assert.equal(await refused(port), true)
  })

  it('an abort while the bind is under way leaves no listener', async t => {
    const upstream = await silentForkSocket(t)
    const round = new AbortController()
    const { servers } = await refuseBinds(t, 0, () => round.abort(new Error('round over')))
    await assert.rejects(exposing(t, upstream.dir, round.signal).exposed)
    await delay(50) // a bind that lands after the abort
    assert.deepEqual([servers.length, servers.some(s => s.listening)], [1, false])
    assert.deepEqual(forwarderCensus(), NONE)
  })

  it('a fork torn down during the bind backoff stops binding', async t => {
    const upstream = await silentForkSocket(t)
    const { servers } = await refuseBinds(t, Infinity)
    const { lifetime, exposed } = exposing(t, upstream.dir, t.signal)
    const failed = assert.rejects(exposed)
    await until('a first bind', () => servers.length > 0)
    await lifetime.close()
    await failed
    const binds = servers.length
    await delay(150)
    assert.equal(servers.length, binds)
    assert.deepEqual(forwarderCensus(), NONE)
  })
})

describe('a port-0 bind refused as EADDRINUSE', () => {
  it('is bound again after a backoff', async t => {
    const upstream = await silentForkSocket(t)
    const { servers } = await refuseBinds(t, 2)
    const bound = await createForkLoopbackForwarder(upstream.dir, FORK, '127.0.0.1', t.signal)
    assert.equal(servers.length, 3)
    assert.deepEqual(forwarderCensus(), { listeners: 1, sockets: 0 })
    await new Promise(resolve => bound.server.close(resolve))
    assert.deepEqual(forwarderCensus(), NONE)
  })

  it('that persists rejects with its raw fields and no listener', async t => {
    const upstream = await silentForkSocket(t)
    const { held, servers } = await refuseBinds(t, Infinity)
    const bind = createForkLoopbackForwarder(upstream.dir, FORK, '127.0.0.1', t.signal)
    await assert.rejects(bind, (error: Error) => {
      const { code, port, syscall } = loopbackBindFaultOf(error) ?? assert.fail('a bind fault')
      assert.deepEqual([code, port, syscall], ['EADDRINUSE', held, 'listen'])
      assert.match(error.message, /code=EADDRINUSE errno=-?\d+ syscall=listen address=127\.0\.0\.1/)
      assert.match(error.message, /tracked_listeners=0 tracked_sockets=0 tcp_states=/)
      assert.match(error.message, TCP_STATES)
      return true
    })
    assert.equal(servers.length, RELAY_BINDS)
    const warned = (console.warn as unknown as Mock<typeof console.warn>).mock.calls
    assert.equal(warned.length, RELAY_BINDS - 1)
    for (const { arguments: words } of warned) assert.match(String(words[0]), TCP_STATES)
    assert.deepEqual(forwarderCensus(), NONE)
  })

  it('any other bind failure is not tried again', async t => {
    const upstream = await silentForkSocket(t)
    const { servers } = await refuseBinds(t, 0)
    const elsewhere = '192.0.2.1' as '127.0.0.1' // TEST-NET-1: no interface here has it
    const bind = createForkLoopbackForwarder(upstream.dir, FORK, elsewhere, t.signal)
    await assert.rejects(bind, { code: 'EADDRNOTAVAIL' })
    assert.equal(servers.length, 1)
    assert.deepEqual(forwarderCensus(), NONE)
  })

  it('is found through causes and aggregates, and a cyclic chain ends', () => {
    const bind = Object.assign(new Error('listen EADDRINUSE'), { code: 'EADDRINUSE' })
    const nested = new Error('launch', { cause: new AggregateError([new Error('x'), bind]) })
    assert.equal(loopbackBindFaultOf(nested)?.code, 'EADDRINUSE')
    const cyclic = new Error('a')
    cyclic.cause = new Error('listen EADDRINUSE in text only', { cause: cyclic })
    assert.equal(loopbackBindFaultOf(cyclic), null)
  })
})

const TCP_HEADER =
  '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode'
const tcpTable = (...codes: readonly string[]): string =>
  [
    TCP_HEADER,
    ...codes.map(
      (st, sl) =>
        `${String(sl).padStart(4)}: 0100007F:0277 0100007F:A64F ${st} 00000000:00000000 00:00000000 00000000 0 0 1 1`,
    ),
    '',
  ].join('\n')

describe('the host TCP sockets by state', () => {
  it('are counted from the kernel table, with states it has none of left out', () => {
    const all = '01 02 03 04 05 06 07 08 09 0A 0B 0C'.split(' ')
    assert.deepEqual(parseProcNetTcpStates(tcpTable(...all, '01', '0a', '0D')), {
      ...{ ESTABLISHED: 2, SYN_SENT: 1, SYN_RECV: 1, FIN_WAIT1: 1, FIN_WAIT2: 1, TIME_WAIT: 1 },
      ...{ CLOSE: 1, CLOSE_WAIT: 1, LAST_ACK: 1, LISTEN: 2, CLOSING: 1, NEW_SYN_RECV: 1 },
      UNKNOWN_0D: 1,
    })
    for (const none of ['', TCP_HEADER, 'not a socket table', '   0: 0100007F:0277'])
      assert.deepEqual(parseProcNetTcpStates(none), {})
  })

  it('add up IPv4 and IPv6, most first, and read unavailable without a table', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kfea-net-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    assert.equal(readHostTcpSocketStates(dir), 'tcp_states=unavailable')
    writeFileSync(join(dir, 'tcp'), tcpTable('0A', '06', '06'))
    assert.equal(readHostTcpSocketStates(dir), 'tcp_states=TIME_WAIT:2,LISTEN:1')
    writeFileSync(join(dir, 'tcp6'), tcpTable('0A', '0A', '01'))
    assert.equal(readHostTcpSocketStates(dir), 'tcp_states=LISTEN:3,TIME_WAIT:2,ESTABLISHED:1')
  })
})

/** `checkoutFork` over a lab whose launch binds the real forwarder; `runtime` drives the checkout's own backoff. */
function checkoutOver(
  t: TestContext,
  proxyDir: string,
  runtime: HostRuntime,
  signal: AbortSignal,
  onCounter: (name: string) => void = () => {},
) {
  const counters: string[] = []
  const port: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async launch => {
        const bound = await createForkLoopbackForwarder(proxyDir, FORK, '127.0.0.1', launch)
        t.after(() => void bound.server.close())
        return {
          kind: 'forked',
          fork: {
            ...{ forkId: textOf(FORK), origin: `http://127.0.0.1:${bound.port}` },
            ...{ fsSentinel: { kind: 'not_armed' }, dbSnapshots: NO_FORK_DB },
            ...{ ...FRESH_FORK_POD, ...FORK_IDLE, dispose: async () => {} },
          },
        }
      },
    },
  }
  const checkout = checkoutFork(
    {
      ...{ forkUniverse: port, targetOrigin: 'http://127.0.0.1:1' },
      onCounter: name => {
        counters.push(name)
        onCounter(name)
      },
    },
    {
      ...{ signal, clock: new ProveRoundClock(runtime), explore: false, round: 1 },
      ...{ mints: new Map(), oobMints: [], fork: newSharedRoundForkLedger() },
    },
  )
  const count = (name: string) => counters.filter(c => c === `coding_prove.fork.${name}`).length
  return { checkout, count }
}

/** The live clock whose waits are recorded and end at once, or never. */
function steppedRuntime(waits: number[], ends: 'at_once' | 'never'): HostRuntime {
  return hostRuntimeOver({
    monotonicNow: () => liveHostRuntime.monotonicNow(),
    wallNow: () => liveHostRuntime.wallNow(),
    schedule: (ms, fire, liveness) => {
      waits.push(ms)
      if (ends === 'at_once') return liveHostRuntime.schedule(0, fire, liveness)
      return { dispose: () => {} } as ReturnType<HostRuntime['schedule']>
    },
  })
}

describe('a fork checkout that found no loopback port', () => {
  it('is issued again after a backoff, and forks', async t => {
    const upstream = await silentForkSocket(t)
    await refuseBinds(t, RELAY_BINDS)
    const waits: number[] = []
    const run = checkoutOver(t, upstream.dir, steppedRuntime(waits, 'at_once'), t.signal)
    assert.equal((await run.checkout).kind, 'forked')
    assert.deepEqual([run.count('checkout_bind_refused'), run.count('checkout_retried')], [1, 1])
    const [base] = FORK_CHECKOUT_BIND_RETRY_BACKOFF_MS
    assert.ok(waits.length === 1 && waits[0]! >= base! / 2 && waits[0]! <= base!, String(waits))
  })

  it('every time fails closed with the raw fields and no listener', async t => {
    const upstream = await silentForkSocket(t)
    const { servers } = await refuseBinds(t, Infinity)
    const waits: number[] = []
    const run = checkoutOver(t, upstream.dir, steppedRuntime(waits, 'at_once'), t.signal)
    const out = await run.checkout
    assert.ok(out.kind === 'failed' && out.failure.kind === 'launch_failed', JSON.stringify(out))
    assert.match(out.failure.detail, /code=EADDRINUSE errno=-?\d+ syscall=listen/)
    assert.match(out.failure.detail, TCP_STATES)
    assert.match(out.failure.detail, new RegExp(`checkout_attempts=${CHECKOUTS}\\)$`))
    assert.equal(servers.length, CHECKOUTS * RELAY_BINDS)
    assert.deepEqual([waits.length, run.count('checkout_retried')], [CHECKOUTS - 1, CHECKOUTS - 1])
    assert.deepEqual(forwarderCensus(), NONE)
  })

  it('ends at once when the round aborts during the backoff', async t => {
    const upstream = await silentForkSocket(t)
    const { servers } = await refuseBinds(t, Infinity)
    const round = new AbortController()
    const runtime = steppedRuntime([], 'never') // only the abort can end this wait
    const run = checkoutOver(t, upstream.dir, runtime, round.signal, name => {
      if (name.endsWith('checkout_bind_refused'))
        setImmediate(() => round.abort(new Error('round over')))
    })
    const failure = { kind: 'aborted', detail: 'round over' }
    assert.deepEqual(await run.checkout, { kind: 'failed', failure })
    assert.deepEqual([servers.length, run.count('checkout_retried')], [RELAY_BINDS, 0])
    assert.deepEqual(forwarderCensus(), NONE)
  })
})
