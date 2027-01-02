/**
 * Direct tests of the modules split from `gateway-loopback-handlers.ts`: the proxy's own answers
 * (`gateway-loopback-answers.ts`), the flow guards (`gateway-loopback-flow-guards.ts`), the shared admission
 * (`gateway-loopback-admission.ts`) and the `CONNECT` path (`gateway-loopback-connect.ts`). The proxy around them is
 * covered in `egress-tunnel-killswitch-and-lease.test.ts` and `gateway-own-answer.test.ts`.
 */
import assert from 'node:assert/strict'
import { EventEmitter, once } from 'node:events'
import { connect as netConnect } from 'node:net'
import type { Socket } from 'node:net'
import { Duplex } from 'node:stream'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  fixedDialTarget,
  forwardAdmitted,
  type LoopbackProxyRuntime,
} from '../src/server/boundary/egress/gateway-loopback-admission.ts'
import {
  writeConnectError,
  writeOwnAnswer,
  writeProxyErrorResponse,
} from '../src/server/boundary/egress/gateway-loopback-answers.ts'
import { handleLoopbackConnect } from '../src/server/boundary/egress/gateway-loopback-connect.ts'
import {
  armLoopbackFlowGuards,
  bindLoopbackFlowKillSwitch,
  killSwitchScopeLabel,
} from '../src/server/boundary/egress/gateway-loopback-flow-guards.ts'
import type { EgressPolicy, LoopbackProxyPolicy } from '../src/server/boundary/egress/gateway.ts'
import { CANONICAL_TARGET_DIAL } from '../src/server/core/ports/universe-dial.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { DEFAULT_MAX_TUNNEL_LIFETIME_MS } from '../src/server/run-safety-budgets.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { admitAnyForward, noLabTarget } from './helpers/admit-any-forward.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'

type Denial = Parameters<NonNullable<EgressPolicy['onDenied']>>[0]

const TARGET_URL = new URL('https://app.local/')
const TARGET = { url: TARGET_URL.href, origin: TARGET_URL.origin }

/** A client leg that keeps what was written to it. */
function clientLeg(): { leg: Duplex; written: () => string } {
  const chunks: Buffer[] = []
  const leg = new Duplex({
    read() {},
    write(chunk: Buffer, _encoding, done) {
      chunks.push(chunk)
      done()
    },
  })
  return { leg, written: () => Buffer.concat(chunks).toString('utf8') }
}

const statePolicy = (over: Partial<LoopbackProxyPolicy> = {}): LoopbackProxyPolicy => ({
  targetDial: CANONICAL_TARGET_DIAL,
  admitForward: admitAnyForward,
  labTargetOrigin: noLabTarget,
  ...over,
})

describe('loopback proxy answers', () => {
  test('a refusal carries its status, code, extra headers and message; an own answer is marked', async t => {
    const { origin } = await listenDisposable(t, (req, res) => {
      if (req.url === '/own') return writeOwnAnswer(res, 'time_limit', 'Upstream failed.')
      writeProxyErrorResponse(res, 403, 'scope_denied', 'Refused.', { 'x-extra': 'e' })
    })
    const refused = await fetch(`${origin}/`)
    assert.equal(refused.status, 403)
    assert.equal(refused.headers.get('x-kovo-egress-denied'), 'scope_denied')
    assert.equal(refused.headers.get('x-extra'), 'e')
    assert.equal(refused.headers.get('x-kovo-own-answer'), null)
    assert.equal(await refused.text(), 'Refused.')
    const own = await fetch(`${origin}/own`)
    assert.equal(own.status, 502)
    assert.equal(own.headers.get('x-kovo-egress-denied'), 'upstream_error')
    assert.equal(own.headers.get('x-kovo-own-answer'), 'time_limit')
    assert.equal(await own.text(), 'Upstream failed.')
  })

  test('a refusal after the head was sent cuts the response instead of writing into it', async t => {
    const { origin } = await listenDisposable(t, (_req, res) => {
      res.write('partial', () => writeProxyErrorResponse(res, 403, 'scope_denied', 'late'))
    })
    const res = await fetch(`${origin}/`)
    assert.equal(res.status, 200)
    await assert.rejects(res.text())
  })

  test('a CONNECT refusal is one exact head, and nothing on a destroyed leg', () => {
    const { leg, written } = clientLeg()
    writeConnectError(leg, 403, 'Forbidden', 'scope_denied', { 'X-Extra': 'e' })
    assert.equal(
      written(),
      'HTTP/1.1 403 Forbidden\r\nX-Kovo-Egress-Denied: scope_denied\r\nX-Extra: e\r\nConnection: close\r\n\r\n',
    )
    const gone = clientLeg()
    gone.leg.destroy()
    writeConnectError(gone.leg, 403, 'Forbidden', 'scope_denied')
    assert.equal(gone.written(), '')
  })
})

describe('loopback flow guards', () => {
  const arm = (ks: GlobalKillSwitch, log: string[]) => {
    const policy: EgressPolicy = { onDenied: d => void log.push(d.code) }
    const bound = bindLoopbackFlowKillSwitch(ks, null, policy, TARGET_URL)
    assert.ok(bound)
    const legs = [new EventEmitter(), new EventEmitter()]
    const teardown = () => void log.push('teardown')
    armLoopbackFlowGuards({ bound, tenantId: null, policy, target: TARGET, legs, teardown })
    return legs
  }

  test('an active switch refuses the binding and names its scope', () => {
    const ks = new GlobalKillSwitch()
    ks.trip({ reason: 'stop' })
    const denials: Denial[] = []
    const policy: EgressPolicy = { onDenied: d => void denials.push(d) }
    assert.equal(bindLoopbackFlowKillSwitch(ks, 't1', policy, TARGET_URL), null)
    const reason = 'Kill switch active for tenant "t1" scope.'
    assert.deepEqual(denials, [{ ...TARGET, code: 'kill_switch_active', reason }])
    assert.equal(killSwitchScopeLabel(null), 'global')
  })

  test('a trip records the denial, then tears down once and releases the binding', () => {
    const ks = new GlobalKillSwitch()
    const log: string[] = []
    const legs = arm(ks, log)
    assert.equal(ks.activeControllerCount(), 1)
    ks.trip({ reason: 'stop' })
    legs[0]!.emit('close')
    assert.deepEqual(log, ['kill_switch_active', 'teardown'])
    assert.equal(ks.activeControllerCount(), 0)
  })

  test('the lifetime ceiling severs an open flow at its bound, and never a closed one', t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const ks = new GlobalKillSwitch()
    const open: string[] = []
    const closed: string[] = []
    arm(ks, open)
    arm(ks, closed)[1]!.emit('close')
    t.mock.timers.tick(DEFAULT_MAX_TUNNEL_LIFETIME_MS - 1)
    assert.deepEqual(open, [])
    t.mock.timers.tick(1)
    assert.deepEqual(open, ['tunnel_lifetime_exceeded', 'teardown'])
    assert.deepEqual(closed, [])
    assert.equal(ks.activeControllerCount(), 0)
  })
})

describe('loopback forward admission', () => {
  const url = new URL('https://app.local/x')
  const dial = fixedDialTarget(url, { host: '127.0.0.1' })

  test('a fixed dial names the given loopback address and its family', () => {
    assert.deepEqual(dial, {
      url,
      hostname: 'app.local',
      addresses: [{ address: '127.0.0.1', family: 4 }],
    })
    assert.deepEqual(fixedDialTarget(url, { host: '::1' }).addresses, [
      { address: '::1', family: 6 },
    ])
  })

  test('a refused tunnel is answered 403, a refused request severs its client unanswered', async () => {
    const denials: Denial[] = []
    const state = statePolicy({
      admitForward: () => Promise.reject(new Error('not granted')),
      onDenied: d => void denials.push(d),
    })
    const tunnel = clientLeg()
    assert.equal(await forwardAdmitted(state, { kind: 'tunnel', url }, dial, tunnel.leg), false)
    assert.match(
      tunnel.written(),
      /^HTTP\/1\.1 403 Forbidden\r\nX-Kovo-Egress-Denied: scope_denied/,
    )
    const request = clientLeg()
    const hop = { kind: 'request', method: 'GET', url } as const
    assert.equal(await forwardAdmitted(state, hop, dial, request.leg), false)
    assert.equal(request.leg.destroyed, true)
    assert.equal(request.written(), '')
    const denial = {
      url: url.href,
      origin: url.origin,
      code: 'scope_denied',
      reason: 'not granted',
    }
    assert.deepEqual(denials, [denial, denial])
  })

  test('an admitted hop dials only while its client is still there', async () => {
    const { leg } = clientLeg()
    const hop = { kind: 'tunnel', url } as const
    assert.equal(await forwardAdmitted(statePolicy(), hop, dial, leg), true)
    leg.destroy()
    assert.equal(await forwardAdmitted(statePolicy(), hop, dial, leg), false)
  })
})

describe('loopback CONNECT path', () => {
  /** A server whose `CONNECT`s go straight to the handler; `state` is what its client authenticates as. */
  async function connectServer(
    t: TestContext,
    state: LoopbackProxyPolicy | null,
    ks = new GlobalKillSwitch(),
  ) {
    const runtime = {
      host: {
        resolveEgressKillSwitch: () => ({ ks, tenantId: null }),
        collectAllowedPortsFromPolicy: () => new Set([443]),
        resolveDynamicLoopbackPolicy: () => ({ egress: state, scopePolicy: undefined }),
      },
      defaultState: statePolicy(),
      authenticate: () => state,
      trackSocket: () => undefined,
    } as unknown as LoopbackProxyRuntime
    const { server, port } = await listenDisposable(t, (_req, res) => void res.end())
    server.on('connect', (req, socket, head) => {
      void handleLoopbackConnect(runtime, req, socket as Socket, head)
    })
    return async (authority: string): Promise<{ socket: Socket; head: string }> => {
      const socket = netConnect({ host: '127.0.0.1', port })
      t.after(() => socket.destroy())
      socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`)
      const [chunk] = (await once(socket, 'data')) as [Buffer]
      return { socket, head: chunk.toString('utf8') }
    }
  }

  const refusal = (head: string) => [
    head.split('\r\n')[0],
    /X-Kovo-Egress-Denied: (\S+)/.exec(head)?.[1],
  ]

  test('refuses in order: authentication, authority, kill switch, port', async t => {
    const anonymous = await connectServer(t, null)
    assert.deepEqual(refusal((await anonymous('no-port')).head), [
      'HTTP/1.1 407 Proxy Authentication Required',
      'proxy_auth_required',
    ])
    const ks = new GlobalKillSwitch()
    const connect = await connectServer(t, statePolicy(), ks)
    const port = ['HTTP/1.1 403 Forbidden', 'proxy_connect_denied']
    assert.deepEqual(refusal((await connect('app.local:8443')).head), port)
    ks.trip({ reason: 'stop' })
    const tripped = ['HTTP/1.1 403 Forbidden', 'kill_switch_active']
    assert.deepEqual(refusal((await connect('app.local:8443')).head), tripped)
    const malformed = ['HTTP/1.1 400 Bad Request', 'invalid_url']
    assert.deepEqual(refusal((await connect('no-port')).head), malformed)
  })

  test('an admitted tunnel relays both directions to the validated address', async t => {
    const echo = (socket: Socket) => void socket.on('error', () => undefined).pipe(socket)
    const upstream = await listenDisposableStream(fromTest(t), echo, { port: 0 })
    assert.ok(upstream.kind === 'tcp')
    const hops: string[] = []
    const connect = await connectServer(
      t,
      statePolicy({
        allowLocalLab: true,
        allowLocalLabOrigin: () => true,
        allowOrigin: origin => origin.startsWith('https:'),
        resolveHost: async () => ['127.0.0.1'],
        admitForward: async hop => {
          assert.ok(hop.kind === 'tunnel')
          hops.push(hop.url.origin)
        },
      }),
    )
    const { socket, head } = await connect(`app.local:${upstream.port}`)
    assert.equal(head, 'HTTP/1.1 200 Connection Established\r\n\r\n')
    assert.deepEqual(hops, [`https://app.local:${upstream.port}`])
    socket.write('\x16hello') // a TLS record's first byte: an opaque tunnel refuses any other opening
    const [echoed] = (await once(socket, 'data')) as [Buffer]
    assert.equal(echoed.toString('utf8'), '\x16hello')
  })
})
