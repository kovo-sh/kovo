/**
 * Rung-1 (<5s) loopback guards for the `kovo.sync` release barrier (`prove-burst.ts`): distinct arms and identical
 * clone thunks reach a real 127.0.0.1 server concurrently (the server only answers once EVERY arm of the group is in
 * flight; a serialized send would time out as 504), responses return in index order, bad sizes fail closed as
 * `sandbox_api_misuse`, and the origin quiesce lease spans the barrier: a proof barrier rides the round lease
 * (released at round end), an explore barrier holds its own exclusive lease, released in `finally` even when an arm
 * fails.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { valueOf } from './helpers/result-arms.ts'

/** Arms per server group: a group answers only once all of its arms are in flight together. */
const GROUP_SIZE: Readonly<Record<string, number>> = { het: 2, clone: 3 }
const GROUP_WAIT_MS = 1_500

async function startServer(t: TestContext): Promise<string> {
  const waiting = new Map<string, { res: ServerResponse; path: string; body: string }[]>()
  const handle = (req: IncomingMessage, res: ServerResponse, body: string) => {
    const path = new URL(req.url ?? '/', 'http://x').pathname
    const group = path.split('/')[1] ?? ''
    const size = GROUP_SIZE[group]
    if (size === undefined) {
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ path }))
      return
    }
    const list = waiting.get(group) ?? []
    waiting.set(group, list)
    list.push({ res, path, body })
    if (list.length === size) {
      waiting.delete(group)
      for (const w of list) {
        const payload = JSON.stringify({ path: w.path, body: w.body, together: size })
        w.res.writeHead(200, { 'content-type': 'application/json' }).end(payload)
      }
      return
    }
    setTimeout(() => {
      if (!res.writableEnded) res.writeHead(504).end('{"together":0}')
    }, GROUP_WAIT_MS).unref()
  }
  const listener = await listenDisposable(
    t,
    (req, res) => {
      let body = ''
      req.on('data', c => (body += String(c)))
      req.on('end', () => handle(req, res, body))
    },
    { host: '127.0.0.1' },
  )
  return listener.origin
}

interface SendSeen {
  readonly path: string
  readonly leaseToken: string | undefined
  readonly leaseHeld: boolean
}

async function harness(t: TestContext) {
  const origin = await startServer(t)
  const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun(`burst-${randomUUID()}`)
  const inner = barrierQuiescePort(barrier, 'burst-worker')
  assert.equal(inner.kind, 'bound')
  const held = new Set<string>()
  const events: string[] = []
  const seen: SendSeen[] = []
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `burst-${randomUUID()}`,
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => void counters.push(name),
    originQuiesce: {
      kind: 'bound',
      acquire: async (o, signal, hold, caller) => {
        const answer = await inner.acquire(o, signal, hold, caller)
        held.add(valueOf(answer))
        events.push('acquire')
        return answer
      },
      release: (token, end) => {
        held.delete(token)
        events.push('release')
        return inner.release(token, end)
      },
      snapshot: token => inner.snapshot(token),
      holdDeadline: token => inner.holdDeadline(token),
      renewHold: token => inner.renewHold(token),
      assignmentOf: caller => inner.assignmentOf(caller),
    },
    send: async (_persona, req, signal) => {
      const path = new URL(req.url).pathname
      seen.push({
        path,
        leaseToken: req.leaseToken,
        leaseHeld: req.leaseToken !== undefined && held.has(req.leaseToken),
      })
      if (path.startsWith('/boom')) throw new Error('loopback arm refused')
      const res = await fetch(req.url, {
        method: req.method ?? 'GET',
        headers: req.headers ?? {},
        ...(req.body !== undefined ? { body: req.body } : {}),
        redirect: 'manual',
        signal,
      })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
  })
  return { host, held, events, seen, counters }
}

describe('kovo.sync: host-synchronized heterogeneous and homogeneous barriers', () => {
  it('distinct arms reach the server together and return in index order', async t => {
    const { host, seen } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const [a, b] = await kovo.sync([
          () => kovo.user('alice').fetch('/het/redeem',
            { method: 'POST', json: { op: 'redeem' } }),
          () => kovo.user('alice').fetch('/het/limit',
            { method: 'PATCH', json: { op: 'limit' } }),
        ])
        const ja = (await a.json()), jb = (await b.json())
        return [a.status, b.status, ja.path, jb.path, ja.body, jb.together]`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, [200, 200, '/het/redeem', '/het/limit', '{"op":"redeem"}', 2])
    assert.deepEqual(
      out.exchanges.map(e => [e.method, e.path]),
      [
        ['POST', '/het/redeem'],
        ['PATCH', '/het/limit'],
      ],
    )
    assert.equal(seen.length, 2)
  })

  it('N identical clone thunks reach the server together', async t => {
    const { host } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const rs = await kovo.sync(Array.from({ length: 3 }, () => () => kovo.user('alice').fetch('/clone/redeem',
          { method: 'POST', json: { c: 1 } })))
        return Promise.all(rs.map(async r => r.status + ':' + (await r.json()).together))`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, ['200:3', '200:3', '200:3'])
  })

  it('a 1-arm barrier fails closed as sandbox_api_misuse before any send', async t => {
    const { host, seen } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `await kovo.sync([() => kovo.user('alice').fetch('/het/a')])`,
    })
    assert.equal(out.ok, false)
    assert.equal(out.error?.reasonCode, 'sandbox_api_misuse', JSON.stringify(out.error))
    assert.equal(seen.length, 0, 'a rejected burst never reaches the wire')
  })

  it('explore: the burst lease covers every arm and is released in finally when one arm fails', async t => {
    const { host, held, events, seen, counters } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        let failed = ''
        try {
          await kovo.sync([() => kovo.user('alice').fetch('/ok/a'), () => kovo.user('alice').fetch('/boom/b')])
        } catch (e) { failed = String(e && e.message) }
        await kovo.user('alice').fetch('/after')
        return failed`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.match(String(out.returnValue), /loopback arm refused/)
    const [a, b, after] = seen
    assert.ok(a?.leaseHeld && b?.leaseHeld && a.leaseToken === b.leaseToken, JSON.stringify(seen))
    assert.equal(after?.leaseToken, undefined, 'a later explore hop rides its own per-hop lease')
    assert.deepEqual(events, ['acquire', 'release'])
    assert.equal(held.size, 0)
    assert.ok(counters.includes('coding_prove.burst.arm_failed'))
    assert.deepEqual(
      out.exchanges.map(e => e.path),
      ['/ok/a', '/after'],
      'the answered arm is still recorded',
    )
  })

  it('proof: arms ride the round lease shared with the serial twin; released at round end', async t => {
    const { host, held, events, seen } = await harness(t)
    await host.runProofScript({
      oracle: 'serial_twin_race',
      mode: 'serial_twin_race',
      script: `
        await kovo.setup(() => kovo.user('alice').fetch('/fresh/r', { method: 'POST', json: {} }))
        const redeem = () => kovo.user('alice').fetch('/race/r', { method: 'POST', json: {} })
        await kovo.probe(() => kovo.sync([redeem, redeem, redeem]), { observe: () => kovo.user('alice').fetch('/fresh/r') })`,
    })
    const tokens = new Set(seen.map(s => s.leaseToken))
    const arms = seen.filter(s => s.path === '/race/r')
    assert.equal(arms.length, 6, JSON.stringify(seen))
    assert.equal(tokens.size, 1, 'one exclusive round lease spans the parallel and the serial twin')
    assert.ok(seen.every(s => s.leaseHeld))
    assert.deepEqual(events, ['acquire', 'release'])
    assert.equal(held.size, 0)
  })
})
