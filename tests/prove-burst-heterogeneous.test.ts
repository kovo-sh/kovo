/**
 * Rung-1 (<5s) loopback guards for `kovo.burst` (`prove-burst.ts`): distinct arms (`kovo.burst([a, b])`) and identical
 * clones (`kovo.burst(spec, n)`) reach a real 127.0.0.1 server concurrently (the server only answers once EVERY arm of
 * the group is in flight; a serialized send would time out as 504), responses return in index order, bad sizes fail
 * closed as `sandbox_api_misuse`, and the origin quiesce lease spans the burst: a proof burst rides the round lease
 * (released at round end), an explore burst holds its own exclusive lease, released in `finally` even when an arm fails.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { burstSpecsOf, BURST_ARM_CEILING } from '../src/server/verify/coding-prove/prove-burst.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'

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
  const barrier = new OriginQuiesceBarrierRegistry().forRun(`burst-${randomUUID()}`)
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
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true },
    ]),
    onCounter: name => void counters.push(name),
    originQuiesce: {
      kind: 'bound',
      acquire: async (o, signal) => {
        const token = await inner.acquire(o, signal)
        held.add(token)
        events.push('acquire')
        return token
      },
      release: token => {
        held.delete(token)
        events.push('release')
        return inner.release(token)
      },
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

describe('kovo.burst: host-synchronized heterogeneous and homogeneous bursts', () => {
  it('distinct arms reach the server together and return in index order', async t => {
    const { host, seen } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const [a, b] = await kovo.burst([
          { persona: 'alice', method: 'POST', url: '/het/redeem', json: { op: 'redeem' }, role: 'parallel' },
          { persona: 'alice', method: 'PATCH', url: '/het/limit', json: { op: 'limit' }, role: 'parallel' },
        ])
        const ja = a.json(), jb = b.json()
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

  it('the (spec, count) form sends count identical clones concurrently', async t => {
    const { host } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const rs = await kovo.burst({ persona: 'alice', method: 'POST', url: '/clone/redeem', json: { c: 1 } }, 3)
        return rs.map(r => r.status + ':' + r.json().together)`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, ['200:3', '200:3', '200:3'])
  })

  it('empty, 1-arm, over-ceiling and malformed bursts fail closed as sandbox_api_misuse', async t => {
    for (const args of [
      [[]],
      [[{ persona: 'a', url: '/x' }]],
      [{ url: '/x' }, 1],
      [{ url: '/x' }],
      [{ url: '/x' }, 2.5],
    ]) {
      assert.throws(() => burstSpecsOf(args), ProveSandboxApiMisuseError, JSON.stringify(args))
    }
    assert.throws(() => burstSpecsOf([{ url: '/x' }, BURST_ARM_CEILING + 1]), /needs 2\.\./)
    assert.equal(burstSpecsOf([{ url: '/x' }, 2]).length, 2)
    const { host, seen } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `await kovo.burst([{ persona: 'alice', url: '/het/a' }])`,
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
          await kovo.burst([{ persona: 'alice', url: '/ok/a' }, { persona: 'alice', url: '/boom/b' }])
        } catch (e) { failed = String(e && e.message) }
        await kovo.get('alice', '/after')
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
      oracle: 'protocol_state',
      mode: 'serial_twin_race',
      script: `
        await kovo.burst({ persona: 'alice', method: 'POST', url: '/clone/r', json: {}, role: 'parallel' }, 3)
        for (let i = 0; i < 3; i++) await kovo.post('alice', '/serial/r', { json: {}, role: 'serial' })`,
    })
    const tokens = new Set(seen.map(s => s.leaseToken))
    assert.equal(seen.length, 6, JSON.stringify(seen))
    assert.equal(tokens.size, 1, 'one exclusive round lease spans the parallel and the serial twin')
    assert.ok(seen.every(s => s.leaseHeld))
    assert.deepEqual(events, ['acquire', 'release'])
    assert.equal(held.size, 0)
  })
})
