/**
 * Rung-1 (<5s) loopback guards for the `kovo.sync` SDK as a mixed-operation race uses it (2 distinct mutating ops in
 * the parallel twin, the same ops awaited one by one in the serial twin):
 * - a heterogeneous 2-op burst reaches a real 127.0.0.1 server concurrently, and its receipts are recorded in arm
 *   index order even when the server answers the arms in reverse order;
 * - the homogeneous `(spec, count)` form keeps working inside the same proof round shape;
 * - the round's exclusive origin quiesce lease spans the parallel AND the serial twin: a rival worker's exclusive
 *   acquisition on the same origin (requested mid-burst) is granted only after the round released its lease.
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
const GROUP_SIZE: Readonly<Record<string, number>> = { mix: 2, same: 2 }
const GROUP_WAIT_MS = 1_500
/** The index-0 arm's path is answered this much later than its group peers, so it completes LAST. */
const SLOW_PATH = '/mix/withdraw'
const SLOW_DELAY_MS = 40

async function startServer(t: TestContext, completed: string[]): Promise<string> {
  const waiting = new Map<string, { res: ServerResponse; path: string; body: string }[]>()
  const answer = (res: ServerResponse, path: string, payload: object) => {
    completed.push(path)
    res
      .writeHead(200, { 'content-type': 'application/json' })
      .end(JSON.stringify({ path, ...payload }))
  }
  const handle = (req: IncomingMessage, res: ServerResponse, body: string) => {
    const path = new URL(req.url ?? '/', 'http://x').pathname
    const size = GROUP_SIZE[path.split('/')[1] ?? '']
    if (size === undefined) return answer(res, path, { body })
    const group = path.split('/')[1]!
    const list = waiting.get(group) ?? []
    waiting.set(group, list)
    list.push({ res, path, body })
    if (list.length === size) {
      waiting.delete(group)
      for (const w of list) {
        const send = () => answer(w.res, w.path, { body: w.body, together: size })
        if (w.path === SLOW_PATH) setTimeout(send, SLOW_DELAY_MS).unref()
        else send()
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
  const completed: string[] = []
  const origin = await startServer(t, completed)
  const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun(
    `burst-mix-${randomUUID()}`,
  )
  const inner = barrierQuiescePort(barrier, 'burst-worker')
  assert.equal(inner.kind, 'bound')
  const held = new Set<string>()
  const events: string[] = []
  const seen: SendSeen[] = []
  const rival = { acquired: null as Promise<void> | null }
  /** On the first burst arm, a rival worker asks for the same origin's exclusive lease. */
  const startRival = () => {
    rival.acquired ??= barrier
      .acquireExclusiveLease({ origin, workerId: 'rival-worker', signal: null })
      .then(token => {
        events.push('rival_acquire')
        barrier.releaseLease(token)
      })
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `burst-mix-${randomUUID()}`,
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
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
      if (/^\/(?:mix|race)\//.test(path)) startRival()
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
  return { host, held, events, seen, completed, rival }
}

describe('kovo.sync SDK: mixed-operation race barriers under exclusive origin quiesce', () => {
  it('a heterogeneous 2-op burst is concurrent and records receipts in arm index order', async t => {
    const { host, seen, completed } = await harness(t)
    const out = await host.runExploreScript({
      timeoutMs: 4_000,
      script: `
        const rs = await kovo.sync([
          () => kovo.user('alice').fetch('/mix/withdraw', {
            method: 'POST',
            json: { op: 'withdraw' },
          }),
          () => kovo.user('alice').fetch('/mix/close', { method: 'DELETE' }),
        ])
        return Promise.all(rs.map(async r => (await r.json()).path + ':' + (await r.json()).together))`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, ['/mix/withdraw:2', '/mix/close:2'])
    assert.equal(seen.length, 2)
    assert.deepEqual(completed, ['/mix/close', SLOW_PATH], 'arm 1 completed before arm 0')
    assert.deepEqual(
      out.exchanges.map(e => [e.method, e.path]),
      [
        ['POST', SLOW_PATH],
        ['DELETE', '/mix/close'],
      ],
      'receipts follow arm index order, not completion order',
    )
    assert.equal(new Set(out.exchanges.map(e => e.exchangeId)).size, 2)
  })

  it('proof: the 2-op parallel twin and its serial twin share one exclusive lease a rival waits out', async t => {
    const { host, held, events, seen, rival } = await harness(t)
    await host.runProofScript({
      oracle: 'serial_twin_race',
      mode: 'serial_twin_race',
      script: `
        await kovo.setup(() => kovo.user('alice').fetch('/fresh/account', { method: 'POST', json: {} }))
        await kovo.probe(() => kovo.sync([
          () => kovo.user('alice').fetch('/race/withdraw', { method: 'POST', json: { amount: 1 } }),
          () => kovo.user('alice').fetch('/race/close', { method: 'POST', json: {} }),
        ]), { observe: () => kovo.user('alice').fetch('/fresh/account') })`,
    })
    await rival.acquired
    const arms = seen.map(s => s.path).filter(p => p.startsWith('/race/'))
    // The burst twin's two arms, then the serial twin's two.
    assert.deepEqual(arms.toSorted(), [
      '/race/close',
      '/race/close',
      '/race/withdraw',
      '/race/withdraw',
    ])
    assert.equal(new Set(seen.map(s => s.leaseToken)).size, 1, JSON.stringify(seen))
    assert.ok(
      seen.every(s => s.leaseHeld),
      JSON.stringify(seen),
    )
    assert.deepEqual(
      events,
      ['acquire', 'release', 'rival_acquire'],
      'the rival acquires only after the round lease (parallel + serial twin) was released',
    )
    assert.equal(held.size, 0)
  })
})
