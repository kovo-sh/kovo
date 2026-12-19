/**
 * Two-phase last-byte synchronized HTTP/1.1 release (`gateway-race-barrier.ts` + `gateway-http1.ts`) against a real
 * loopback server. Arrival order is asserted from ONE shared ledger (server request bytes / completions + the barrier's
 * release event), driven by events only: no wall-clock thresholds, no sleeps.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { createServer, request as httpRequest, type ClientRequest, type Server } from 'node:http'
import { request as httpsRequest } from 'node:https'
import { connect as http2Connect } from 'node:http2'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import {
  executeSynchronizedBurst,
  type RaceBarrierEvent,
  type SynchronizedBurstArm,
} from '../src/server/boundary/egress/gateway-race-barrier.ts'
import type { EgressGatewayHost } from '../src/server/boundary/egress/gateway-types.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { TARGET_LOAD_POLICY_HARD_CEILINGS } from '../src/server/run-safety-budgets.ts'

type LedgerEntry =
  | { kind: 'bytes'; arm: string; received: number; expected: number }
  | { kind: 'complete'; arm: string; body: string }
  | { kind: 'barrier'; event: RaceBarrierEvent }

class Ledger extends EventEmitter {
  readonly entries: LedgerEntry[] = []
  push(entry: LedgerEntry): void {
    this.entries.push(entry)
    this.emit('entry')
  }
  /** Resolves once `predicate` holds over the ledger (re-checked on every new entry; never on a timer). */
  until(predicate: (entries: readonly LedgerEntry[]) => boolean): Promise<void> {
    return new Promise(resolve => {
      const check = () => {
        if (!predicate(this.entries)) return
        this.off('entry', check)
        resolve()
      }
      this.on('entry', check)
      check()
    })
  }
  completions(): string[] {
    return this.entries.flatMap(e => (e.kind === 'complete' ? [e.arm] : []))
  }
}

async function startServer(
  ledger: Ledger,
): Promise<{ server: Server; origin: string; port: number }> {
  const server = createServer((req, res) => {
    const arm = String(req.headers['x-arm'])
    const expected = Number(req.headers['content-length'] ?? 0)
    const chunks: Buffer[] = []
    let received = 0
    req.on('data', (chunk: Buffer) => {
      chunks.push(chunk)
      received += chunk.byteLength
      ledger.push({ kind: 'bytes', arm, received, expected })
    })
    req.on('end', () => {
      ledger.push({ kind: 'complete', arm, body: Buffer.concat(chunks).toString('utf8') })
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(`redeemed-by:${arm}`)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return { server, origin: `http://127.0.0.1:${port}`, port }
}

/** Real node:http dialers; `holdPrefixOf` lets a test hold one arm's phase-1 prefix write until a latch opens. */
function hostWith(holdPrefixOf?: { arm: string; latch: Promise<void> }): EgressGatewayHost {
  const wrappedHttpRequest = ((...args: Parameters<typeof httpRequest>) => {
    const req: ClientRequest = httpRequest(...args)
    const opts = args[0] as { headers?: Record<string, string> }
    if (holdPrefixOf && opts.headers?.['x-arm'] === holdPrefixOf.arm) {
      const realWrite = req.write.bind(req) as (
        chunk: Buffer,
        cb: (err?: Error | null) => void,
      ) => boolean
      ;(req as unknown as { write: typeof realWrite }).write = (chunk, cb) => {
        void holdPrefixOf.latch.then(() => realWrite(chunk, cb))
        return true
      }
    }
    return req
  }) as typeof httpRequest
  return {
    httpRequest: wrappedHttpRequest,
    httpsRequest,
    http2Connect,
    warnIfEnvProxyEnabled: () => {},
    constantTimeStringEqual: (a, b) => a === b,
    resolveEgressKillSwitch: () => ({ ks: new GlobalKillSwitch(), tenantId: null }),
    collectAllowedPortsFromPolicy: () => new Set(),
    resolveDynamicLoopbackPolicy: () => {
      throw new Error('unused by the H1 race barrier')
    },
  }
}

function postArm(origin: string, arm: number): SynchronizedBurstArm {
  const body = JSON.stringify({ code: 'single-use-canary', arm })
  return {
    url: new URL(`${origin}/redeem`),
    address: { address: '127.0.0.1', family: 4 },
    options: {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(body)),
        'x-arm': String(arm),
      },
      body,
      readBody: true,
    },
  }
}

test('last-byte barrier: no arm completes at the server until the straggler arm is warm, then all release together', async () => {
  const ledger = new Ledger()
  const { server, origin } = await startServer(ledger)
  let openLatch!: () => void
  const latch = new Promise<void>(resolve => (openLatch = resolve))
  try {
    const arms = [0, 1, 2, 3].map(i => postArm(origin, i))
    const burst = executeSynchronizedBurst(hostWith({ arm: '3', latch }), {
      arms,
      allowLocalLab: false,
      onEvent: event => ledger.push({ kind: 'barrier', event }),
    })
    // Phase 1 for arms 0..2: the server holds every byte of their requests except the last one.
    await ledger.until(entries =>
      ['0', '1', '2'].every(arm =>
        entries.some(e => e.kind === 'bytes' && e.arm === arm && e.received >= e.expected - 1),
      ),
    )
    assert.deepEqual(
      ledger.completions(),
      [],
      'no request may complete while the straggler arm is not warm',
    )
    assert.equal(
      ledger.entries.some(e => e.kind === 'barrier'),
      false,
    )

    openLatch()
    const settled = await burst
    assert.equal(settled.length, 4)
    for (const [i, s] of settled.entries()) {
      assert.equal(s.status, 'fulfilled')
      if (s.status === 'fulfilled') {
        assert.equal(s.value.status, 200)
        assert.equal(s.value.body, `redeemed-by:${i}`)
      }
    }
    // Arrival order: the synchronized release precedes every server-side completion.
    const releaseAt = ledger.entries.findIndex(
      e => e.kind === 'barrier' && e.event.kind === 'broker.race_barrier.synchronized_release',
    )
    assert.ok(releaseAt >= 0)
    const completionIdx = ledger.entries.flatMap((e, i) => (e.kind === 'complete' ? [i] : []))
    assert.equal(completionIdx.length, 4)
    assert.ok(
      completionIdx.every(i => i > releaseAt),
      'every completion follows the release',
    )
    assert.deepEqual([...ledger.completions()].sort(), ['0', '1', '2', '3'])
    for (const e of ledger.entries) {
      if (e.kind === 'complete')
        assert.deepEqual(JSON.parse(e.body), { code: 'single-use-canary', arm: Number(e.arm) })
    }
    const release = ledger.entries[releaseAt]
    assert.ok(release?.kind === 'barrier')
    assert.deepEqual(release.event, {
      kind: 'broker.race_barrier.synchronized_release',
      arms: 4,
      origins: [{ origin, targetClass: 'loopback', arms: 4 }],
      heldLastBodyByte: 4,
      heldWholeRequest: 0,
    })
  } finally {
    openLatch()
    server.closeAllConnections()
    server.close()
  }
})

test('bodyless arms hold the whole request on a warm socket and complete only after the release', async () => {
  const ledger = new Ledger()
  const { server, origin } = await startServer(ledger)
  try {
    const arms: SynchronizedBurstArm[] = [0, 1, 2].map(i => ({
      url: new URL(`${origin}/redeem?code=single-use-canary`),
      address: { address: '127.0.0.1', family: 4 },
      options: { method: 'GET', headers: { 'x-arm': String(i) }, readBody: true },
    }))
    const settled = await executeSynchronizedBurst(hostWith(), {
      arms,
      allowLocalLab: false,
      onEvent: event => ledger.push({ kind: 'barrier', event }),
    })
    assert.deepEqual(
      settled.map(s => (s.status === 'fulfilled' ? s.value.body : 'rejected')),
      ['redeemed-by:0', 'redeemed-by:1', 'redeemed-by:2'],
    )
    const releaseAt = ledger.entries.findIndex(e => e.kind === 'barrier')
    const release = ledger.entries[releaseAt]
    assert.ok(
      release?.kind === 'barrier' &&
        release.event.kind === 'broker.race_barrier.synchronized_release',
    )
    assert.equal(release.event.heldWholeRequest, 3)
    assert.equal(release.event.heldLastBodyByte, 0)
    assert.ok(ledger.entries.every((e, i) => e.kind !== 'complete' || i > releaseAt))
  } finally {
    server.closeAllConnections()
    server.close()
  }
})

test('an arm that fails before the release aborts the barrier: no held tail is sent, no request completes', async () => {
  const ledger = new Ledger()
  const { server, origin } = await startServer(ledger)
  const closed = createServer()
  await new Promise<void>(resolve => closed.listen(0, '127.0.0.1', resolve))
  const deadPort = (closed.address() as AddressInfo).port
  closed.closeAllConnections()
  await new Promise<void>(resolve => closed.close(() => resolve()))
  try {
    const arms = [
      postArm(origin, 0),
      postArm(origin, 1),
      postArm(`http://127.0.0.1:${deadPort}`, 2),
    ]
    await assert.rejects(
      executeSynchronizedBurst(hostWith(), {
        arms,
        allowLocalLab: false,
        onEvent: event => ledger.push({ kind: 'barrier', event }),
      }),
      (err: Error & { reason?: unknown }) => {
        assert.equal(err.name, 'RaceBarrierAbortedError')
        assert.deepEqual(err.reason, {
          kind: 'arm_settled_before_release',
          armIndex: 2,
          outcome: 'rejected',
        })
        return true
      },
    )
    assert.deepEqual(ledger.completions(), [])
    const events = ledger.entries.flatMap(e => (e.kind === 'barrier' ? [e.event.kind] : []))
    assert.deepEqual(events, ['broker.race_barrier.aborted'])
  } finally {
    server.closeAllConnections()
    server.close()
  }
})

test('arms per origin are bounded by the origin class in-flight hard ceiling (fail closed before any dial)', async () => {
  let dials = 0
  const host = {
    ...hostWith(),
    httpRequest: (() => {
      dials += 1
      throw new Error('must not dial')
    }) as unknown as typeof httpRequest,
  }
  const armsOn = (origin: string, n: number): SynchronizedBurstArm[] =>
    Array.from({ length: n }, () => ({
      url: new URL(`${origin}/redeem`),
      address: { address: '203.0.113.7', family: 4 },
      options: { method: 'GET' },
    }))
  const external = TARGET_LOAD_POLICY_HARD_CEILINGS.externalOriginMaxInFlight
  const loopback = TARGET_LOAD_POLICY_HARD_CEILINGS.loopbackOriginMaxInFlight
  const cases: [SynchronizedBurstArm[], RegExp][] = [
    [armsOn('http://redeem.example.test', external + 1), /external in-flight hard ceiling/],
    [armsOn('http://127.0.0.1:9', loopback + 1), /loopback in-flight hard ceiling/],
    [armsOn('http://127.0.0.1:9', 1), /at least 2 arms/],
  ]
  for (const [arms, message] of cases) {
    await assert.rejects(
      executeSynchronizedBurst(host, {
        arms,
        allowLocalLab: false,
        onEvent: () => assert.fail('no event'),
      }),
      (err: Error) => err.name === 'RaceBarrierAdmissionError' && message.test(err.message),
    )
  }
  assert.equal(dials, 0)
})
