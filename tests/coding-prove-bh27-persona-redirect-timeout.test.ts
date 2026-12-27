import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { ORIGIN_QUIESCE_HOLD_MAX_MS } from '../src/server/run-safety-budgets.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startLoopback(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<{ origin: string; hits: string[] }> {
  const hits: string[] = []
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      hits.push(`${req.method} ${req.url}`)
      handler(req, res)
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return { origin: `http://127.0.0.1:${addr.port}`, hits }
}

describe('BH27 phantom-persona identity laundering', () => {
  it('seam broker send fails closed on an unconfigured persona and lists valid ids', async () => {
    const app = await startLoopback((_req, res) => res.writeHead(200).end('ok'))
    const rt = await createSeamScanRuntime({
      target: app.origin,
      personas: { alice: { headers: { 'x-session': 'tok-a' }, tenant: 't-a', role: 'member' } },
    })
    disposers.push(() => rt.dispose())

    await assert.rejects(
      () =>
        rt.broker.send('tenant-b-admin', {
          method: 'GET',
          url: '/api/x',
          round: { kind: 'no_round', reason: 'test' },
        }),
      (err: Error) =>
        err instanceof SeamBrokerRefusal &&
        err.error === 'UNKNOWN_PERSONA' &&
        /valid personas: alice, anonymous/.test(err.message),
    )
    assert.equal(app.hits.length, 0, 'no request may go on the wire for an unknown persona')
    assert.equal(rt.broker.factLogCount(), 0, 'no exchange may be recorded for an unknown persona')
    assert.equal(rt.counters()['broker.refused.UNKNOWN_PERSONA'], 1)

    // Configured persona and explicit unauthenticated aliases still work.
    assert.equal(
      (
        await rt.broker.send('alice', {
          method: 'GET',
          url: '/a',
          round: { kind: 'no_round', reason: 'test' },
        })
      ).status,
      200,
    )
    for (const alias of ['anon', 'anonymous', 'unauthenticated']) {
      assert.equal(
        (
          await rt.broker.send(alias, {
            method: 'GET',
            url: '/a',
            round: { kind: 'no_round', reason: 'test' },
          })
        ).status,
        200,
      )
    }
    assert.equal(app.hits.length, 4)
  })

  it('CodingProveHost refuses unknown personas before dispatch and never marks them authenticated', async () => {
    const sent: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'bh27-persona',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ],
      send: async (persona: string) => {
        sent.push(persona)
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const unknown = await host.runProofScript({
      oracle: 'tenancy_canary',
      // A computed id: the preflight already refuses a literal one.
      script: `const id = ['tenant', 'b', 'admin'].join('-'); await kovo.user(id).fetch('/api/x');`,
    })
    assert.equal(unknown.confirmed, false)
    assert.equal(unknown.failedStage, 'sandbox_api_misuse')
    assert.equal(unknown.reasonCode, 'sandbox_api_misuse')
    assert.match(unknown.hint ?? '', /kovo\.user: unknown persona id "tenant-b-admin"/)
    assert.deepEqual(sent, [], 'unknown persona must never reach the transport')

    // The dispatch gate itself, on the one member that still names its persona by argument.
    const dialed = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `const id = ['tenant', 'b', 'admin'].join('-'); await kovo.ws(id, { url: '/ws' });`,
    })
    assert.equal(dialed.confirmed, false)
    assert.match(JSON.stringify(dialed), /unknown_persona/)
    assert.deepEqual(sent, [], 'unknown persona must never reach the transport')

    const alias = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `const r = await kovo.user('anon').fetch('/api/x'); if (r.status !== 200) throw new Error('x')`,
    })
    assert.notEqual(alias.failedStage, 'sandbox_api_misuse')
    assert.notEqual(alias.reasonCode, 'unknown_persona')
    assert.ok(sent.length > 0 && sent.every(p => p === 'anonymous'), 'alias canonicalised')
  })
})

describe('BH27 redirect-hop exchange conflation', () => {
  it('prove exchanges are single-hop: a 3xx is recorded with its own request, never the followed hop', async () => {
    const app = await startLoopback((req, res) => {
      if (req.url === '/api/admin/x') res.writeHead(302, { location: '/dashboard' }).end()
      else res.writeHead(200, { 'content-type': 'application/json' }).end('{"page":"dashboard"}')
    })
    const rt = await createSeamScanRuntime({ target: app.origin })
    disposers.push(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      targetPath: '/api/admin/x',
      script: `
        const r = await kovo.users.anon.fetch('/api/admin/x', { method: 'POST', json: {} });
        if (r.status !== 302) throw new Error('hop conflated: status ' + r.status);
      `,
    })
    assert.notEqual(out.reasonCode, 'script_error', JSON.stringify(out))
    assert.ok(
      !app.hits.includes('GET /dashboard'),
      'the prove host must not follow the redirect behind the recorded exchange',
    )
    // The hosted broker port keeps following redirects (each hop recorded separately in the fact log). A shared explore
    // send is recon (a high-risk admin write is refused there), so the redirect-follow check uses a read.
    const followed = await rt.broker.send('anonymous', {
      method: 'GET',
      url: '/api/admin/x',
      round: { kind: 'no_round', reason: 'test' },
    })
    assert.equal(followed.status, 200)
    assert.ok(app.hits.includes('GET /dashboard'))
  })
})

describe('BH27 timeout releases route lock with in-flight writes', () => {
  it('aborts and drains in-flight sends before deferred cleanups and before the write lease is released', async () => {
    const events: string[] = []
    let inflightSignal: AbortSignal | undefined
    const runtime = virtualHostRuntime()
    const inFlight = Promise.withResolvers<void>()
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runtime,
      runId: 'bh27-timeout',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ],
      send: (_persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
        if (req.url.endsWith('/cleanup')) {
          events.push('cleanup-send')
          return Promise.resolve({ status: 204, headers: {}, body: '' })
        }
        if (req.url.endsWith('/second')) {
          events.push('second-round-send')
          return Promise.resolve({ status: 200, headers: {}, body: '{}' })
        }
        events.push('write-start')
        inflightSignal = signal
        inFlight.resolve()
        // A slow write that ignores abort for a short while: the lease must still wait for it.
        return new Promise((_resolve, reject) => {
          signal.addEventListener('abort', () => {
            setTimeout(() => {
              events.push('write-settled')
              reject(new Error('aborted'))
            }, 40)
          })
        })
      },
    })
    const first = host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 60,
      targetPath: '/api/items/1',
      script: `
        afterEach(async () => { await kovo.user('alice').fetch('/api/items/cleanup', { method: 'DELETE' }) });
        await kovo.user('alice').fetch('/api/items/1', { method: 'POST', json: {} });
      `,
    })
    // Same route family, write mode: must queue behind the first round's lease.
    await new Promise(r => setTimeout(r, 10))
    const second = host.runProofScript({
      oracle: 'tenancy_canary',
      targetPath: '/api/items/2',
      script: `await kovo.user('alice').fetch('/api/items/second');`,
    })
    // The in-flight write spends the whole http_wait credit before the round budget runs out.
    await inFlight.promise
    await runtime.advance(60 + ORIGIN_QUIESCE_HOLD_MAX_MS)
    const timedOut = await first
    await second
    assert.equal(timedOut.reasonCode, 'sandbox_timeout')
    assert.equal(inflightSignal?.aborted, true, 'round signal aborted on timeout')
    assert.deepEqual(events, ['write-start', 'write-settled', 'cleanup-send', 'second-round-send'])
  })
})
