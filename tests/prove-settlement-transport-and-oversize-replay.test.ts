/**
 * Shift-Left R4 (Lenses 02 & 05) Rung-1 loopback pins (`< 5s`, `$0`), real runtime over a `127.0.0.1` server:
 *   1. A transport error during HOST settlement (the host's compute_expr second-challenge replay hits a socket
 *      reset) rejects the round with a structured `settlement_transport_error` verdict instead of escaping
 *      `runProofScript` as an unhandled exception.
 *   2. A >2 MiB response (`response_too_large`) is only re-fetched for replay-safe reads: a non-idempotent
 *      `POST` reaches the target EXACTLY once (and fails closed rather than reporting a fabricated status),
 *      while a `GET` still retries through the raw HTTP/1 path.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startLoopback(
  handler: (req: IncomingMessage, res: ServerResponse, hit: number) => void,
): Promise<{ origin: string; hits: string[] }> {
  const hits: string[] = []
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      hits.push(`${req.method} ${new URL(req.url ?? '/', 'http://x').pathname}`)
      handler(req, res, hits.length)
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(() => {
    srv.closeAllConnections()
    return new Promise<void>(resolve => srv.close(() => resolve()))
  })
  return { origin: `http://127.0.0.1:${addr.port}`, hits }
}

describe('host settlement transport error', () => {
  it('rejects with settlement_transport_error (confirmed: false) instead of throwing', async () => {
    const delims = /\{\{(\d+)\*(\d+)\}\}/g
    // Hits 1-2 are the script's benign + expression sends; hit 3 is the host's settlement replay.
    const app = await startLoopback((req, res, hit) => {
      if (hit >= 3) return void req.socket.destroy()
      const v = new URL(req.url ?? '/', 'http://x').searchParams.get('v') ?? ''
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end(
        `<p>${v.replace(delims, (_m, a: string, b: string) => String(Number(a) * Number(b)))}</p>`,
      )
    })
    const rt = createKovoScanRuntime({ target: app.origin })
    disposers.push(() => rt.dispose())

    const out = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge');
        await kovo.http('anonymous', { method: 'GET', url: '/render?v=' + encodeURIComponent(m.benign) });
        await kovo.http('anonymous', { method: 'GET', url: '/render?v=' + encodeURIComponent(m.expr) });
      `,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'settlement_transport_error', JSON.stringify(out))
    assert.equal(out.failedStage, 'settlement_transport_error')
    assert.equal(out.errorClass, 'http_error')
    assert.equal(out.receiptId, undefined)
    assert.equal(app.hits.length, 3, 'the settlement replay reached the wire before the reset')
    const counters = rt.counters()
    assert.ok(
      Object.keys(counters).some(k => k.startsWith('coding_prove.settlement_transport_error.')),
      'the dropped settlement send is counted, never silent',
    )
  })
})

describe('response_too_large replay is limited to replay-safe reads', () => {
  const OVERSIZE = 'x'.repeat(3 * 1024 * 1024)
  const oversize = (_req: IncomingMessage, res: ServerResponse): void => {
    res.writeHead(201, { 'content-type': 'text/plain' })
    res.end(OVERSIZE)
  }

  it('a non-idempotent POST is sent exactly once and fails closed', async () => {
    const app = await startLoopback(oversize)
    const rt = createKovoScanRuntime({ target: app.origin })
    disposers.push(() => rt.dispose())

    await assert.rejects(
      () => rt.broker.send('anonymous', { method: 'POST', url: '/bulk', body: 'a=1' }),
      (err: Error & { code?: unknown }) => err.code === 'response_too_large',
      'an unobserved write fails closed instead of reporting a fabricated status',
    )
    assert.deepEqual(app.hits, ['POST /bulk'], 'the write must never be replayed')
  })

  it('a GET still retries through the raw HTTP/1 path', async () => {
    const app = await startLoopback(oversize)
    const rt = createKovoScanRuntime({ target: app.origin })
    disposers.push(() => rt.dispose())

    const res = await rt.broker.send('anonymous', { method: 'GET', url: '/export' })
    assert.equal(res.headers['x-kovo-truncated'], 'response_too_large')
    assert.equal(res.status, 201, 'the safe retry observes the real status')
    assert.deepEqual(app.hits, ['GET /export', 'GET /export'])
  })
})
