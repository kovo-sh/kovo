/**
 * Shift-Left R4 (Lens 02) Rung-1 loopback pin (`< 5s`, `$0`), the production in-process seam over a `127.0.0.1`
 * server: a transport error during HOST settlement (the host's compute_expr second-challenge replay hits a socket
 * reset) rejects the round with a structured `settlement_transport_error` verdict instead of escaping
 * `runProofScript` as an unhandled exception.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { reachedNoProveRound } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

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
    const rt = await createSeamScanRuntime({ target: app.origin })
    disposers.push(() => rt.dispose())

    const out = await rt.kernel.runProofScript({
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge');
        await kovo.user('anonymous').fetch('/render?v=' + encodeURIComponent(m.benign));
        await kovo.user('anonymous').fetch('/render?v=' + encodeURIComponent(m.expr));
      `,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'settlement_transport_error', JSON.stringify(out))
    assert.equal(out.failedStage, 'settlement_transport_error')
    assert.equal(out.errorClass, 'http_error')
    assert.equal(out.receiptId, undefined)
    assert.equal(typeof out.sendCode, 'string', 'the transport code survives as a field')
    assert.equal(reachedNoProveRound(out), true, `no kernel judged the round (${out.sendCode})`)
    assert.equal(app.hits.length, 3, 'the settlement replay reached the wire before the reset')
    const counters = rt.counters()
    assert.ok(
      Object.keys(counters).some(k => k.startsWith('coding_prove.settlement_transport_error.')),
      'the dropped settlement send is counted, never silent',
    )
  })
})
