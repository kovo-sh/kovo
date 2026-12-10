/**
 * `kovo.mint('booleanPair', { sqlBreakout })` reaches the kernel host-minted SQL breakout frame through the
 * production prove host (post-merge seam review: the option used to be dropped before `mintHostBooleanPair`).
 * Loopback vulnerable twin confirms with framed arms; an inert clean twin and a malformed frame fail closed.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function loopback(evaluates: boolean): Promise<{ origin: string; seen: string[] }> {
  const seen: string[] = []
  const srv = createServer((req, res) => {
    const raw = new URL(req.url ?? '/', 'http://x').searchParams.get('id') ?? ''
    seen.push(raw)
    const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
    const matches = !evaluates || !eq || Number(eq[1]) === Number(eq[2])
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] }))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  return { origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, seen }
}

const script = (frame: string) => `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric', sqlBreakout: ${frame} });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base), role: 'baseline' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
`

async function prove(origin: string, frame: string) {
  const rt = await createSeamScanRuntime({ target: origin })
  disposers.push(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: script(frame),
  })
}

describe('kovo.mint("booleanPair") sqlBreakout host frame', () => {
  it('mints framed arms on the wire and confirms on the vulnerable twin', async () => {
    const { origin, seen } = await loopback(true)
    const res = await prove(origin, `{ castType: 'int', closeParens: ')', commentTail: '--' }`)
    assert.equal(res.confirmed, true, JSON.stringify(res))
    // Script arms carry the host frame (host replays and its own plain control probes ride alongside).
    const framed = seen.filter(v => v.startsWith('1::int) AND ') && v.endsWith('--'))
    assert.ok(framed.length >= 2, JSON.stringify(seen))
  })

  it('does not confirm the inert clean twin with the same frame', async () => {
    const { origin } = await loopback(false)
    const res = await prove(origin, `{ castType: 'int', closeParens: ')', commentTail: '--' }`)
    assert.equal(res.confirmed, false, JSON.stringify(res))
  })

  it('rejects malformed frames as sandbox API misuse before any request', async () => {
    for (const frame of [
      `{ castType: 42 }`,
      `{ castType: 'int', extra: ')' }`,
      `{ castType: 'a b' }`,
      `'int'`,
    ]) {
      const { origin, seen } = await loopback(true)
      const res = await prove(origin, frame)
      assert.equal(res.confirmed, false, frame)
      assert.equal(res.reasonCode, 'sandbox_api_misuse', `${frame} ${JSON.stringify(res)}`)
      assert.match(String(res.hint), /sqlBreakout/, frame)
      assert.deepEqual(seen, [], frame)
    }
  })
})
