/**
 * Rung-1 ($0, real loopback): a race whose setup creates and answers a rich-text record nested far below its
 * server-minted id still binds that id as its fresh state. The vulnerable twin confirms and the clean twin is rejected
 * by the kernel's own parallel limit, never as unbound fresh state.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Twin = 'vulnerable' | 'clean'

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Coupon app storing rich-text `terms`: `vulnerable` checks then sets the redeemed flag across an await. */
async function startCouponApp(t: TestContext, twin: Twin): Promise<string> {
  const coupons = new Map<string, { balance: number; redeemed: boolean }>()
  const handle = async (req: IncomingMessage, res: ServerResponse, raw: string): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (req.method === 'POST' && url.pathname === '/coupons') {
      const code = `cpn-${randomUUID()}`
      const { terms } = JSON.parse(raw) as { terms: unknown }
      coupons.set(code, { balance: 100, redeemed: false })
      return send(res, 201, { code, terms })
    }
    if (url.pathname === '/coupon') {
      const c = coupons.get(url.searchParams.get('code') ?? '')
      return c ? send(res, 200, { coupon: { balance: c.balance } }) : send(res, 404, {})
    }
    if (req.method === 'POST' && url.pathname === '/redeem') {
      const c = coupons.get(String((JSON.parse(raw) as { code: unknown }).code))
      if (!c) return send(res, 404, {})
      const seen = c.redeemed
      if (twin === 'clean') c.redeemed = true
      await sleep(25)
      if (seen) return send(res, 409, { error: 'already_redeemed' })
      c.redeemed = true
      c.balance -= 10
      return send(res, 200, { ok: true })
    }
    return send(res, 404, {})
  }
  const listener = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => void handle(req, res, raw).catch(() => send(res, 500, {})))
  })
  return listener.origin
}

/** A rich-text document `depth` list levels deep, as an editor saves it. */
const RICH_TEXT = `
  const richText = depth => depth === 0
    ? { type: 'text', text: 'Valid once' }
    : { type: 'list', content: [richText(depth - 1)] }
`

const SETUPS = {
  'plain terms': "{ terms: 'Valid once' }",
  'deep rich-text terms': '{ terms: richText(6) }',
} as const

const BODIES = {
  'flat redeem body': '{ code }',
  'deep redeem body': '{ code, note: richText(6) }',
} as const

const raceScript = (setup: string, body: string): string => `${RICH_TEXT}
  const principal = kovo.personas.find(p => p.authenticated)
  await kovo.setup(async () =>
    (await (await principal.fetch('/coupons', { method: 'POST', json: ${setup} })).json()).code)
  const redeem = code => () => principal.fetch('/redeem', { method: 'POST', json: ${body} })
  await kovo.probe(code => kovo.sync([redeem(code), redeem(code), redeem(code)]), {
    observe: code => principal.fetch('/coupon?code=' + code),
    params: { statePath: '/coupon/balance' },
  })
`

describe('race fresh state served by a deeply nested setup response (kernel judges)', () => {
  for (const [setupName, setup] of Object.entries(SETUPS))
    for (const [bodyName, body] of Object.entries(BODIES))
      for (const twin of ['vulnerable', 'clean'] as const)
        it(`${setupName}, ${bodyName}: ${twin} twin`, async t => {
          const rt = await createSeamScanRuntime({
            target: await startCouponApp(t, twin),
            personas: {
              member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer m-1' } },
            },
          })
          t.after(() => rt.dispose())
          const out = await rt.kernel.runProofScript({
            oracle: 'serial_twin_race',
            script: raceScript(setup, body),
          })
          assert.equal(out.confirmed, twin === 'vulnerable', JSON.stringify(out))
          if (twin === 'clean')
            assert.match(out.reasonCode ?? '', /serial_twin_race_parallel_within_limit/)
        })
})
