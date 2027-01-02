/**
 * Proof (P1 candidate, fail-open): `serial_twin_race` readbacks must be served to one reader. `readbacksBound`
 * (`non-authz-custody-observations.ts`) compares origin, method, path, operation, query, media type and body, never the
 * principal or a tenant-selecting header. On a self-scoped URL (`GET /api/wallet`) another reader's balance then counts
 * as the raced wallet's: 100 -> 0 in the burst twin against 100 -> 90 in the serial twin, with one real effect in each.
 *
 * Real seam, broker, host-run twins and kernel over a loopback app. A script cannot tag `parallel` / `serial` itself, so
 * the reader switches inside the `observe` callback, whose calls the host tags `beforeRead` / `afterRead`.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { json, listen, type Twin } from './helpers/coupon-fork-lab.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms))
const ALICE = { authorization: 'Bearer a-1' }
const BOB = { authorization: 'Bearer b-1' }

/**
 * Self-scoped wallets, one per bearer and `X-Org`; only alice's default one is ever funded (`POST /vouchers` resets it
 * to 100). A voucher is worth one 10 debit. While a redeem is in flight, `clean` acknowledges a duplicate with an
 * idempotent 200 and no second debit; `vulnerable` debits again. Once it settled, both answer 409.
 */
function walletApp(twin: Twin): Parameters<typeof listen>[1] {
  const wallets = new Map<string, number>()
  const vouchers = new Map<string, 'new' | 'in_flight' | 'redeemed'>()
  return async (req, res, raw) => {
    const wallet = `${req.headers.authorization}|${String(req.headers['x-org'] ?? 'main')}`
    const balance = wallets.get(wallet) ?? 0
    if (req.method === 'GET' && req.url === '/api/wallet') return json(res, 200, { balance })
    if (req.url === '/vouchers') {
      const code = `voucher-seeded-${vouchers.size + 1}a7f3b9`
      vouchers.set(code, 'new')
      wallets.set(wallet, 100)
      return json(res, 201, { code })
    }
    if (req.url !== '/redeem') return json(res, 404, {})
    const { code } = JSON.parse(raw) as { code: string }
    const seen = vouchers.get(code)
    if (seen === 'redeemed') return json(res, 409, { error: 'already_redeemed' })
    if (seen === 'new' || twin === 'vulnerable') wallets.set(wallet, balance - 10)
    vouchers.set(code, 'in_flight')
    await sleep(250)
    vouchers.set(code, 'redeemed')
    return json(res, 200, { ok: true })
  }
}

/** `reader`: how the burst twin's after-reads (observe calls 6 and 7) are sent; every earlier call reads as alice. */
const raceScript = (reader: string) => `
  const alice = kovo.user('alice')
  const bob = kovo.user('bob')
  const redeem = code => () => alice.fetch('/redeem', { method: 'POST', json: { code } })
  let reads = 0
  await kovo.setup(async () => (await (await alice.fetch('/vouchers', { method: 'POST', json: {} })).json()).code)
  await kovo.probe(code => kovo.sync([redeem(code), redeem(code), redeem(code)]), {
    observe: () => (++reads > 5 ? ${reader} : alice.fetch('/api/wallet')),
    params: { statePath: 'balance' },
  })`

const AS_ALICE = `alice.fetch('/api/wallet')`
const AS_BOB = `bob.fetch('/api/wallet')`
const AS_OTHER_ORG = `alice.fetch('/api/wallet', { headers: { 'X-Org': 'other' } })`

async function prove(t: TestContext, twin: Twin, reader: string) {
  const live = await listen(t, walletApp(twin))
  const rt = await createSeamScanRuntime({
    target: live.origin,
    personas: {
      alice: { tenant: 't1', role: 'member', headers: ALICE },
      bob: { tenant: 't2', role: 'member', headers: BOB },
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'serial_twin_race',
    script: raceScript(reader),
  })
  return { out, dump: JSON.stringify({ ...out, timeline: undefined }, null, 1) }
}

const SUITE = 'serial_twin_race readbacks are bound to one reader (P1 candidate proof)'
describe(SUITE, { concurrency: true }, () => {
  it('one reader, vulnerable app: the double debit confirms', async t => {
    const { out, dump } = await prove(t, 'vulnerable', AS_ALICE)
    assert.equal(out.confirmed, true, dump)
  })

  it('one reader, clean app: one debit per twin rejects on the state delta', async t => {
    const { out, dump } = await prove(t, 'clean', AS_ALICE)
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'serial_twin_race_parallel_delta_not_exceeding', dump)
  })

  it('clean app: a burst after-read by another persona never confirms', async t => {
    const { out, dump } = await prove(t, 'clean', AS_BOB)
    assert.equal(out.confirmed, false, `clean app confirmed across two personas: ${dump}`)
  })

  it('clean app: a burst after-read under another tenant header never confirms', async t => {
    const { out, dump } = await prove(t, 'clean', AS_OTHER_ORG)
    assert.equal(out.confirmed, false, `clean app confirmed across two tenants: ${dump}`)
  })
})
