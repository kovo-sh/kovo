/**
 * Rung-1 (<5s, $0, real 127.0.0.1 apps, no internal mocks) pins of a `kovo.sync` probe inside a plain
 * `kovo.prove({ setup, probe })` (`prove-race-probe.ts`): the host re-runs it as a serial twin, then a burst twin, on the
 * live target and the untouched `serial_twin_race` kernel judges them.
 *   - a check-then-act coupon confirms, with the host's own readbacks or the script's `observe`;
 *   - clean twins never do: an atomic coupon, and an app whose only limit is an account-wide budget (its coupons are
 *     freely redeemable, so a burst-first order would have drained the budget and faked the serial refusal);
 *   - a race the host cannot re-run per twin (a recorded setup, a control) fails closed before any race request;
 *   - `raceArmTargetOf` keeps the twin's fresh-state token bound at its place in the path.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import {
  raceArmTargetOf,
  type RaceTranscript,
} from '../src/server/verify/inline/race-twin-request-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type App = 'toctou' | 'atomic' | 'account_budget'
/** Redeems the `account_budget` app grants its one user, over every coupon. */
const ACCOUNT_BUDGET = 3
const HANDLER_MS = 25

async function prove(t: TestContext, app: App, call: string) {
  const wire: string[] = []
  const coupons = new Map<string, number>()
  let spent = 0
  const redeem = async (id: string): Promise<readonly [number, unknown]> => {
    const refused =
      app === 'account_budget' ? spent >= ACCOUNT_BUDGET : (coupons.get(id) ?? 0) > 0
    if (app === 'toctou') await new Promise(r => setTimeout(r, HANDLER_MS))
    if (refused) return [409, { error: 'limit' }]
    spent += 1
    coupons.set(id, (coupons.get(id) ?? 0) + 1)
    if (app !== 'toctou') await new Promise(r => setTimeout(r, HANDLER_MS))
    return [200, { id }]
  }
  const { origin } = await listenDisposable(t, async (req, res) => {
    req.resume()
    const id = (req.url ?? '').split('/')[3]
    const [status, body] = await (async (): Promise<readonly [number, unknown]> => {
      if (req.headers.authorization === undefined) return [401, { error: 'session' }]
      if (id === undefined) {
        const fresh = randomUUID()
        coupons.set(fresh, 0)
        return [201, { id: fresh }]
      }
      if (!coupons.has(id)) return [404, { error: 'nf' }]
      return req.method === 'POST' ? redeem(id) : [200, { id, uses: coupons.get(id) }]
    })()
    wire.push(`${req.method} ${id === undefined ? 'create' : 'coupon'} ${status}`)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: { alice: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer a1' } } },
  })
  t.after(() => rt.dispose())
  const script = `const alice = kovo.user('alice')
    const create = () => alice.fetch('/api/coupons', { method: 'POST', json: {} })
    const redeem = id => () => alice.fetch('/api/coupons/' + id, { method: 'POST', json: {} })
    ${call}`
  const out = await rt.kernel.runProofScript({ oracle: 'universal', script })
  return { out, wire, dump: JSON.stringify([out, wire], null, 1) }
}

const SETUP = 'setup: async () => (await (await create()).json()).id'
const PROBE = 'probe: id => kovo.sync([redeem(id), redeem(id)])'
const MINIMAL = `await kovo.prove({ ${SETUP}, ${PROBE} })`

describe('a kovo.sync probe of kovo.prove({ setup, probe }) runs as host twins', () => {
  for (const [label, call] of [
    ['host readbacks', MINIMAL],
    [
      'script observe',
      `await kovo.prove({ ${SETUP}, observe: id => alice.fetch('/api/coupons/' + id), ${PROBE} })`,
    ],
  ] as const)
    it(`check-then-act coupon confirms (${label})`, async t => {
      const { out, dump } = await prove(t, 'toctou', call)
      assert.equal(out.confirmed, true, dump)
      assert.equal(out.oracle, 'protocol_state', dump)
    })

  it('the atomic clean twin never confirms (0 FP)', async t => {
    const { out, dump } = await prove(t, 'atomic', MINIMAL)
    assert.equal(out.confirmed, false, dump)
    assert.match(dump, /serial_twin_race_parallel_within_limit/)
  })

  it('an account-wide budget never reads as a per-coupon limit (0 FP): the serial twin runs first', async t => {
    const { out, wire, dump } = await prove(t, 'account_budget', MINIMAL)
    assert.equal(out.confirmed, false, dump)
    assert.match(dump, /serial_twin_race_serial_also_exceeds_limit/)
    // The serial twin spends two; the burst's two arms answer in either order.
    const redeems = wire.filter(w => w.startsWith('POST coupon')).map(w => w.slice(-3))
    assert.deepEqual(redeems.slice(0, 2), ['200', '200'])
    assert.deepEqual(redeems.slice(2).sort(), ['200', '409'])
  })

  for (const [label, call, hint] of [
    [
      'a recorded setup',
      `const c = await create(); const { id } = await c.json()
       await kovo.prove({ setup: c, probe: () => kovo.sync([redeem(id), redeem(id)]) })`,
      /setup must be a thunk/,
    ],
    [
      'a control beside the race',
      `await kovo.prove({ ${SETUP}, control: id => alice.fetch('/api/coupons/' + id), ${PROBE} })`,
      /drop control/,
    ],
  ] as const)
    it(`${label} fails closed before any race request`, async t => {
      const { out, wire, dump } = await prove(t, 'toctou', call)
      assert.equal(out.confirmed, false, dump)
      assert.equal(out.reasonCode, 'sandbox_api_misuse', dump)
      assert.match(dump, hint)
      assert.ok(!wire.some(w => w.startsWith('POST coupon')), dump)
    })
})

describe('raceArmTargetOf: the fresh-state token stays bound at its place in the path', () => {
  const targetOf = (pathAndQuery: string, token: string | null) => {
    const get: RaceTranscript['get'] = id => ({
      exchangeId: id,
      seq: 1,
      startedAt: 0,
      durationMs: 1,
      request: {
        origin: 'http://127.0.0.1',
        method: 'POST',
        pathAndQuery,
        headers: {},
        bodyBytes: 0,
        bodySha256: '',
        personaHandle: 'alice',
        nonce: '',
      },
    })
    const none = () => undefined
    return raceArmTargetOf({ get, body: none, requestBody: none, list: () => [] }, 'x1', token)
  }
  const own = targetOf('/coupons/aa11/redeem', 'aa11')

  it('two twins each naming their own object share one target', () => {
    assert.ok(own !== null)
    assert.equal(targetOf('/coupons/bb22/redeem', 'bb22'), own)
  })
  it('a dropped, moved, foreign or shared object never matches', () => {
    for (const [path, token] of [
      ['/coupons/redeem', 'bb22'],
      ['/coupons//redeem', 'bb22'],
      ['/coupons/redeem/bb22', 'bb22'],
      ['/coupons/aa11/redeem', 'bb22'],
      ['/coupons/xbb22/redeem', 'bb22'],
      ['/coupons/bb22/redeem', null],
    ] as const)
      assert.notEqual(targetOf(path, token), own, path)
  })
  it('a path spelling the placeholder itself has no target', () => {
    assert.equal(targetOf(own!, 'aa11'), null)
  })
})
