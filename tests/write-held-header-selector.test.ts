/**
 * @kernel
 * R3-05 review of the sibling-query fix: a request header may select a sibling as a query does (`X-Env: staging` beside
 * `X-Env: prod`), so a later write under headers neither the readback nor the probe sent never ends the write-held
 * window. An owner write on the round's own header plane still does, on its own session and CSRF token. Synthetic only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { CausalSealerPin } from '../scripts/lib/clean-twin-noise-lane.mts'
import { createKernel } from '../src/server/kernel/index.ts'

const file = './parity/corpus/r305-write-held-header-selector-564fbd5311de-fp.json'
const { causalSealerPins } = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as {
  readonly causalSealerPins: readonly CausalSealerPin[]
}
type Headers = Readonly<Record<string, string>>
/** The TP pin's verdict with the later owner write's method and headers replaced. */
function confirms(method: string, headers: Headers): boolean {
  const pin = structuredClone(causalSealerPins.find(p => p.side === 'tp')!)
  const { ledger } = pin.request as unknown as {
    readonly ledger: { exchangeId: string; method: string; requestHeaders: Headers }[]
  }
  const write = ledger.find(x => x.exchangeId === 'later_write')!
  write.method = method
  write.requestHeaders = { cookie: 'sid=owner', ...headers }
  return createKernel().evaluateCausalProof(pin.request).ok
}
const ORIGIN = { accept: 'application/json', origin: 'https://app.example.test' }
const JSON_TYPE = { 'content-type': 'application/json' }

test('both sealer pins of the recorded counterexample reach their verdict', () => {
  assert.deepEqual(
    causalSealerPins.map(p => p.side),
    ['tp', 'fp'],
  )
  for (const pin of causalSealerPins) {
    const r = createKernel().evaluateCausalProof(pin.request)
    assert.equal(r.ok, pin.side === 'tp', JSON.stringify(r))
    if (!r.ok) assert.match(JSON.stringify(r.unsat), /"readback_unstable"/)
  }
})
test('FP: a write under another selector value, or under none, explains nothing', () => {
  const selectors: readonly Headers[] = [
    { 'x-env': 'staging' },
    {},
    { 'x-env': 'prod', 'x-org': 'o2' },
  ]
  for (const selector of selectors)
    for (const method of ['PUT', 'PATCH'])
      assert.equal(confirms(method, { ...ORIGIN, ...JSON_TYPE, ...selector }), false)
})
test("TP twin: an owner write on the probe's or the readback's header plane ends the window", () => {
  const round = { ...ORIGIN, 'x-env': 'prod' }
  assert.equal(confirms('PATCH', { ...round, ...JSON_TYPE }), true)
  assert.equal(confirms('PUT', { ...round, ...JSON_TYPE }), false, 'sound limit: it mints a row')
  assert.equal(confirms('DELETE', round), true)
  assert.equal(confirms('PATCH', { ...round, ...JSON_TYPE, 'x-csrf-token': 'owner-token' }), true)
})
