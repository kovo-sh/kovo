/**
 * C94 M5 / M6 (Rung 1, <5s, loopback only):
 *   - E7: a host-registered 192-bit `blind_exec` product carried by a real loopback HTTP / DNS callback is stamped on the
 *     broker hit as `evaluatedProducts` (plane + sha256 only); foreign-run, digit-abutted and disposed products never are.
 *   - E9 (P2-2B-5): an `oob_custody` round persists through the live causal KIS tap as a key-free causal capsule that
 *     replays (`evaluateSnapshot`) to the identical verdict; a retired legacy `oob_custody` capsule is refused at parse.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createSocket } from 'node:dgram'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { callbackCaptureNotices } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { registerEvaluatedProduct } from '../src/server/boundary/transport/canary-broker-product-witness.ts'
import { createKernel } from '../src/server/kernel/index.ts'
// Composition: storage registers the canary broker's OOB relay module port when it loads.
import '../src/server/storage/oob-relay.ts'
import { liveKernelKisTaps } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import type { KisStoreLike } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import {
  assertOobBoundaryPinCausal,
  oobBoundaryPinCausalRequest,
  type OobBoundaryPinInput,
} from './helpers/oob-boundary-causal-replay.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'

const ORIGIN = 'https://app.product.example'
const A = 2n ** 96n + 12_345n
const B = 2n ** 96n + 67_891n
const PRODUCT = A * B
const sha = (s: string) => createHash('sha256').update(s).digest('hex')

function dnsQuery(name: string): Buffer {
  const header = Buffer.alloc(12)
  header.writeUInt16BE(0x4242, 0)
  header.writeUInt16BE(0x0100, 2)
  header.writeUInt16BE(1, 4)
  const labels = name.split('.').flatMap(l => [Buffer.from([l.length]), Buffer.from(l, 'ascii')])
  const question = Buffer.from([0, 1, 0, 1])
  return Buffer.concat([header, ...labels, Buffer.from([0]), question])
}

async function httpBroker(t: TestContext) {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  const info = await broker.startListener({ host: '127.0.0.1', port: 0 })
  const get = (path: string) =>
    fetch(`${info.localBaseUrl}${path}`, { signal: AbortSignal.timeout(5_000) }).then(r => r.text())
  return { broker, get }
}

test('E7: registered 192-bit product on an HTTP callback is witnessed by plane + sha256 only', async t => {
  assert.throws(() => registerEvaluatedProduct('run-p', 2n ** 192n - 1n), RangeError)
  assert.throws(() => registerEvaluatedProduct('run-p', 2n ** 194n), RangeError)
  const { broker, get } = await httpBroker(t)
  const dispose = registerEvaluatedProduct('run-p', PRODUCT)
  t.after(dispose)
  const live = broker.mintCanary('run-p', 'blind-exec', ORIGIN)
  const foreign = broker.mintCanary('run-other', 'blind-exec', ORIGIN)
  const abutted = broker.mintCanary('run-p', 'blind-exec', ORIGIN)
  await get(`/c/${live.token}/${PRODUCT}?x=1`)
  await get(`/c/${foreign.token}/${PRODUCT}`)
  await get(`/c/${abutted.token}/9${PRODUCT}`)

  const hit = broker.checkCanary(live.token, { runId: 'run-p' }).hits[0]
  assert.deepEqual(hit?.evaluatedProducts, [{ plane: 'path', productSha256: sha(String(PRODUCT)) }])
  assert.ok(
    callbackCaptureNotices(hit!).some(n => n.kind === 'canary.evaluated_product_hit'),
    'the ledger reports the witness as a run event',
  )
  assert.equal(
    broker.checkCanary(foreign.token).hits[0]?.evaluatedProducts,
    undefined,
    'foreign run',
  )
  assert.equal(
    broker.checkCanary(abutted.token).hits[0]?.evaluatedProducts,
    undefined,
    'digit-abutted',
  )

  dispose()
  const after = broker.mintCanary('run-p', 'blind-exec', ORIGIN)
  await get(`/c/${after.token}/${PRODUCT}`)
  assert.equal(broker.checkCanary(after.token).hits[0]?.evaluatedProducts, undefined, 'disposed')
})

test('E7: a DNS query name carrying the product is witnessed on the dns_qname plane', async t => {
  const broker = new CanaryBroker({ dnsDomain: 'product.canary.test' })
  const client = createSocket('udp4')
  t.after(async () => {
    client.close()
    await broker.stopListener()
    broker.closeOob()
  })
  t.after(registerEvaluatedProduct('run-dns', PRODUCT))
  const info = await broker.startDnsListener({ dnsHost: '127.0.0.1', dnsPort: 0 })
  const canary = broker.mintCanary('run-dns', 'blind-exec')
  client.send(dnsQuery(`${PRODUCT}.${canary.dnsHost}`), info.dnsPort ?? 0, '127.0.0.1')
  await once(client, 'message')
  const hit = broker.checkCanary(canary.token).hits[0]
  assert.equal(hit?.protocol, 'dns')
  assert.deepEqual(hit?.evaluatedProducts, [
    { plane: 'dns_qname', productSha256: sha(String(PRODUCT)) },
  ])
})

// ---------------------------------------------------------------------------------------------------------------------
// E9 (P2-2B-5): an OOB round persists as a causal capsule; the retired legacy `oob_custody` capsule is refused
// ---------------------------------------------------------------------------------------------------------------------

interface Pin {
  readonly id: string
  readonly input: OobBoundaryPinInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const PINS = (
  JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r3-05-oob-custody-async-readback-window-fp.json', import.meta.url),
      'utf8',
    ),
  ) as { oobBoundaryPins: readonly Pin[] }
).oobBoundaryPins

function memoryKisStore() {
  const rows: Array<{ oracle: string; outcome: string; snapshotJson: string }> = []
  const store: KisStoreLike & { event(): void } = {
    insertKernelInputSnapshot: row => {
      rows.push({ oracle: row.oracle, outcome: row.outcome, snapshotJson: row.snapshotJson })
      return {
        ...row,
        id: `kis-${rows.length}`,
        attemptIndex: rows.length,
        createdAt: new Date(0).toISOString(),
      }
    },
    event: () => undefined,
  }
  return { store, rows }
}

/** Live wiring: causal request -> kernel -> the run's causal KIS tap -> persisted sanitized capsule. */
function persistOobCausal(input: OobBoundaryPinInput) {
  const kis = memoryKisStore()
  const taps = liveKernelKisTaps(
    () => liveKisSink(withKisReadBack(kis.store), 'qa-run'),
    new Map<string, ResolvedPersona>(),
  )
  const request = oobBoundaryPinCausalRequest(input)
  const v = createKernel().evaluateCausalProof(request)
  taps.onCausalProofEvaluated(request, v)
  assert.equal(kis.rows.length, 1)
  return { v, row: kis.rows[0]! }
}

test('E9: every corpus oob_custody pin persists as a causal capsule that replays to the identical verdict', () => {
  assert.ok(PINS.some(p => p.expected.confirmed) && PINS.some(p => !p.expected.confirmed))
  for (const p of PINS) {
    const label = assertOobBoundaryPinCausal(p)
    const { v, row } = persistOobCausal(structuredClone(p.input))
    assert.equal(v.ok, label === 'confirmed', `${p.id}: live causal verdict`)
    assert.doesNotMatch(row.snapshotJson, /hmacKey/, `${p.id}: no key field at rest`)
    const parsed = parseKernelInputSnapshot(row.snapshotJson)
    assert.ok(parsed?.causal, `${p.id}: causal capsule parses`)
    assert.equal((parsed as { oobCustody?: unknown }).oobCustody, undefined)
    const replay = evaluateSnapshot(parsed)
    assert.equal(replay?.confirmed, v.ok, `${p.id}: replay equality`)
    assert.equal(replay?.reasonCode ?? null, v.ok ? null : v.rejectCode, `${p.id}: replay reason`)
  }
})

test('E9: a retired legacy oob_custody capsule (kernel input + MAC custody) is refused at parse', () => {
  const { row } = persistOobCausal(structuredClone(PINS[0]!.input))
  const raw = JSON.parse(row.snapshotJson) as Record<string, unknown>
  const { causal: _causal, ...rest } = raw
  const legacy = { ...rest, oracle: 'oob_custody', oobCustody: { macCustody: { verdicts: [] } } }
  assert.equal(parseKernelInputSnapshot(JSON.stringify(legacy)), null)
  assert.equal(parseKernelInputSnapshot(JSON.stringify({ ...raw, oobCustody: {} })), null)
})
