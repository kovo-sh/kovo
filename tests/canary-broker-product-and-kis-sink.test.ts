/**
 * C94 M5 / M6 (Rung 1, <5s, loopback only):
 *   - E7: a host-registered 192-bit `blind_exec` product carried by a real loopback HTTP / DNS callback is stamped on the
 *     broker hit as `evaluatedProducts` (plane + sha256 only); foreign-run, digit-abutted and disposed products never are.
 *   - E9: an `oob_custody` kernel evaluation persisted through the ONE live non-authz KIS tap stores per-token MAC
 *     verdicts and zero key material, and the persisted capsule replays (`evaluateSnapshot`) to the identical verdict.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { createSocket } from 'node:dgram'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { callbackCaptureNotices } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { registerEvaluatedProduct } from '../src/server/boundary/transport/canary-broker-product-witness.ts'
import {
  evaluateOobCustody,
  type OobCustodyInput,
} from '../src/server/kernel/oracles/oob-custody.ts'
// Composition: storage registers the canary broker's OOB relay module port when it loads.
import '../src/server/storage/oob-relay.ts'
import { liveKernelKisTaps } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { nonAuthzKernelTap } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  hydrateOobCustodyInput,
  type KisStoreLike,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { assertOobBoundaryPinCausal } from './helpers/oob-boundary-causal-replay.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'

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
// E9: key-safe oob_custody KIS capsule
// ---------------------------------------------------------------------------------------------------------------------

interface Pin {
  readonly id: string
  readonly input: OobCustodyInput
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

/** Live wiring: kernel input -> `nonAuthzKernelTap` -> the run's KIS port -> persisted sanitized capsule. */
function persistOob(input: OobCustodyInput) {
  const kis = memoryKisStore()
  const taps = liveKernelKisTaps(
    () => liveKisSink(kis.store, 'qa-run'),
    new Map<string, ResolvedPersona>(),
  )
  const counters: string[] = []
  const tap = nonAuthzKernelTap({
    kernelSnapshots: { kind: 'bound', ...taps },
    onCounter: name => void counters.push(name),
  })
  const v = evaluateOobCustody(input)
  tap({ family: 'oob_custody', input }, v)
  assert.deepEqual(counters, ['coding_prove.kis_non_authz_recorded'])
  assert.equal(kis.rows.length, 1)
  return { v, row: kis.rows[0]! }
}

const keyForms = (key: string | Uint8Array): string[] => {
  const b = typeof key === 'string' ? Buffer.from(key) : Buffer.from(key)
  return [
    b.toString('hex'),
    b.toString('base64'),
    b.toString('base64url'),
    b.toString('latin1'),
  ].concat(typeof key === 'string' ? [key] : [])
}

function assertKeySafeReplay(input: OobCustodyInput, label: string) {
  const { v, row } = persistOob(input)
  assert.equal(row.oracle, 'oob_custody')
  assert.doesNotMatch(row.snapshotJson, /hmacKey/, `${label}: no key field at rest`)
  for (const form of keyForms(input.hmacKey))
    assert.ok(!row.snapshotJson.includes(form), `${label}: key bytes never persisted`)
  const parsed = parseKernelInputSnapshot(row.snapshotJson)
  assert.ok(parsed?.oobCustody, `${label}: capsule parses`)
  const replay = evaluateSnapshot(parsed)
  const reasonCode = v.confirmed ? null : v.reasonCode
  assert.deepEqual(
    replay && { confirmed: replay.confirmed, reasonCode: replay.reasonCode, reason: replay.reason },
    { confirmed: v.confirmed, reasonCode, reason: v.reason },
    `${label}: replay equality`,
  )
  return { v, parsed }
}

test('E9: every corpus oob_custody pin round-trips through the live KIS tap to an identical verdict', () => {
  assert.ok(PINS.some(p => p.expected.confirmed) && PINS.some(p => !p.expected.confirmed))
  for (const p of PINS) {
    const { v, parsed } = assertKeySafeReplay(structuredClone(p.input), p.id)
    assertOobBoundaryPinCausal(p)
    const signed = parsed.oobCustody!.macCustody.verdicts.filter(x => x.kind === 'signed')
    assert.ok(
      signed.some(x => x.token === p.input.probe.token),
      `${p.id}: probe token MAC verdict kept`,
    )
  }
})

test('E9: a random Uint8Array key, a forged signature and a weak key all replay exactly, key-free', () => {
  const base = PINS.find(p => p.expected.confirmed)!.input
  // The kernel treats a string key as its UTF-8 bytes: the same key as bytes is the live collector's shape.
  assertKeySafeReplay(
    { ...structuredClone(base), hmacKey: Buffer.from(base.hmacKey as string) },
    'bytes-key',
  )

  const fresh = { ...structuredClone(base), hmacKey: randomBytes(32) }
  const { v: freshV, parsed } = assertKeySafeReplay(fresh, 'foreign-key')
  assert.equal(
    freshV.reasonCode,
    'oob_bad_signature',
    'tokens minted under another key never verify',
  )
  assert.ok(parsed.oobCustody!.macCustody.verdicts.every(x => x.kind === 'unsigned'))

  const forged = structuredClone(base) as {
    -readonly [K in keyof OobCustodyInput]: OobCustodyInput[K]
  }
  const bad = `${base.probe.token.slice(0, -1)}${base.probe.token.endsWith('A') ? 'B' : 'A'}`
  forged.probe = {
    ...forged.probe,
    token: bad,
    oobHits: forged.probe.oobHits.map(h => ({ ...h, token: bad })),
  }
  assert.equal(assertKeySafeReplay(forged, 'forged').v.reasonCode, 'oob_bad_signature')

  const weak = { ...structuredClone(base), hmacKey: 'short-key' }
  const weakRun = assertKeySafeReplay(weak, 'weak-key')
  assert.equal(weakRun.parsed.oobCustody!.macCustody.keyClass, 'weak')
  assert.equal(weakRun.v.confirmed, false)
})

test('E9: a capsule carrying key material, or no MAC custody, is refused at parse (fail closed)', () => {
  const { row } = persistOob(structuredClone(PINS[0]!.input))
  const raw = JSON.parse(row.snapshotJson) as { oobCustody: Record<string, unknown> }
  const withKey = structuredClone(raw)
  withKey.oobCustody.hmacKey = 'k'.repeat(40)
  assert.equal(parseKernelInputSnapshot(JSON.stringify(withKey)), null)
  const noCustody = structuredClone(raw)
  delete noCustody.oobCustody.macCustody
  assert.equal(parseKernelInputSnapshot(JSON.stringify(noCustody)), null)
  const parsed = parseKernelInputSnapshot(row.snapshotJson)
  assert.ok(parsed?.oobCustody)
  assert.notDeepEqual(
    hydrateOobCustodyInput({ ...parsed, oobCustody: parsed.oobCustody }).hmacKey,
    PINS[0]!.input.hmacKey,
  )
})

test('E9: an unavailable KIS port counts its reason and records nothing', () => {
  const counters: string[] = []
  const tap = nonAuthzKernelTap({
    kernelSnapshots: { kind: 'unavailable', reason: 'seam_personas_absent' },
    onCounter: name => void counters.push(name),
  })
  const input = structuredClone(PINS[0]!.input)
  tap({ family: 'oob_custody', input }, evaluateOobCustody(input))
  assert.deepEqual(counters, ['coding_prove.kis_unavailable.seam_personas_absent'])
})
