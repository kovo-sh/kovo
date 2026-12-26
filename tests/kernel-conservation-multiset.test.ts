// @kernel
/**
 * Economic conservation: burst acceptances reconcile against the serial twin by MULTISET MULTIPLICITY, not set
 * membership (Council #47). Under singleflight `Idempotency-Key` coalescing, two concurrent requests sharing key `k1`
 * both receive the cached `200 { txId: 'tx_1', committed: 10 }` while the serial replay of `k1` is refused, so the
 * burst's committed sum (30) exceeds its conserved leaf effect (20) on a correct ledger. Set membership let the second
 * `k1` acceptance through and falsely confirmed `lost_update`; genuine lost updates over distinct committed
 * transactions (and repeated non-idempotent requests the serial twin also admitted) still confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const CORPUS = new URL(
  './parity/corpus/c47-fp-conservation-singleflight-idempotency.json',
  import.meta.url,
)
const JSON_H = { 'content-type': 'application/json' }
const COMMITTED = 'json:$.committed'

/** One mutation: idempotency key (null = none), amount, status, committed transaction id (null = refused). */
type Op = readonly [key: string | null, amount: number, status: number, txId: string | null]
type JsonExchange = Omit<WitnessedWireExchange, 'hostWitness'> & { witness: string }

const base = (witness: string, seq: number) => ({
  witness,
  seq,
  origin: 'https://app.target.test',
  principal: 'buyer',
  credentialFingerprint: 'fp-buyer',
  responseHeaders: JSON_H,
})
const read = (witness: string, seq: number, balance: number): JsonExchange => ({
  ...base(witness, seq),
  method: 'GET',
  path: '/api/wallet',
  status: 200,
  responseBody: JSON.stringify({ wallet: { balance } }),
})
const debit = (witness: string, seq: number, [key, amount, status, txId]: Op): JsonExchange => ({
  ...base(witness, seq),
  method: 'POST',
  path: '/api/wallet/debit',
  status,
  requestHeaders: key === null ? JSON_H : { ...JSON_H, 'idempotency-key': key },
  requestBody: JSON.stringify({ amount }),
  responseBody: JSON.stringify(
    txId === null ? { error: 'idempotency_key_in_use' } : { txId, committed: amount },
  ),
})

/** JSON-shaped (corpus-serializable) conservation input; `witness` handles are branded by `brand`. */
function pinInput(
  serial: readonly Op[],
  serialEnd: number,
  burst: readonly Op[],
  burstEnd: number,
) {
  return {
    leafPath: 'json:$.wallet.balance',
    committedAmountLeafPath: COMMITTED,
    zeroInterveningMutations: true,
    serialTwin: {
      before: read('w-s-before', 1, 100),
      mutations: serial.map((op, i) => debit(`w-s-m${i}`, 2 + i, op)),
      after: read('w-s-after', 2 + serial.length, serialEnd),
    },
    concurrentBurst: {
      concurrency: burst.length,
      before: read('w-b-before', 20, 100),
      mutations: burst.map((op, i) => debit(`w-b-m${i}`, 21 + i, op)),
      after: read('w-b-after', 21 + burst.length, burstEnd),
    },
  }
}

/** Replace every JSON `witness` handle with a host-sealed witnessed exchange. */
function brand(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(brand)
  if (!v || typeof v !== 'object') return v
  const { witness, ...rest } = v as Record<string, unknown>
  const out = Object.fromEntries(Object.entries(rest).map(([k, x]) => [k, brand(x)]))
  if (typeof witness !== 'string') return out
  return sealWitnessedWireExchange({
    ...out,
    hostWitness: createHostVerifiedExchangeWitness(witness),
  } as unknown as WitnessedWireExchange)
}
const sealed = (input: ReturnType<typeof pinInput>) => brand(input) as EconomicConservationInput

// Correct ledger, start 100. Serial: k1 commits tx_1, the sequential k1 replay is refused (409), k2 commits tx_2 -> 80.
// Burst: both concurrent k1 requests coalesce on singleflight and return the cached tx_1 commit, k2 commits -> 80.
const SINGLEFLIGHT = pinInput(
  [
    ['k1', 10, 200, 'tx_1'],
    ['k1', 10, 409, null],
    ['k2', 10, 200, 'tx_2'],
  ],
  80,
  [
    ['k1', 10, 200, 'tx_1'],
    ['k1', 10, 200, 'tx_1'],
    ['k2', 10, 200, 'tx_2'],
  ],
  80,
)
// Same burst, but the sequential k1 replay also returns the cached commit: the serial twin cannot reconcile 20 vs 30.
const SERIAL_CACHED_REPLAY = pinInput(
  [
    ['k1', 10, 200, 'tx_1'],
    ['k1', 10, 200, 'tx_1'],
    ['k2', 10, 200, 'tx_2'],
  ],
  80,
  [
    ['k1', 10, 200, 'tx_1'],
    ['k1', 10, 200, 'tx_1'],
    ['k2', 10, 200, 'tx_2'],
  ],
  80,
)
// Genuine lost update: three distinct committed transactions (30) move the burst leaf by only 20.
const DISTINCT_LOST_UPDATE = pinInput(
  [
    ['k1', 10, 200, 'tx_1'],
    ['k2', 10, 200, 'tx_2'],
    ['k3', 10, 200, 'tx_3'],
  ],
  70,
  [
    ['k1', 10, 200, 'tx_4'],
    ['k2', 10, 200, 'tx_5'],
    ['k3', 10, 200, 'tx_6'],
  ],
  80,
)
// Genuine lost update on repeated NON-idempotent requests the serial twin also committed twice (multiplicity 2 <= 2).
const REPEATED_LOST_UPDATE = pinInput(
  [
    [null, 10, 200, 'tx_1'],
    [null, 10, 200, 'tx_2'],
    [null, 5, 200, 'tx_3'],
  ],
  75,
  [
    [null, 10, 200, 'tx_4'],
    [null, 10, 200, 'tx_5'],
    [null, 5, 200, 'tx_6'],
  ],
  85,
)

const BUILT: Record<string, ReturnType<typeof pinInput>> = {
  'singleflight-idempotency-key-coalesced-replay': SINGLEFLIGHT,
  'serial-cached-replay-unreconciled': SERIAL_CACHED_REPLAY,
  'clean-twin-distinct-transactions-lost-update': DISTINCT_LOST_UPDATE,
  'clean-twin-repeated-non-idempotent-lost-update': REPEATED_LOST_UPDATE,
}

interface Pin {
  id: string
  side: 'fp' | 'tp'
  oracle: 'economic_conservation'
  request: { oracle: 'economic_conservation'; input: ReturnType<typeof pinInput> }
  expected: { confirmed: boolean; rejectedBy: string | null }
}
const corpus = JSON.parse(readFileSync(CORPUS, 'utf8')) as {
  id: string
  side: string
  expected: { confirmed: boolean }
  c23Pins: Pin[]
}

describe('economic conservation: multiset multiplicity (@kernel)', () => {
  it('rejects singleflight Idempotency-Key coalescing on a conserved ledger (0 FP)', () => {
    const v = evaluateEconomicConservation(sealed(SINGLEFLIGHT))
    assert.deepEqual(
      [v.confirmed, v.subRule, v.rejectedBy],
      [false, null, 'unattributed_heterogeneous_commits'],
    )
    // Reached the per-commit reconciliation (serial reconciles 20 exactly; burst claims 30): multiplicity rejected it.
    assert.equal(v.evidence.serialCommitted, 20)
    assert.equal(v.evidence.burstCommitted, 30)
  })

  it('rejects a serial twin whose cached replay was counted as a commit', () => {
    const v = evaluateEconomicConservation(sealed(SERIAL_CACHED_REPLAY))
    assert.deepEqual([v.confirmed, v.rejectedBy], [false, 'serial_twin_unreconciled'])
  })

  it('confirms genuine lost updates over distinct and repeated committed transactions (TP)', () => {
    for (const input of [DISTINCT_LOST_UPDATE, REPEATED_LOST_UPDATE]) {
      const v = evaluateEconomicConservation(sealed(input))
      assert.deepEqual(
        [v.confirmed, v.subRule, v.rejectedBy],
        [true, 'lost_update', null],
        v.reason,
      )
      assert.ok(Number(v.evidence.residual) < 0)
    }
  })

  it('c47 corpus pins match the builder and replay through the universal impact seam', () => {
    assert.deepEqual([corpus.side, corpus.expected.confirmed], ['fp', false])
    assert.deepEqual(corpus.c23Pins.map(p => p.id).sort(), Object.keys(BUILT).sort())
    assert.ok(
      corpus.c23Pins.some(p => p.side === 'fp') && corpus.c23Pins.some(p => p.side === 'tp'),
    )
    for (const p of corpus.c23Pins) {
      assert.deepEqual(p.request.input, BUILT[p.id], `${p.id}: corpus drifted from the builder`)
      const v = evaluateUniversalImpact(brand(p.request) as UniversalImpactInput)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, p.id)
      assert.equal(v.confirmed, p.side === 'tp', p.id)
      // Unbranded JSON can never carry the host witness brand.
      assert.equal(
        evaluateUniversalImpact(p.request as unknown as UniversalImpactInput).confirmed,
        false,
        p.id,
      )
    }
  })
})
