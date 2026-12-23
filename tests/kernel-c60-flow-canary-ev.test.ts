/**
 * C60-1FILE-FLOW-CANARY: `flow-canary.ts` reads host order only through one sealed `EvidenceView`
 * (`outcome_oracle_exchanges`, `legacy_host_window`).
 *
 * The rejecting corpus case `r305-c60-flow-canary-straddle-fp` carries the oracle-level pins: a victim share grant that
 * completes after the anon control (it may straddle the probe), an anon control concurrent with the probe, an
 * unsequenced (`-1` sentinel) bystander, a mint concurrent with the seed, and a clean TP twin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { createKernel } from '../src/server/kernel/index.ts'
import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryInput,
  type FlowCanaryMint,
  type FlowCanaryReasonCode,
} from '../src/server/kernel/oracles/flow-canary.ts'
import { cpuTimed } from './helpers/cpu-time.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-flow-canary-straddle-fp'
const ORACLE = 'src/server/kernel/oracles/flow-canary.ts'
const FLOW_ORIGIN = 'http://127.0.0.1:4400'

type JsonFact = Omit<FlowCanaryFact, 'origin'>
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: FlowCanaryReasonCode }
  readonly input: {
    readonly canary: string
    readonly mintLedger: readonly FlowCanaryMint[]
    readonly seedExchangeId: string
    readonly probeExchangeId: string
    readonly anonControlExchangeId: string
    readonly probeIdentifiers?: readonly string[]
    readonly factLog: readonly JsonFact[]
  }
}
interface CaseDoc {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly flowCanaryPins: readonly Pin[]
}

const doc = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as CaseDoc
const toInput = (p: Pin, facts?: readonly FlowCanaryFact[]): FlowCanaryInput => ({
  canary: p.input.canary,
  mintLedger: new Map(p.input.mintLedger.map(m => [m.value, m])),
  seedExchangeId: p.input.seedExchangeId,
  probeExchangeId: p.input.probeExchangeId,
  anonControlExchangeId: p.input.anonControlExchangeId,
  factLog: facts ?? p.input.factLog.map(f => ({ ...f, origin: FLOW_ORIGIN })),
  // c60-8832cfae23: corpus pins predating prober identity attestation run as host-attested zero extra ids (`[]`).
  probeIdentifiers: p.input.probeIdentifiers ?? [],
})
const pinById = (id: string): Pin => {
  const p = doc.flowCanaryPins.find(x => x.id === id)
  assert.ok(p, `missing pin ${id}`)
  return p
}
const twin = pinById('c60-flow-canary-tp-grant-to-third-tenant-after-anon')
const twinFacts = (): FlowCanaryFact[] => [...toInput(twin).factLog]

test('c60 flow-canary corpus case: well-formed rejecting FP pin covering the oracle', () => {
  assert.equal(doc.id, CASE_ID)
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.covers.files.includes(ORACLE))
  assert.ok(
    doc.flowCanaryPins.some(p => p.side === 'tp'),
    'carries a clean TP twin',
  )
  assert.ok(doc.flowCanaryPins.filter(p => p.side === 'fp').length >= 5)
})

test('c60 flow-canary pins: every straddle / unsequenced / concurrent pin rejects with its code; TP twin confirms', () => {
  const kernel = createKernel()
  for (const p of doc.flowCanaryPins) {
    const v = evaluateFlowCanary(toInput(p))
    assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode} (${v.reason})`)
    assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    assert.deepEqual(kernel.evaluateFlowCanary(toInput(p)), v, `${p.id}: facade parity`)
  }
})

test('c60 flow-canary: a victim grant to the prober vetoes on both sides of the window horizon', () => {
  const grantTo = (target: string, seq: number): FlowCanaryFact[] =>
    twinFacts().map(f => (f.exchangeId === 'grant' ? { ...f, seq, shareGrant: { target } } : f))
  // Inside the window (between probe and anon), after it, and far after it: one veto, whatever the completion slot.
  for (const seq of [5, 50, 10_000]) {
    const v = evaluateFlowCanary(toInput(twin, grantTo('tenant-b', seq)))
    assert.equal(v.reasonCode, 'intervening_share_grant', `grant @${seq}`)
    assert.equal(v.witnessExchangeId, 'grant')
  }
  assert.equal(evaluateFlowCanary(toInput(twin, grantTo('tenant-c', 50))).confirmed, true)
})

test('c60 flow-canary: unsequenced, negative and non-integer seqs fail closed; seq 0 is a host exchange', () => {
  const facts = twinFacts()
  const withSeed = (seq: number): FlowCanaryFact[] =>
    facts.map(f => (f.exchangeId === 'seed' ? { ...f, seq } : f))
  for (const seq of [-1, -7, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 2]) {
    const v = evaluateFlowCanary(toInput(twin, withSeed(seq)))
    assert.equal(v.confirmed, false, `seed seq ${seq}`)
    assert.equal(v.reasonCode, 'malformed_input', `seed seq ${seq}`)
  }
  // seq 0 is the first host exchange: a mint at seq 0 cannot precede it, a sentinel -1 mint (no ledger seq) can.
  const zero = withSeed(0)
  assert.equal(evaluateFlowCanary(toInput(twin, zero)).reasonCode, 'seq_order')
  const sentinelMint: FlowCanaryMint = { ...twin.input.mintLedger[0]!, seq: -1 }
  const v = evaluateFlowCanary({
    ...toInput(twin, zero),
    mintLedger: new Map([[sentinelMint.value, sentinelMint]]),
  })
  assert.equal(v.confirmed, true)
})

test('c60 flow-canary: host order ignores fact-log order and stays strict', () => {
  const facts = twinFacts()
  assert.equal(evaluateFlowCanary(toInput(twin, [...facts].reverse())).confirmed, true)
  const dup = evaluateFlowCanary(toInput(twin, [...facts, { ...facts[0]!, exchangeId: 'dup' }]))
  assert.equal(dup.reasonCode, 'duplicate_exchange')
  const nul = evaluateFlowCanary(
    toInput(twin, [...facts, { ...facts[0]!, exchangeId: 'x\0y', seq: 99 }]),
  )
  assert.equal(nul.reasonCode, 'malformed_input', 'a NUL id never shadows a sealed ledger arm')
  // Probe completing before the seed / anon before the seed stays a seq_order reject through the view.
  const swap = facts.map(f =>
    f.exchangeId === 'probe' ? { ...f, seq: 1 } : f.exchangeId === 'seed' ? { ...f, seq: 3 } : f,
  )
  const mint0: FlowCanaryMint = { ...twin.input.mintLedger[0]!, seq: 0 }
  assert.equal(
    evaluateFlowCanary({ ...toInput(twin, swap), mintLedger: new Map([[mint0.value, mint0]]) })
      .reasonCode,
    'seq_order',
  )
})

test('c60 flow-canary: a large bystander log orders through the view well under a second', () => {
  const facts = twinFacts().map(f => ({ ...f, seq: f.seq + 5_000 }))
  const noise: FlowCanaryFact[] = Array.from({ length: 5_000 }, (_, i) => ({
    exchangeId: `noise-${i}`,
    seq: i,
    principalId: 'carol',
    tenantId: 'tenant-c',
    status: 200,
    origin: FLOW_ORIGIN,
    requestTarget: `GET /api/items/${i}`,
    requestBytes: '',
    responseBytes: '{"ok":true}',
  }))
  const mint: FlowCanaryMint = { ...twin.input.mintLedger[0]!, seq: 5_001 }
  const { value: v, cpuMs } = cpuTimed(() =>
    evaluateFlowCanary({
      ...toInput(twin, [...noise.reverse(), ...facts]),
      mintLedger: new Map([[mint.value, mint]]),
    }),
  )
  assert.equal(v.confirmed, true, `${v.reasonCode} (${v.reason})`)
  assert.ok(cpuMs < 2_000, `view ordering stays fast (${cpuMs}ms CPU)`)
})

test('c60 flow-canary: migrated off the EvidenceView pending ratchet', () => {
  const pending = JSON.parse(
    readFileSync(join(ROOT, 'scripts', 'evidence-view-pending.json'), 'utf8'),
  ) as { pending: string[] }
  assert.ok(!pending.pending.includes(ORACLE))
})

test('c60 flow-canary R3-05 review pins: principal-arm straddle grants veto, sub-origin bystander fails closed', () => {
  const reviewId = 'r305-review-c60-flow-canary-principal-arm-straddle-fp'
  const review = JSON.parse(
    readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${reviewId}.json`), 'utf8'),
  ) as CaseDoc
  assert.equal(review.id, reviewId)
  assert.equal(review.side, 'fp')
  assert.equal(review.expected.confirmed, false)
  assert.ok(review.covers.files.includes(ORACLE))
  assert.ok(
    review.flowCanaryPins.some(p => p.side === 'tp'),
    'carries a clean TP twin',
  )
  const kernel = createKernel()
  for (const p of review.flowCanaryPins) {
    const v = evaluateFlowCanary(toInput(p))
    assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode} (${v.reason})`)
    assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    assert.deepEqual(kernel.evaluateFlowCanary(toInput(p)), v, `${p.id}: facade parity`)
  }
})
