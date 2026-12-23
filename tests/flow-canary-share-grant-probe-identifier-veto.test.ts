/**
 * c60-d7a0fb0f0c (R3-05): the flow-canary share-grant veto matches every host-attested prober identifier
 * (`input.probeIdentifiers`: login email, handle), not only the probe principal and tenant ids.
 *
 * The rejecting corpus case `r305-bh-fe39-flow-canary-share-grant-probe-id-fp` carries the oracle-level pins: a victim
 * grant naming the prober's email (raw and case-folded) or handle vetoes, while a grant to an unrelated third party
 * still confirms.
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

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-bh-fe39-flow-canary-share-grant-probe-id-fp'
const ORACLE = 'src/server/kernel/oracles/flow-canary.ts'
const FLOW_ORIGIN = 'http://127.0.0.1:4400'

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
    readonly probeIdentifiers: readonly string[]
    readonly factLog: readonly Omit<FlowCanaryFact, 'origin'>[]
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
const toInput = (p: Pin, over: Partial<FlowCanaryInput> = {}): FlowCanaryInput => ({
  canary: p.input.canary,
  mintLedger: new Map(p.input.mintLedger.map(m => [m.value, m])),
  seedExchangeId: p.input.seedExchangeId,
  probeExchangeId: p.input.probeExchangeId,
  anonControlExchangeId: p.input.anonControlExchangeId,
  probeIdentifiers: p.input.probeIdentifiers,
  factLog: p.input.factLog.map(f => ({ ...f, origin: FLOW_ORIGIN })),
  ...over,
})
const twin = doc.flowCanaryPins.find(p => p.side === 'tp')
assert.ok(twin, 'carries a clean TP twin')
const grantTo = (target: string | null, seq = 5): FlowCanaryFact[] =>
  toInput(twin).factLog.map(f =>
    f.exchangeId === 'grant' ? { ...f, seq, shareGrant: { target } } : f,
  )

test('probe-identifier grant corpus case: well-formed rejecting FP pin covering the oracle', () => {
  assert.equal(doc.id, CASE_ID)
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.covers.files.includes(ORACLE))
  assert.ok(doc.flowCanaryPins.filter(p => p.side === 'fp').length >= 3)
})

test('probe-identifier grant pins: every FP pin vetoes with intervening_share_grant; TP twin confirms', () => {
  const kernel = createKernel()
  for (const p of doc.flowCanaryPins) {
    const v = evaluateFlowCanary(toInput(p))
    assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode} (${v.reason})`)
    assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    if (!v.confirmed) assert.equal(v.witnessExchangeId, 'grant', p.id)
    assert.deepEqual(kernel.evaluateFlowCanary(toInput(p)), v, `${p.id}: facade parity`)
  }
})

test('probe-identifier grant: a grant naming any attested prober id vetoes at every completion slot', () => {
  for (const seq of [5, 50, 10_000]) {
    for (const target of ['mallory@b.test', 'MALLORY@B.TEST', 'mallory_b']) {
      const v = evaluateFlowCanary(toInput(twin, { factLog: grantTo(target, seq) }))
      assert.equal(v.reasonCode, 'intervening_share_grant', `${target} @${seq}`)
    }
  }
  assert.equal(
    evaluateFlowCanary(toInput(twin, { factLog: grantTo('carol@c.test') })).confirmed,
    true,
  )
})

test('probe-identifier grant: the veto tracks the attested set, never a guess', () => {
  const grant = grantTo('mallory@b.test')
  // Without the attestation the email is an unrelated grantee (no wordlist/shape heuristic).
  const unattested = evaluateFlowCanary({
    ...toInput(twin, { factLog: grant }),
    probeIdentifiers: [],
  })
  assert.equal(unattested.confirmed, true)
  // Blank and non-string attested ids never match an unresolved-looking or blank target.
  const blanks = ['', '   ', 7 as unknown as string]
  const v = evaluateFlowCanary(toInput(twin, { factLog: grantTo(' '), probeIdentifiers: blanks }))
  assert.equal(v.reasonCode, 'intervening_share_grant', 'a blank target is unresolved and vetoes')
  assert.equal(
    evaluateFlowCanary(
      toInput(twin, { factLog: grantTo('carol@c.test'), probeIdentifiers: blanks }),
    ).confirmed,
    true,
  )
})

test('probe-identifier grant: a seed grant resolving to an attested prober id vetoes', () => {
  const facts = toInput(twin)
    .factLog.filter(f => f.exchangeId !== 'grant')
    .map(f => (f.exchangeId === 'seed' ? { ...f, shareGrant: { target: 'Mallory@b.test' } } : f))
  const v = evaluateFlowCanary(toInput(twin, { factLog: facts }))
  assert.equal(v.reasonCode, 'intervening_share_grant')
  assert.equal(v.witnessExchangeId, 'seed')
  const third = facts.map(f =>
    f.exchangeId === 'seed' ? { ...f, shareGrant: { target: 'carol@c.test' } } : f,
  )
  assert.equal(evaluateFlowCanary(toInput(twin, { factLog: third })).confirmed, true)
})
