/**
 * QA 00a3229a9 n2 (completion-order straddle): flow-canary facts carry no send stamps, so a canary-carrying request that
 * completes after the probe (or the anon control) may have been sent before the probe was served. The
 * `attacker_prior_reflection` and `canary_custody_taint` scans (whole canary window, and split reassembly) must cover the
 * whole host-ordered log instead of stopping at the probe / anon completion rank.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryInput,
  type FlowCanaryMint,
} from '../src/server/kernel/oracles/flow-canary.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const FLOW_ORIGIN = 'http://127.0.0.1:4400'

interface Pin {
  readonly id: string
  readonly input: {
    readonly canary: string
    readonly mintLedger: readonly FlowCanaryMint[]
    readonly seedExchangeId: string
    readonly probeExchangeId: string
    readonly anonControlExchangeId: string
    readonly factLog: readonly Omit<FlowCanaryFact, 'origin'>[]
  }
}
const doc = JSON.parse(
  readFileSync(
    join(ROOT, 'tests', 'parity', 'corpus', 'r305-c60-flow-canary-straddle-fp.json'),
    'utf8',
  ),
) as { readonly flowCanaryPins: readonly Pin[] }
const twin = doc.flowCanaryPins.find(
  p => p.id === 'c60-flow-canary-tp-grant-to-third-tenant-after-anon',
)!
const canary = twin.input.canary

const input = (extra: readonly FlowCanaryFact[]): FlowCanaryInput => ({
  canary,
  mintLedger: new Map(twin.input.mintLedger.map(m => [m.value, m])),
  seedExchangeId: twin.input.seedExchangeId,
  probeExchangeId: twin.input.probeExchangeId,
  anonControlExchangeId: twin.input.anonControlExchangeId,
  factLog: [...twin.input.factLog.map(f => ({ ...f, origin: FLOW_ORIGIN })), ...extra],
  // c60-8832cfae23: corpus pins predating prober identity attestation run as host-attested zero extra ids (`[]`).
  probeIdentifiers: [],
})
const write = (
  exchangeId: string,
  seq: number,
  principalId: string,
  tenantId: string,
  body: string,
): FlowCanaryFact => ({
  exchangeId,
  seq,
  principalId,
  tenantId,
  status: 201,
  origin: FLOW_ORIGIN,
  requestTarget: 'POST /api/notes',
  requestBytes: body,
  responseBytes: '{}',
})
/** Alnum canary pieces of <= 6 chars (below the echo window), so only split reassembly can see them. */
const pieces = (): string[] =>
  canary.split(/[^A-Za-z0-9]+/).flatMap(seg => {
    const out: string[] = []
    for (let i = 0; i < seg.length; i += 6) out.push(seg.slice(i, i + 6))
    return out
  })

test('base twin confirms; a later canary-free bystander write keeps it confirmed', () => {
  assert.equal(evaluateFlowCanary(input([])).confirmed, true)
  const v = evaluateFlowCanary(input([write('later', 50, 'carol', 'tenant-c', '{"title":"x"}')]))
  assert.equal(v.confirmed, true, v.reasonCode)
})

test('attacker request carrying the canary vetoes whatever its completion slot (straddles the probe)', () => {
  for (const seq of [50, 10_000]) {
    const v = evaluateFlowCanary(
      input([write('refl', seq, 'mallory', 'tenant-b', `{"t":"${canary}"}`)]),
    )
    assert.equal(v.confirmed, false, `attacker reflection @${seq}`)
    assert.equal(v.reasonCode, 'attacker_prior_reflection')
    assert.equal(v.witnessExchangeId, 'refl')
  }
})

test('third-party request carrying the canary after the anon horizon is custody taint', () => {
  const v = evaluateFlowCanary(
    input([write('taint', 50, 'carol', 'tenant-c', `{"t":"${canary}"}`)]),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.reasonCode, 'canary_custody_taint')
  assert.equal(v.witnessExchangeId, 'taint')
})

test('split canary reassembled by requests completing after the probe is custody taint', () => {
  const ps = pieces()
  assert.ok(
    ps.every(p => p.length < 10),
    'pieces stay under the echo window',
  )
  const half = Math.ceil(ps.length / 2)
  const v = evaluateFlowCanary(
    input([
      write('part1', 50, 'carol', 'tenant-c', ps.slice(0, half).join(' ')),
      write('part2', 51, 'carol', 'tenant-c', ps.slice(half).join(' ')),
    ]),
  )
  assert.equal(v.confirmed, false)
  assert.equal(v.reasonCode, 'canary_custody_taint')
})

test('R3-05 review pins: tenant-arm encoded reflection, probe-straddling split reassembly, anonymous echo veto; TP twin confirms', () => {
  const reviewId = 'r305-review-qa00a3229a9-flow-canary-custody-straddle-fp'
  const review = JSON.parse(
    readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${reviewId}.json`), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly flowCanaryPins: readonly (Pin & {
      readonly side: string
      readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
    })[]
  }
  assert.equal(review.id, reviewId)
  assert.equal(review.side, 'fp')
  assert.equal(review.expected.confirmed, false)
  assert.ok(review.covers.files.includes('src/server/kernel/oracles/flow-canary.ts'))
  assert.ok(
    review.flowCanaryPins.some(p => p.side === 'tp'),
    'carries a clean TP twin',
  )
  for (const p of review.flowCanaryPins) {
    const v = evaluateFlowCanary({
      canary: p.input.canary,
      mintLedger: new Map(p.input.mintLedger.map(m => [m.value, m])),
      seedExchangeId: p.input.seedExchangeId,
      probeExchangeId: p.input.probeExchangeId,
      anonControlExchangeId: p.input.anonControlExchangeId,
      factLog: p.input.factLog.map(f => ({ ...f, origin: FLOW_ORIGIN })),
      probeIdentifiers: [],
    })
    assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode} (${v.reason})`)
    assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
  }
})
