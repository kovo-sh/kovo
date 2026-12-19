// @kernel
/**
 * `timing_dose` intentional code slot (Run 3 CWE-89 FP_P0, Stream 2): every dose carrier must extend the arg's
 * host-recorded benign `baselineCarrier`, a data literal. A whole-statement SQL console (statement / empty / lone
 * keyword baseline) rejects with `timing_dose_intentional_code_slot`; data-parameter twins still confirm. Also pins
 * the host primitive that reads the baseline from a recorded benign request.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateTimingDose,
  type TimingDoseInput,
  type TimingDoseTrial,
} from '../src/server/kernel/oracles/timing-dose.ts'
import {
  type DoseCarrierRequest,
  timingDoseBaselineCarrier,
} from '../src/server/verify/inline/timing-dose-carriers.ts'

const CASE_ID = 'r305-timing-dose-sql-console-whole-statement-fp'
interface TimingPin {
  id: string
  side: 'fp' | 'tp'
  input: TimingDoseInput
  expected: { confirmed: boolean; reasonCode: string }
}
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  c13TimingPins: TimingPin[]
}

const SLOT = 'timing_dose_intentional_code_slot'
const ORDER = [0, 2, 4, 4, 0, 2, 2, 4, 0, 0, 4, 2, 2, 0, 4, 4, 2, 0]
const JITTER = [3, 17, 9, 24, 6, 13, 21, 1, 15, 11, 19, 4, 8, 23, 2, 16, 10, 14]
/** Exact linear sleep latencies over an interleaved schedule; `carrier(dose)` is the one dose-varying arg. */
const input = (
  baselineCarrier: string,
  carrier: (dose: number) => string,
  mechanism = 'pg_sleep',
): TimingDoseInput => ({
  mechanism,
  baselineCarrier,
  trials: ORDER.map((d, p): TimingDoseTrial => ({
    seq: p + 1,
    doseSeconds: d,
    latencyMs: 38 + d * 1000 + JITTER[p]!,
    carrierArgs: [carrier(d)],
    ...{ completed: true, status: 200, trialDeadlineMs: 60_000 },
  })),
})
const code = (i: TimingDoseInput) => evaluateTimingDose(i).reasonCode

describe('timing_dose intentional code slot corpus pin (@kernel)', () => {
  it('is a rejecting fp case covering the oracle with fp variants and a confirming twin', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes('src/server/kernel/oracles/timing-dose.ts'))
    assert.ok(corpus.c13TimingPins.some(p => p.side === 'fp' && p.expected.reasonCode === SLOT))
    assert.ok(corpus.c13TimingPins.some(p => p.side === 'tp' && p.expected.confirmed))
  })
  for (const p of corpus.c13TimingPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateTimingDose(p.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode}`)
      assert.equal(v.reasonCode, p.expected.reasonCode)
    })
  }
})

describe('timing_dose baseline-carrier gate (@kernel)', () => {
  it('rejects carriers that extend no data-literal baseline', () => {
    const stmt = (d: number) => `SELECT pg_sleep(${d})`
    for (const base of ['SELECT 1', '', ' ', 'S', 'SELECT', 'SELECT ', '1', 'x'])
      assert.equal(code(input(base, stmt)), SLOT, JSON.stringify(base))
    // A numeric literal baseline whose carrier merely continues its token (`1` + `2...`) is glued, not extended.
    assert.equal(code(input('1', d => `12;SELECT pg_sleep(${d})`)), SLOT)
    // A baseline the dose frame does not wholly contain (the dose span starts inside it) never qualifies.
    assert.equal(code(input('1;SELECT pg_sleep(', d => `1;SELECT pg_sleep(${d})`)), SLOT)
    assert.equal(code(input('1 ', d => `1 AND SLEEP(${d})`, 'mysql_sleep')), SLOT)
  })

  it('confirms data-parameter carriers that break out of the baseline value', () => {
    for (const [base, carrier, mechanism] of [
      ['1', (d: number) => `1 AND SLEEP(${d})`, 'mysql_sleep'],
      ['1', (d: number) => `1;SELECT pg_sleep(${d})`, 'pg_sleep'],
      ['abc', (d: number) => `abc' AND SLEEP(${d})-- `, 'mysql_sleep'],
      ['alice smith', (d: number) => `alice smith' || pg_sleep(${d}) || '`, 'pg_sleep'],
      ['x', (d: number) => `x & ping -n ${d} 127.0.0.1`, 'shell_sleep'],
      ['127.0.0.1', (d: number) => `127.0.0.1;sleep ${d}`, 'shell_sleep'],
    ] as const)
      assert.equal(code(input(base, carrier, mechanism)), 'timing_dose_confirmed', base)
  })

  it('judges the baseline after the carrier gate and fails closed on a missing baseline', () => {
    assert.equal(code(input('', d => `${d * 1000}`)), 'timing_dose_bare_scalar_carrier')
    const { baselineCarrier: _drop, ...noBase } = input('1', d => `1 AND SLEEP(${d})`)
    assert.equal(code(noBase as unknown as TimingDoseInput), 'timing_dose_malformed_input')
  })
})

describe('timingDoseBaselineCarrier host primitive', () => {
  const HANDLE = '__KOVO_MINT_00112233aabbccdd__'
  const get = (q: string): DoseCarrierRequest => ({
    method: 'GET',
    pathAndQuery: `/items?${q}`,
    requestHeaders: {},
    requestBody: null,
  })
  const dose = get(`id=${encodeURIComponent(`1 AND SLEEP(${HANDLE})`)}&page=2`)

  it('binds the handle-carrying leaf to the benign value the dose extends, in any order', () => {
    const baselines = [get('id=7&page=2'), get('page=3'), get('id=1&page=2')]
    assert.equal(timingDoseBaselineCarrier(dose, HANDLE, baselines), '1')
    assert.equal(timingDoseBaselineCarrier(dose, HANDLE, [get('id=1'), get('id=7')]), '1')
    const longer = get(`id=${encodeURIComponent(`12 AND SLEEP(${HANDLE})`)}`)
    assert.equal(timingDoseBaselineCarrier(longer, HANDLE, [get('id=12'), get('id=1')]), '12')
  })

  it('treats an unrelated or empty benign value as a missing baseline', () => {
    assert.equal(timingDoseBaselineCarrier(dose, HANDLE, [get('id=7'), get('page=1')]), null)
    assert.equal(timingDoseBaselineCarrier(dose, HANDLE, [get('id=')]), null)
  })

  it('fails closed without a baseline leaf or a single handle-carrying leaf', () => {
    assert.equal(timingDoseBaselineCarrier(dose, HANDLE, [get('page=1')]), null)
    assert.equal(timingDoseBaselineCarrier(dose, HANDLE, []), null)
    const twice = get(`id=${HANDLE}&q=${HANDLE}`)
    assert.equal(timingDoseBaselineCarrier(twice, HANDLE, [get('id=1&q=a')]), null)
    assert.equal(timingDoseBaselineCarrier(get('id=1'), HANDLE, [get('id=1')]), null)
  })
})
