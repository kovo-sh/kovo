// @kernel
/**
 * Independent R3-05 review pins for C78-W3C (obligation-IR migration of `blind-exec-sentinel`, `header-contract`,
 * `identity-binding`, `oob-custody`, `timing-dose`). Exercises the newly migrated obligation-IR / host-order
 * predicates across all five oracles:
 *   1. `identity-binding` (`quiet(ctl, r, x)`): open-side control straddle, unstamped intruder in a stamped graph,
 *      malformed equal-stamp intruder (`sentOrder === doneOrder`), and confirming clean twin (backed by
 *      `tests/parity/corpus/r305-c78-w3c-neon-obligation-window-fp.json`).
 *   2. `oob-custody` (`inClosedWindow` over `legacyClockBefore`): exact-boundary inclusive control-overlap veto at
 *      `receivedAtMs === ctrl.startedAtMs` and `receivedAtMs === ctrl.observedUntilMs`, vs clean twin 1ms outside.
 *   3. `header-contract` (`hostRecords.sameSeq` + `roundExtras.before`): mismatched-seq transcript duplicate reusing
 *      the variant id is not swallowed as the arm; straddling retry fails `orderOf`.
 *   4. `timing-dose` (`hostBefore`): duplicate, negative, and non-safe-integer trial `seq` values fail closed.
 *   5. `blind-exec-sentinel` (`BEFORE`): equal or reversed `seq` across the timeline fails closed.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildEvidenceFactGraph,
  evaluateHeaderContract,
  evaluateIdentityBindingOracle,
  type IdentityBindingClaim,
  type MintedCanaryInput,
  type RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import {
  assessBlindExecSentinel,
  type BlindExecInput,
} from '../src/server/kernel/oracles/blind-exec-sentinel.ts'
import {
  evaluateOobCustody,
  type OobCustodyInput,
} from '../src/server/kernel/oracles/oob-custody.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { evaluateTimingDose } from '../src/server/kernel/oracles/timing-dose.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c78-w3c-neon-obligation-window-fp'
const readJson = (rel: string): unknown => JSON.parse(readFileSync(join(ROOT, rel), 'utf8'))

interface IdentityBindingCorpusCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
  readonly claim: IdentityBindingClaim
  readonly mintedCanaries: MintedCanaryInput[]
  readonly exchanges: RawFactExchangeInput[]
}

describe('C78-W3C R3-05 independent review: identity-binding quiet window (@kernel)', () => {
  const doc = readJson(`tests/parity/corpus/${CASE_ID}.json`) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly identityBinding: { readonly cases: readonly IdentityBindingCorpusCase[] }
  }
  const pin = readJson(`tests/parity/pin-signatures/${CASE_ID}.json`) as {
    readonly id: string
    readonly signature: string
  }

  it('corpus pin metadata covers all five migrated oracles and carries rejecting + confirming twins', () => {
    assert.equal(doc.id, CASE_ID)
    assert.equal(pin.id, CASE_ID)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.deepEqual([...doc.covers.files].sort(), [
      'src/server/kernel/oracles/blind-exec-sentinel.ts',
      'src/server/kernel/oracles/header-contract.ts',
      'src/server/kernel/oracles/identity-binding.ts',
      'src/server/kernel/oracles/oob-custody.ts',
      'src/server/kernel/oracles/timing-dose.ts',
    ])
    assert.ok(doc.identityBinding.cases.filter(c => !c.expected.confirmed).length >= 3)
    assert.ok(doc.identityBinding.cases.some(c => c.expected.confirmed))
  })

  for (const c of doc.identityBinding.cases) {
    it(`${c.expected.confirmed ? 'TP' : 'FP'} ${c.id}`, () => {
      const graph = buildEvidenceFactGraph({
        exchanges: c.exchanges,
        mintedCanaries: c.mintedCanaries,
      })
      const res = evaluateIdentityBindingOracle({ graph, claim: c.claim })
      assert.equal(res.confirmed, c.expected.confirmed, `${c.id}: ${res.rejectedBy} ${res.reason}`)
      if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
    })
  }
})

describe('C78-W3C R3-05 independent review: identity-binding open-ended control veto (@kernel)', () => {
  const id = 'r305-c78-w3c-identity-binding-foreign-straddles-control-fp'
  const doc = readJson(`tests/parity/corpus/${id}.json`) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly identityBinding: { readonly cases: readonly IdentityBindingCorpusCase[] }
  }
  const pin = readJson(`tests/parity/pin-signatures/${id}.json`) as { readonly id: string }

  it('is a signed rejecting FP case with a confirming clean twin', () => {
    assert.equal(pin.id, id)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.identityBinding.cases.some(c => c.expected.confirmed))
  })

  for (const c of doc.identityBinding.cases) {
    it(`${c.expected.confirmed ? 'TP' : 'FP'} ${c.id}`, () => {
      const graph = buildEvidenceFactGraph({
        exchanges: c.exchanges,
        mintedCanaries: c.mintedCanaries,
      })
      const res = evaluateIdentityBindingOracle({ graph, claim: c.claim })
      assert.equal(res.confirmed, c.expected.confirmed, `${c.id}: ${res.rejectedBy} ${res.reason}`)
      if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
    })
  }
})

describe('C78-W3C R3-05 independent review: oob-custody closed-window boundary ties (@kernel)', () => {
  const baseDoc = readJson('tests/parity/corpus/r305-c60-oob-custody-window-fp.json') as {
    readonly oobBoundaryPins: ReadonlyArray<{
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly input: OobCustodyInput
    }>
  }
  const twin = baseDoc.oobBoundaryPins.find(p => p.id === 'c60oob-tp-responsetext-afterread')
  assert.ok(twin, 'base OOB TP twin must exist')

  const makeImdsInput = (receiptAtMs: number): OobCustodyInput => {
    const cloned = structuredClone(twin.input)
    const digest = createHash('sha256').update('a'.repeat(32), 'utf8').digest('hex')
    return {
      ...cloned,
      boundary: {
        probeRequestText: cloned.boundary!.probeRequestText,
        probeResponseBody: cloned.boundary!.probeResponseBody,
        controlRequestText: cloned.boundary!.controlRequestText,
        controlResponseBody: cloned.boundary!.controlResponseBody,
        imdsReceipts: [
          {
            token: 'kovo-imds-sentinel-token-0001',
            tokenRunId: cloned.runId,
            receiptKind: 'imds_hit',
            protocol: 'http',
            receivedAtMs: receiptAtMs,
            servedSecretSha256: digest,
          },
        ],
      },
    }
  }

  it('rejects IMDS receipt landing on exact control-watch start or end boundary (inclusive inClosedWindow)', () => {
    const ctrl = twin.input.inertControl!
    const atStart = evaluateOobCustody(makeImdsInput(ctrl.startedAtMs))
    assert.equal(atStart.confirmed, false)
    assert.equal(atStart.reasonCode, 'oob_imds_control_overlap')

    const atEnd = evaluateOobCustody(makeImdsInput(ctrl.observedUntilMs))
    assert.equal(atEnd.confirmed, false)
    assert.equal(atEnd.reasonCode, 'oob_imds_control_overlap')
  })

  it('confirms clean twin when IMDS receipt lands inside probe window and outside control watch', () => {
    const probe = twin.input.probe
    const ctrl = twin.input.inertControl!
    assert.ok(probe.startedAtMs < ctrl.startedAtMs, 'fixture probe precedes control watch')
    const out = evaluateOobCustody(makeImdsInput(probe.startedAtMs + 100))
    assert.equal(out.confirmed, true, out.reason)
    assert.equal(out.boundaryTier, 'internal_imds_boundary')
  })
})

describe('C78-W3C R3-05 independent review: header-contract obligation order & sameSeq (@kernel)', () => {
  const ORIGIN = 'https://app.target.test'
  const CANARY = 'https://kovo-redirect-8a4c2e1f9b7d0365.invalid'
  const xch = (
    id: string,
    seq: number,
    path: string,
    extra: Partial<WitnessedWireExchange> = {},
  ): WitnessedWireExchange =>
    sealWitnessedWireExchange({
      hostWitness: createHostVerifiedExchangeWitness(id),
      seq,
      origin: ORIGIN,
      method: 'GET',
      path,
      status: 302,
      principal: 'anonymous',
      credentialFingerprint: '',
      ...extra,
    })

  it('rejects a transcript entry reusing the variant id with a different seq (sameSeq not_before/concurrent)', () => {
    const v = xch('hc-v', 2, `/go?next=${encodeURIComponent(`${CANARY}/x`)}`, {
      responseHeaders: { location: `${CANARY}/x` },
      sentOrder: 3,
      doneOrder: 4,
    })
    const c = xch('hc-c', 3, '/go?next=%2Fhome', {
      responseHeaders: { location: '/home' },
      sentOrder: 5,
      doneOrder: 6,
    })
    const dupDiffSeq = xch('hc-v', 1, `/go?next=${encodeURIComponent(`${CANARY}/x`)}`, {
      responseHeaders: { location: `${CANARY}/x` },
      sentOrder: 1,
      doneOrder: 2,
    })
    const out = evaluateHeaderContract({
      mode: 'open_redirect',
      canaryOrigin: CANARY,
      variantProbe: v,
      benignControl: c,
      transcript: [dupDiffSeq, v, c],
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'redirect_round_exchange_outside_arms')
  })

  it('rejects a turned-away retry whose host span straddles the variant (orderOf)', () => {
    const retry = xch('hc-r', 1, `/go?next=${encodeURIComponent(`${CANARY}/x`)}`, {
      status: 429,
      responseHeaders: { 'retry-after': '1' },
      sentOrder: 1,
      doneOrder: 4,
    })
    const v = xch('hc-v', 2, `/go?next=${encodeURIComponent(`${CANARY}/x`)}`, {
      responseHeaders: { location: `${CANARY}/x` },
      sentOrder: 3,
      doneOrder: 5,
    })
    const c = xch('hc-c', 3, '/go?next=%2Fhome', {
      responseHeaders: { location: '/home' },
      sentOrder: 6,
      doneOrder: 7,
    })
    const out = evaluateHeaderContract({
      mode: 'open_redirect',
      canaryOrigin: CANARY,
      variantProbe: v,
      benignControl: c,
      transcript: [retry, v, c],
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'redirect_round_exchange_outside_arms')
  })
})

describe('C78-W3C R3-05 independent review: timing-dose & blind-exec-sentinel Before (@kernel)', () => {
  it('timing-dose rejects duplicate, negative, and non-integer seq via hostBefore', () => {
    const seqs = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]
    const doses = [0, 1, 2, 0, 2, 1, 1, 0, 2, 2, 1, 0, 0, 2, 1, 1, 2, 0]
    const makeTrials = (override: (i: number) => number) =>
      seqs.map((s, i) => ({
        seq: override(i) ?? s,
        doseSeconds: doses[i]!,
        latencyMs: 50 + doses[i]! * 1000,
        carrierArgs: [`1' OR pg_sleep(${doses[i]!})--`],
        ...{ completed: true, status: 200, trialDeadlineMs: 60_000 },
      }))

    const dup = evaluateTimingDose({
      mechanism: 'pg_sleep',
      baselineCarrier: '1',
      trials: makeTrials(i => (i === 5 ? 4 : i)),
    })
    assert.equal(dup.confirmed, false)
    assert.equal(dup.reasonCode, 'timing_dose_malformed_input')

    const neg = evaluateTimingDose({
      mechanism: 'pg_sleep',
      baselineCarrier: '1',
      trials: makeTrials(i => (i === 0 ? -1 : i)),
    })
    assert.equal(neg.confirmed, false)
    assert.equal(neg.reasonCode, 'timing_dose_malformed_input')

    const frac = evaluateTimingDose({
      mechanism: 'pg_sleep',
      baselineCarrier: '1',
      trials: makeTrials(i => (i === 3 ? 3.5 : i)),
    })
    assert.equal(frac.confirmed, false)
    assert.equal(frac.reasonCode, 'timing_dose_malformed_input')
  })

  it('blind-exec-sentinel rejects equal or reversed seq across the timeline via BEFORE', () => {
    const sha = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex')
    const A = ['1473920117', '1902837465'] as const
    const B = ['1286540093', '2034718829'] as const
    const prod = (o: readonly [string, string]) => (BigInt(o[0]) * BigInt(o[1])).toString()
    const ex = (exchangeId: string, seq: number, tpl: string) => ({
      exchangeId,
      seq,
      origin: 'http://blind-exec.unit.test',
      method: 'POST',
      pathAndQuery: '/api/reports/preview',
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ template: tpl, out: 'kovo-drop.txt' }),
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"queued":true}',
    })
    const build = (afterCtlSeq: number, probeASeq: number): BlindExecInput => ({
      mount: { kind: 'writable' },
      envSecret: { kind: 'none' },
      before: { seq: 1, entries: [] },
      control: {
        literal: 'kovo-inert-58213',
        exchange: ex('ctl', 2, 'kovo-inert-58213'),
        after: { seq: afterCtlSeq, entries: [] },
      },
      pairs: [
        {
          operands: A,
          expr: `{{${A[0]}*${A[1]}}}`,
          probe: ex('probe-a', probeASeq, `{{${A[0]}*${A[1]}}}`),
          afterProbe: {
            seq: 5,
            entries: [{ name: 'kovo-drop.txt', contentSha256: sha(`${prod(A)}\n`) }],
          },
        },
        {
          operands: B,
          expr: `{{${B[0]}*${B[1]}}}`,
          probe: ex('probe-b', 6, `{{${B[0]}*${B[1]}}}`),
          afterProbe: {
            seq: 7,
            entries: [
              { name: 'kovo-drop.txt', contentSha256: sha(`${prod(A)}\n`) },
              { name: 'kovo-drop-2.txt', contentSha256: sha(`${prod(B)}\n`) },
            ],
          },
        },
      ],
    })

    // Clean twin confirms
    assert.equal(assessBlindExecSentinel(build(3, 4)).confirmed, true)
    // Equal seq (concurrent) fails closed
    const eq = assessBlindExecSentinel(build(4, 4))
    assert.equal(eq.confirmed, false)
    assert.equal(eq.reasonCode, 'blind_exec_out_of_order')
    // Reversed seq fails closed
    const rev = assessBlindExecSentinel(build(4, 3))
    assert.equal(rev.confirmed, false)
    assert.equal(rev.reasonCode, 'blind_exec_out_of_order')
  })
})
