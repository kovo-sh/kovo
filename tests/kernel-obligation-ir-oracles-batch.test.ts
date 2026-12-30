// @kernel
/**
 * Independent R3-05 review pins for C78-W3C (obligation-IR migration of `blind-exec-sentinel`, `header-contract`,
 * `identity-binding`, `oob-custody`, `timing-dose`). Exercises the newly migrated obligation-IR / host-order
 * predicates across all five oracles:
 *   1. `identity-binding` (`quiet(ctl, r, x)`): open-side control straddle, unstamped intruder in a stamped graph,
 *      malformed equal-stamp intruder (`sentOrder === doneOrder`), and confirming clean twin (backed by
 *      `tests/parity/corpus/r305-c78-w3c-neon-obligation-window-fp.json`).
 *   2. `oob-custody` (`inClosedWindow` over `legacyClockBefore`): exact-boundary inclusive control-overlap veto at
 *      `receivedAtMs === ctrl.startedAtMs` and `receivedAtMs === ctrl.observedUntilMs`, vs clean twin 1ms outside
 *      (P2-2B-5: settled on the causal `oob_custody` kernel over the control-first twin).
 *   3. `header-contract` (`hostRecords.sameSeq` + `roundExtras.before`): mismatched-seq transcript duplicate reusing
 *      the variant id is not swallowed as the arm; straddling retry fails `orderOf`.
 *   4. `timing-dose` (`hostBefore`): duplicate, negative, and non-safe-integer trial `seq` values fail closed.
 *   5. `blind_exec` (P2-2B-1: the retired sentinel's `BEFORE` on the causal `adaptBlindExec`): a tied or reversed
 *      control/probe host order fails closed.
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
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { evaluateTimingDose } from '../src/server/kernel/oracles/timing-dose.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { causalCode, causalLedger, causalRound } from './helpers/blind-exec-causal-round.ts'
import {
  assertOobBoundaryPinCausal,
  causalOobVerdict,
  oobBoundaryPinCausalDelta,
  oobBoundaryPinCode,
} from './helpers/oob-boundary-causal-replay.ts'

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
      'src/server/kernel/causal/adapters/non-authz-causal-adapter.ts',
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
  const recorded = twin.input
  const ctrl = recorded.inertControl!
  // The causal kernel credits a control-first twin only (TWIN_FIRST): the recorded probe arm and its callback shift
  // as one block to 100 ms after the inert control ended; the shared listener watch closes at the earliest arm close.
  const shift = ctrl.endedAtMs + 100 - recorded.probe.startedAtMs
  const probe = {
    ...recorded.probe,
    // Host-attested member custody: the carrier-writer gate admits only an attested unprivileged writer.
    carrierWriterPrivilege: 'member' as const,
    startedAtMs: recorded.probe.startedAtMs + shift,
    endedAtMs: recorded.probe.endedAtMs + shift,
    observedUntilMs: recorded.probe.observedUntilMs + shift,
    oobHits: recorded.probe.oobHits.map(h => ({ ...h, receivedAtMs: h.receivedAtMs + shift })),
  }
  const controlFirst: OobCustodyInput = { ...recorded, probe }
  const watchUntilMs = Math.min(probe.observedUntilMs, ctrl.observedUntilMs)

  const makeImdsInput = (receiptAtMs: number, base = controlFirst): OobCustodyInput => {
    const cloned = structuredClone(base)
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

  // kfix-mk-oob-imds-settle: a control done before the probe was sent claims its pre-probe gap extended by the probe's
  // HTTP(S) callback latency from its own send, never the round-end drain (`watchUntilMs`).
  const httpAt = probe.oobHits[0]!.receivedAtMs
  const controlCloseMs = Math.max(
    ctrl.endedAtMs,
    Math.min(watchUntilMs, probe.startedAtMs - 1),
    Math.min(watchUntilMs, ctrl.startedAtMs + (httpAt - probe.startedAtMs)),
  )

  it('rejects IMDS receipt landing on exact control-watch start or end boundary (inclusive inClosedWindow)', () => {
    assert.ok(ctrl.endedAtMs < probe.startedAtMs && controlCloseMs > probe.startedAtMs)
    const atStart = causalOobVerdict(makeImdsInput(ctrl.startedAtMs))
    assert.deepEqual(atStart, { confirmed: false, reasonCode: 'oob_imds_control_overlap' })

    const atEnd = causalOobVerdict(makeImdsInput(controlCloseMs))
    assert.deepEqual(atEnd, { confirmed: false, reasonCode: 'oob_imds_control_overlap' })
    // P2-2B-Pre-5t: both control-watch ties also reject on the causal oob_custody kernel (0 FP).
    for (const atMs of [ctrl.startedAtMs, controlCloseMs]) {
      const id = `c78-imds-control-watch-tie-${atMs}`
      assertOobBoundaryPinCausal({ id, input: makeImdsInput(atMs), expected: { confirmed: false } })
    }
    // One ms before the start tie the receipt is no control overlap (it then misses the probe window instead); one ms
    // past the latency-matched end tie it is the probe's alone.
    assert.equal(
      causalOobVerdict(makeImdsInput(ctrl.startedAtMs - 1)).reasonCode,
      'oob_imds_unattested',
    )
    assert.deepEqual(causalOobVerdict(makeImdsInput(controlCloseMs + 1)), {
      confirmed: true,
      reasonCode: 'confirmed',
    })
    // The round-end drain is past the probe window, never a control-watch tie.
    assert.equal(causalOobVerdict(makeImdsInput(watchUntilMs)).reasonCode, 'oob_imds_unattested')
  })

  it('settles the IMDS clean twin with exactly its causal delta (no receipt outside a control-first watch)', () => {
    assert.ok(recorded.probe.startedAtMs < ctrl.startedAtMs, 'fixture probe precedes control watch')
    const asRecorded = makeImdsInput(recorded.probe.startedAtMs + 100, recorded)
    const delta = 'causal_boundary_uncontrolled:control_twin_unordered'
    assert.equal(oobBoundaryPinCausalDelta(asRecorded), delta)
    assert.equal(oobBoundaryPinCode(asRecorded), delta)
    // Control-first, the control watch spans its latency-matched extension past the probe send: a receipt there is
    // never the probe's alone.
    assert.deepEqual(causalOobVerdict(makeImdsInput(probe.startedAtMs + 100)), {
      confirmed: false,
      reasonCode: 'oob_imds_control_overlap',
    })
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

describe('C78-W3C R3-05 independent review: timing-dose & blind_exec Before (@kernel)', () => {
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

  it('blind_exec rejects a tied or reversed control/probe host order via BEFORE (causal adaptBlindExec)', () => {
    const at = (sent: number) =>
      causalCode(
        causalRound({
          ledger: causalLedger({ control: { sentOrder: sent, doneOrder: sent + 10 } }),
        }),
      )
    // Clean twin confirms (control 100-110 strictly before the probe 200-210).
    assert.equal(at(100), 'confirmed')
    // Equal host span (concurrent) fails closed.
    assert.equal(at(200), 'causal_boundary_uncontrolled:control_after_probe')
    // Reversed order fails closed.
    assert.equal(at(300), 'causal_boundary_uncontrolled:control_after_probe')
  })
})
