/**
 * `pmr-bc4e1d76a690` (<1s): a `small_domain_transition` whose probe field is the host's `calibrated_submitter` custody
 * (`prove-causal-small-domain-producer.ts`) persists as a `causal_authz` KIS capsule that reads back through the single
 * production reader `readKernelInputSnapshot` unchanged (never `invalid_capsule`) and replays to the same verdict,
 * while a calibrated capsule missing or mistyping any required `CalibratedSubmitterField` member fails closed.
 *
 * The request is the exact sealed confirming round the `r305-gap2ab-signoff-calibrated-bridge-fp` corpus case pins.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { createKernel } from '../src/server/kernel/index.ts'
import {
  captureCausalProofSnapshot,
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  causalKisVerdictOf,
  type KisCausalProofInput,
} from '../src/server/verify/replay/kis-causal-capsule.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { recordedAs } from './helpers/kis-interim-arm-identity.ts'

const CORPUS = new URL(
  './parity/corpus/r305-gap2ab-signoff-calibrated-bridge-fp.json',
  import.meta.url,
)
interface Pin {
  readonly id: string
  readonly request: KisCausalProofInput
}
const pins = (JSON.parse(readFileSync(CORPUS, 'utf8')) as { causalSealerPins: Pin[] })
  .causalSealerPins
const TP = pins.find(p => p.id === 'owner-calibrated-approve-tp')!.request

/**
 * The capsule JSON of one request, as the live KIS tap persists it (self-contained tagged codec); a corrupted request
 * carries the TP's recorded verdict (the corruption is applied to the stored capsule, never re-evaluated).
 */
function capsuleJson(request: KisCausalProofInput): string {
  const result = createKernel().evaluateCausalProof(TP)
  return JSON.stringify(inlineKernelInputSnapshot(captureCausalProofSnapshot(request, result)))
}

type Json = Record<string, unknown>
/** The TP request with its probe field rewritten (a corrupted capsule, built from the real serialized one). */
function withProbeField(edit: (f: Json) => Json): KisCausalProofInput {
  const req = JSON.parse(JSON.stringify(TP)) as Json & { effect: Json & { probeField: Json } }
  req.effect.probeField = edit(req.effect.probeField)
  return req as unknown as KisCausalProofInput
}

describe('calibrated_submitter causal KIS capsule round trip (pmr-bc4e1d76a690)', () => {
  test('a sealed calibrated capsule reads back whole and replays the recorded verdict', () => {
    assert.equal(TP.family, 'small_domain_transition')
    const effect = (TP as Extract<KisCausalProofInput, { family: 'small_domain_transition' }>)
      .effect
    assert.equal(effect.probeField.kind, 'calibrated_submitter')
    const recorded = causalKisVerdictOf(createKernel().evaluateCausalProof(TP))
    assert.equal(recorded.confirmed, true, recorded.reason)

    const read = readKernelInputSnapshot(capsuleJson(TP), KIS_INLINE_ONLY)
    assert.equal(read.ok, true, read.ok ? '' : read.reason)
    if (!read.ok || read.snapshot.oracle !== 'causal_authz') throw new Error('unreachable')
    assert.deepEqual(read.snapshot.causal, recordedAs(TP))
    assert.deepEqual(
      causalKisVerdictOf(createKernel().evaluateCausalProof(read.snapshot.causal)),
      recorded,
    )
  })

  const MALFORMED: readonly (readonly [string, (f: Json) => Json])[] = [
    ['formKey missing', ({ formKey: _, ...f }) => f],
    ['submitterName mistyped', f => ({ ...f, submitterName: 7 })],
    ['submitterValue null', f => ({ ...f, submitterValue: null })],
    ['afterAgain missing', ({ afterAgain: _, ...f }) => f],
    ['calibration missing', ({ calibration: _, ...f }) => f],
    ['calibration an array', f => ({ ...f, calibration: ['c', 'b', 's', 'a'] })],
    [
      'calibration.after missing',
      f => {
        const { after: _, ...calibration } = f.calibration as Json
        return { ...f, calibration }
      },
    ],
    [
      'calibration.submission mistyped',
      f => ({ ...f, calibration: { ...(f.calibration as Json), submission: { id: 'x' } } }),
    ],
    ['unknown probe-field kind', f => ({ ...f, kind: 'calibrated_submitter_v2' })],
  ]
  for (const [name, edit] of MALFORMED)
    test(`a calibrated capsule with ${name} fails closed as invalid_capsule`, () => {
      const read = readKernelInputSnapshot(capsuleJson(withProbeField(edit)), KIS_INLINE_ONLY)
      assert.deepEqual(read, { ok: false, reason: 'invalid_capsule' })
    })
})
