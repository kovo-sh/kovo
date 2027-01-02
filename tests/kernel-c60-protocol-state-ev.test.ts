// @kernel
/**
 * C60-1FILE-PROTOCOL-STATE (<1s, $0): `protocol-state.ts` reads arm order and request / response bodies only through one
 * sealed `EvidenceView` per evaluation (`protocol_state_arms`, `legacy_host_window`).
 *   - Order: stamped arms compare host `[sentOrder, doneOrder]` stamps, so an arm still in flight across a window or
 *     when the probe was sent never orders (straddle); a half-stamped comparison is unordered; wholly unstamped
 *     (offline) arms keep the completion-seq fallback. Veto sets (`prior`, `competingMinter`) only grow.
 *   - Bodies: raw wire text wins over the host's pre-parsed record; a cut body or a repeated JSON / form key is
 *     unobserved (never credits, always vetoes); a urlencoded probe body still credits from raw wire.
 * The rejecting corpus case `r305-c60-protocol-state-ev-straddle-fp` (and its evPins) is run here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-protocol-state-ev-straddle-fp'
const REVIEW_CASE_ID = 'r305-c60-protocol-state-review-csrf-wire-fp'

type Arm = Record<string, any>
type Input = Record<string, any>
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: Input
}
const corpus = JSON.parse(
  readFileSync(join(ROOT, 'tests/parity/corpus', `${CASE_ID}.json`), 'utf8'),
) as { side: string; expected: { confirmed: boolean }; covers: { files: string[] }; evPins: Pin[] }

/** A mutable deep clone of the named clean twin. */
const twin = (id: string): { oracle: string; input: Input } => {
  const p = corpus.evPins.find(x => x.id === id)!
  return { oracle: p.oracle, input: structuredClone(p.input) }
}
const run = (t: { oracle: string; input: Input }) => evaluateProtocolStateOracle(t as never)
const unstamped = (x: Arm): Arm => ({ ...x, sentOrder: null, doneOrder: null })
const CSRF_ARMS = [
  'validCsrfControl',
  'unauthControl',
  'beforeReadback',
  'crossOriginProbe',
  'afterReadback',
]

describe('C60 protocol-state EvidenceView corpus pins (@kernel)', () => {
  it('ships rejecting straddle FP pins with confirming stamped clean twins', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes('src/server/kernel/oracles/protocol-state.ts'))
    const sides = new Set(corpus.evPins.map(p => p.side))
    assert.deepEqual([...sides].sort(), ['fp', 'tp'])
    for (const p of corpus.evPins) {
      const v = run(p)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })

  it('R3-05 review pins: csrf readback / probe bodies need one complete raw-wire reading, controls host placement', () => {
    const review = JSON.parse(
      readFileSync(join(ROOT, 'tests/parity/corpus', `${REVIEW_CASE_ID}.json`), 'utf8'),
    ) as { side: string; expected: { confirmed: boolean }; evPins: Pin[] }
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(review.evPins.some(p => p.side === 'tp') && review.evPins.some(p => p.side === 'fp'))
    for (const p of review.evPins) {
      // These legacy review pins already use form POSTs. Supply the same cookie attestation on both sides.
      const v = run({ oracle: p.oracle, input: { sessionCookieSameSite: 'None', ...p.input } })
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })
})

describe('host order through the sealed view (@kernel)', () => {
  it('wholly unstamped arms keep the completion-seq fallback (offline TPs confirm)', () => {
    const t = twin('csrf-stamped-form-clean-twin')
    for (const k of CSRF_ARMS) t.input[k] = unstamped(t.input[k])
    assert.equal(run(t).confirmed, true, run(t).reason)
    const m = twin('mass-stamped-clean-twin')
    for (const k of ['beforeReadback', 'benignControlWrite', 'cleanTwinReadback', 'probeWrite'])
      m.input[k] = unstamped(m.input[k])
    m.input.afterReadback = unstamped(m.input.afterReadback)
    assert.equal(run(m).confirmed, true, run(m).reason)
  })

  it('a half-stamped comparison is unordered (fail closed)', () => {
    const t = twin('csrf-stamped-form-clean-twin')
    t.input.crossOriginProbe = unstamped(t.input.crossOriginProbe)
    assert.equal(run(t).rejectedBy, 'csrf_bypass_ordering')
    const m = twin('mass-stamped-clean-twin')
    m.input.probeWrite = unstamped(m.input.probeWrite)
    assert.equal(run(m).rejectedBy, 'authority_twin_mass_assign_ordering')
    const s = twin('stepup-rotation-stamped-clean-twin')
    s.input.afterStateReadback = unstamped(s.input.afterStateReadback)
    assert.equal(run(s).rejectedBy, 'step_up_bypass_ordering')
  })

  it('a malformed stamp (sent >= done) never licenses the seq fallback', () => {
    const t = twin('csrf-stamped-form-clean-twin')
    t.input.beforeReadback = { ...t.input.beforeReadback, sentOrder: 7, doneOrder: 7 }
    assert.equal(run(t).rejectedBy, 'csrf_bypass_ordering')
  })

  it('a status-less (unsealable) control never confirms', () => {
    const t = twin('csrf-stamped-form-clean-twin')
    t.input.unauthControl = { ...t.input.unauthControl, status: null }
    assert.equal(run(t).confirmed, false)
  })
})

describe('raw wire bodies win over pre-parsed records (@kernel)', () => {
  const CANARY = twin('csrf-stamped-form-clean-twin').input.canary as string

  it('a probe body repeating a JSON or form key never credits the canary', () => {
    const json = twin('csrf-stamped-form-clean-twin')
    json.input.crossOriginProbe.requestHeaders = {
      ...json.input.crossOriginProbe.requestHeaders,
      'content-type': 'text/plain;charset=UTF-8',
    }
    json.input.crossOriginProbe.requestBody = `{"bio":"${CANARY}","bio":"plain"}`
    // The operation binding already refuses a repeated JSON key; the body read refuses it too.
    assert.equal(run(json).confirmed, false)
    const form = twin('csrf-stamped-form-clean-twin')
    form.input.crossOriginProbe.requestBody = `bio=${CANARY}&bio=plain`
    // The controls replay the probe's own pairs (c60-8c7ee98750), so only the probe body read refuses it.
    form.input.unauthControl.requestBody = 'bio=anon&bio=plain'
    form.input.validCsrfControl.requestBody = 'bio=ctrl&bio=plain'
    // QA-365D135ED: an unobserved probe body is missing evidence (inconclusive), never an observed canary absence.
    assert.equal(run(form).rejectedBy, 'csrf_bypass_probe_canary_unobserved')
  })

  it('a record holding the canary never stands in for a raw body without it', () => {
    const t = twin('csrf-stamped-form-clean-twin')
    t.input.crossOriginProbe.requestBody = 'bio=plain'
    // The unauth control re-sends the probe's raw pairs (no canary slot to differ in), so the body read decides.
    t.input.unauthControl.requestBody = 'bio=plain'
    assert.equal(run(t).rejectedBy, 'csrf_bypass_probe_missing_canary')
    const json = twin('csrf-stamped-form-clean-twin')
    json.input.crossOriginProbe.requestHeaders = {
      ...json.input.crossOriginProbe.requestHeaders,
      'content-type': 'text/plain;charset=UTF-8',
    }
    json.input.crossOriginProbe.requestBody = JSON.stringify({ bio: CANARY })
    // The controls send the probe's JSON encoding (c60-8c7ee98750: mixed encodings never bind).
    for (const [k, bio] of [
      ['unauthControl', 'anon'],
      ['validCsrfControl', 'ctrl'],
    ] as const) {
      json.input[k].requestHeaders = { 'content-type': 'application/json' }
      json.input[k].requestBody = JSON.stringify({ bio })
    }
    assert.equal(run(json).confirmed, true, run(json).reason)
  })

  it('a cut or repeated-key after-readback never shows persisted state', () => {
    const whole = JSON.stringify({ displayName: 'Victim', bio: CANARY })
    const cut = twin('csrf-stamped-form-clean-twin')
    cut.input.afterReadback.responseHeaders = { 'content-length': String(whole.length + 40) }
    cut.input.afterReadback.responseBody = whole
    assert.equal(run(cut).rejectedBy, 'csrf_bypass_readback_failed')
    const dup = twin('csrf-stamped-form-clean-twin')
    dup.input.afterReadback.responseBody = `{"displayName":"Victim","bio":"ctrl","bio":"${CANARY}"}`
    assert.equal(run(dup).rejectedBy, 'csrf_bypass_readback_failed')
  })

  it('a canary already in the before-readback raw text vetoes even when the record hides it', () => {
    const t = twin('csrf-stamped-form-clean-twin')
    t.input.beforeReadback.responseBody = JSON.stringify({ displayName: 'Victim', note: CANARY })
    t.input.beforeReadback.responseJson = { displayName: 'Victim', bio: 'ctrl' }
    assert.equal(run(t).rejectedBy, 'csrf_bypass_canary_preexisting')
  })

  it('a benign control body repeating a key, or lacking the field on the wire, never credits', () => {
    const dup = twin('mass-stamped-clean-twin')
    dup.input.benignControlWrite.requestBody = '{"name":"Mallory B","name":"Mallory"}'
    assert.equal(run(dup).rejectedBy, 'authority_twin_mass_assign_benign_field_unobserved')
    const raw = twin('mass-stamped-clean-twin')
    raw.input.benignControlWrite.requestBody = '{"nickname":"Mallory B"}'
    assert.equal(run(raw).rejectedBy, 'authority_twin_mass_assign_benign_missing_field')
  })

  it('step-up: an unobserved prior response vetoes rotation; a cut probe response never mints', () => {
    const s = twin('stepup-rotation-stamped-clean-twin')
    const digest = s.input.afterStateReadback.responseJson.recovery.digest as string
    const whole = JSON.stringify(s.input.factorlessProbe.responseJson)
    s.input.factorlessProbe.responseHeaders = { 'content-length': String(whole.length + 9) }
    s.input.factorlessProbe.responseBody = whole
    assert.equal(run(s).rejectedBy, 'step_up_bypass_rotation_not_fresh')
    const p = twin('stepup-rotation-stamped-clean-twin')
    p.input.unauthControl.responseBody = `{"error":"unauthenticated","error":"${digest.slice(0, 6)}`
    p.input.unauthControl.responseHeaders = { 'content-length': '999' }
    assert.equal(run(p).rejectedBy, 'step_up_bypass_rotation_not_fresh')
  })
})
