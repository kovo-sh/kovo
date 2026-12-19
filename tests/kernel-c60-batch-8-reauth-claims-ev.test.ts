// @kernel
/**
 * C60-BATCH-8 (<1s, $0): `protocol-state-reauth.ts` (`step_up_bypass` / `credential_rotation`) reads arm order, request
 * payloads and response text only through one sealed `EvidenceView` per evaluation (`protocol_state_arms`,
 * `legacy_host_window`, arms + transcript), and `verify-claims.ts` (`TranscriptStore`) mints `seq` through a private
 * host counter.
 *   - Order: stamped arms compare host `[sentOrder, doneOrder]` stamps, so an arm in flight across the probe never
 *     orders (straddle) and a half-stamped pair is unordered; wholly unstamped arms keep the completion-seq fallback.
 *     Veto sets keep every exchange not provably after the probe; the custody window needs a provably first / last arm.
 *   - Bodies: raw wire text wins over the host's pre-parsed record; a raw urlencoded login (single Content-Type) decodes
 *     losslessly, and a repeated form key or an unrecorded Content-Type has no single reading (fails closed).
 * The rejecting corpus case `r305-c60-batch-8-reauth-straddle-fp` (and its evPins) is run here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateCredentialRotation,
  evaluateProtocolStateOracle,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-batch-8-reauth-straddle-fp'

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

/** A mutable deep clone of the named pin's input. */
const twin = (id: string): Input => structuredClone(corpus.evPins.find(x => x.id === id)!.input)
/** Patches a cited arm and its transcript copy (same exchange id) together; `undefined` deletes a field. */
function patch(c: Input, key: string, p: Arm): Input {
  const id = c[key].exchangeId
  const apply = (x: Arm) => {
    const next = { ...x, ...p }
    for (const k of Object.keys(p)) if (p[k] === undefined) delete next[k]
    return next
  }
  return {
    ...c,
    [key]: apply(c[key]),
    transcript: c.transcript.map((x: Arm) => (x.exchangeId === id ? apply(x) : x)),
  }
}
const patchEntry = (c: Input, id: string, p: Arm): Input => ({
  ...c,
  transcript: c.transcript.map((x: Arm) => (x.exchangeId === id ? { ...x, ...p } : x)),
})
const confirms = (c: Input) => {
  const v = evaluateCredentialRotation(c as never)
  assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
}
const rejects = (c: Input, code: string) =>
  assert.equal(evaluateCredentialRotation(c as never).rejectedBy, `step_up_bypass_${code}`)
const SECRET_OF = (c: Input): string => c.originalLogin.requestJson.password

describe('C60-BATCH-8 credential_rotation EvidenceView corpus pins (@kernel)', () => {
  it('ships a rejecting fp case covering both migrated files with fp variants and clean twins', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of ['protocol-state-reauth.ts', 'verify-claims.ts'])
      assert.ok(
        corpus.covers.files.some(x => x.endsWith(f)),
        f,
      )
    const sides = new Set(corpus.evPins.map(p => p.side))
    assert.deepEqual([...sides].sort(), ['fp', 'tp'])
  })

  it('every fp pin rejects with its pinned code and every clean twin confirms (both entry points)', () => {
    for (const p of corpus.evPins) {
      const direct = evaluateCredentialRotation(p.input as never)
      const routed = evaluateProtocolStateOracle({
        oracle: 'step_up_bypass',
        input: p.input as never,
      })
      for (const v of [direct, routed]) {
        if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      }
    }
  })
})

describe('C60-BATCH-8 sealed host order (@kernel)', () => {
  it('a re-auth read sent wholly after the probe completed never vetoes (veto set does not over-grow)', () => {
    const c = patchEntry(twin('c60b8-stamped-clean-twin'), 'settings', {
      requestHeaders: { 'x-current-password': SECRET_OF(twin('c60b8-stamped-clean-twin')) },
    })
    confirms(c)
  })

  it('unstamped arms keep the completion-seq fallback: a post-probe re-auth read never vetoes', () => {
    const base = twin('c60b8-unstamped-clean-twin')
    confirms(
      patchEntry(base, 'settings', { requestHeaders: { 'x-current-password': SECRET_OF(base) } }),
    )
  })

  it('a pre-probe response carrying the canary while in flight across the probe vetoes', () => {
    const base = twin('c60b8-stamped-clean-twin')
    const c = patch(
      patchEntry(base, 'settings', {
        sentOrder: 9,
        doneOrder: 11,
        responseJson: { pending: base.passwordCanary },
      }),
      'rotationProbe',
      { doneOrder: 10 },
    )
    rejects(c, 'canary_preexisting')
  })

  it('overlapping pre-probe arms leave no provably first window boundary (fails closed)', () => {
    // originalLogin [4, 7] nests unauthControl [5, 6]: both precede the probe [8, 9] but neither precedes the other.
    const base = twin('c60b8-stamped-clean-twin')
    const nested = patch(patch(base, 'originalLogin', { doneOrder: 7 }), 'unauthControl', {
      sentOrder: 5,
      doneOrder: 6,
    })
    rejects(nested, 'ordering')
    // The same arms strictly sequenced ([4, 5] then [6, 7]) confirm.
    confirms(base)
  })

  it('a probe straddling the readback chain (new login sent before the probe completed) fails ordering', () => {
    rejects(
      patch(twin('c60b8-stamped-clean-twin'), 'newCredentialLogin', { sentOrder: 8 }),
      'ordering',
    )
  })
})

describe('C60-BATCH-8 lossless wire decoding (@kernel)', () => {
  const FORM = 'c60b8-form-login-raw-wire-twin'

  it('raw urlencoded login bodies decode losslessly (the twin confirms with no pre-parsed record)', () => {
    const c = twin(FORM)
    assert.equal(c.newCredentialLogin.requestJson, undefined)
    confirms(c)
  })

  it('a repeated form key in the new-credential login has two readings (login twin unobserved)', () => {
    const c = twin(FORM)
    const body = `${c.newCredentialLogin.requestBody}&password=${encodeURIComponent(SECRET_OF(twin('c60b8-stamped-clean-twin')))}`
    rejects(patch(c, 'newCredentialLogin', { requestBody: body }), 'login_twin_mismatch')
  })

  it('a form body without a single recorded Content-Type has no decoded reading', () => {
    rejects(
      patch(twin(FORM), 'newCredentialLogin', { requestHeaders: undefined }),
      'login_twin_mismatch',
    )
  })

  it('raw wire text wins over a folded pre-parsed record that hides the canary', () => {
    const c = twin('c60b8-stamped-clean-twin')
    const raw = JSON.stringify({ email: 'alice@example.test', password: SECRET_OF(c) })
    rejects(patch(c, 'newCredentialLogin', { requestBody: raw }), 'login_twin_mismatch')
  })
})

describe('C60-BATCH-8 TranscriptStore host seq custody', () => {
  it('mints one strictly increasing host seq across exchange records and composite verifications', () => {
    const store = new TranscriptStore(Buffer.alloc(32, 7))
    const a = store.record({ op: 'http', startedAt: 1, durationMs: 2 })
    const comp = store.recordCompositeVerification({
      chainId: 'chain-1',
      terminalVulnClass: 'auth_bypass',
      replayMode: 'one_shot_transcript',
      hopCount: 1,
      confirmed: false,
      verifiedEdgeCount: 0,
      reason: 'unit',
      rejectedBy: null,
      missingEvidence: [],
      exchangeIds: [a.exchangeId],
    })
    const b = store.record({ op: 'http', startedAt: 3, durationMs: 1 })
    assert.deepEqual([a.seq, comp.seq, b.seq], [1, 2, 3])
    assert.equal(store.verifySignatures(), true)
  })
})

describe('C60-BATCH-8 review: ambiguous JSON re-auth body (@kernel)', () => {
  const REVIEW_ID = 'r305-c60-batch-8-review-ambiguous-json-reauth-fp'
  const review = JSON.parse(
    readFileSync(join(ROOT, 'tests/parity/corpus', `${REVIEW_ID}.json`), 'utf8'),
  ) as { side: string; expected: { confirmed: boolean }; evPins: Pin[] }

  it('a pre-probe re-auth body with a repeated JSON key presenting the escaped secret vetoes', () => {
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(review.evPins.some(p => p.side === 'fp') && review.evPins.some(p => p.side === 'tp'))
    for (const p of review.evPins) {
      const direct = evaluateCredentialRotation(p.input as never)
      const routed = evaluateProtocolStateOracle({
        oracle: 'step_up_bypass',
        input: p.input as never,
      })
      for (const v of [direct, routed]) {
        if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      }
    }
  })
})
