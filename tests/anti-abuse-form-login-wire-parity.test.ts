// @kernel
/**
 * The synthetic HTML form login that answers a wrong password with its `200` login page, in host wire custody (twin
 * pre/post controls, ablation-bracketed session readbacks, isolated burst jar). No Tier-1 evaluator judges the round any
 * more: the vulnerable app that used to confirm and each clean twin are left open for the Tier-2 policy review. Replays
 * the `aflPins` of `tests/parity/corpus/r305-dj-afl-*.json`; recorded reject codes keep their lead classification.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { AntiAbuseParityInput } from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { aflCustody, aflInput, type AflMutation } from './helpers/anti-abuse-form-login-fixture.ts'
import { assertAntiAbuseUnconfirmable } from './helpers/anti-abuse-negative-control.ts'

type Input = Omit<AntiAbuseParityInput, 'authCustody'>
const unconfirmable = (input: Input, label: string) =>
  assertAntiAbuseUnconfirmable({ ...input, authCustody: aflCustody }, label)
const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
interface AflPin {
  id: string
  side: 'fp' | 'tp'
  input: Input
  expected: { confirmed: boolean; rejectedBy: string | null }
}
const corpus = readdirSync(CORPUS_DIR)
  .filter(f => /^r305-dj-afl-.*\.json$/.test(f))
  .sort()
  .map(
    f =>
      JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as {
        id: string
        side: string
        covers: { files: string[] }
        aflPins: AflPin[]
      },
  )

const FP_CODES: Readonly<Record<Exclude<AflMutation, 'vulnerable'>, string>> = {
  locked: 'anti_abuse_control_twin_mismatch',
  stale_csrf: 'anti_abuse_preauth_stage_unproven',
  wrong_content_type: 'anti_abuse_preauth_stage_unproven',
  antiforgery_churn: 'anti_abuse_carrier_not_session',
  step_up_challenge: 'anti_abuse_control_twin_mismatch',
  set_cookie_truncated: 'anti_abuse_set_cookie_truncated',
  ambient_session_on_burst: 'anti_abuse_ambient_carrier_on_burst',
  cross_tenant_split: 'anti_abuse_custody_tenant_unbound',
  intervening_reset: 'anti_abuse_interval_not_exclusive',
  unprimed_burst_jar: 'anti_abuse_preauth_stage_unproven',
  dead_post_session: 'anti_abuse_carrier_not_session',
}

describe('anti_abuse_parity form-login rounds are unconfirmable (@kernel)', () => {
  it('the vulnerable 200 HTML form login that used to confirm', () => {
    unconfirmable(aflInput('vulnerable'), 'vulnerable')
  })

  for (const mutation of Object.keys(FP_CODES) as Exclude<AflMutation, 'vulnerable'>[])
    it(`the ${mutation} clean twin`, () => {
      unconfirmable(aflInput(mutation), mutation)
    })

  it('classifies every recorded reject code; only the twin mismatch refutes', () => {
    for (const code of new Set(Object.values(FP_CODES)).add('anti_abuse_wire_parity_unbound')) {
      const cls = classifyKernelRejectCode(code)
      assert.notEqual(cls, 'inconclusive', code)
      assert.equal(isKernelRefutation(code), code === 'anti_abuse_control_twin_mismatch', code)
    }
  })

  it('replays the r305-dj-afl corpus pins: no side confirms', () => {
    assert.equal(corpus.length, 17)
    for (const c of corpus) {
      assert.equal(c.side, 'fp', c.id)
      assert.deepEqual([...new Set(c.aflPins.map(p => p.side))].sort(), ['fp', 'tp'], c.id)
      for (const pin of c.aflPins) {
        assert.equal(pin.expected.confirmed, false, `${c.id}/${pin.id}`)
        unconfirmable(pin.input, `${c.id}/${pin.id}`)
      }
    }
  })
})
