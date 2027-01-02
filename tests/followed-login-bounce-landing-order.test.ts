// @kernel
/**
 * pmr-210d3d4f2a8d: the followed login-bounce refusal names its landings (`landingIds`), and the boundary witness reads
 * them: the E1 anon control credits a followed bounce only when every landing was sent AFTER the anon redirect
 * completed (sealed host order). The rejecting corpus pin is the admin-login TP with one wire fact changed (the
 * login-page GET precedes the redirect, an earlier page view rather than the followed landing).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const load = (id: string): PinnedCorpusCase =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))
const TP = load('r305-dj7-s2e-followed-bounce-admin-login-tp')
const FP = load('r305-dj7-s2e-followed-bounce-landing-precedes-redirect-210d3d4f2a8d-fp')

describe('pmr-210d3d4f2a8d followed bounce landings bind in sealed host order', () => {
  it('TP: the landing GET after the redirect credits the anon control and the read confirms (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(TP))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('clean twin: the same login page fetched BEFORE the redirect is no followed landing', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(FP))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  })

  it('the twins differ only in the landing order', () => {
    const strip = (c: PinnedCorpusCase) => {
      const { tenancyPin, exchanges } = c as PinnedCorpusCase & { tenancyPin: { seq: unknown } }
      const { seq: _seq, ...pin } = tenancyPin
      return { exchanges, pin }
    }
    assert.deepEqual(strip(FP), strip(TP))
  })
})
