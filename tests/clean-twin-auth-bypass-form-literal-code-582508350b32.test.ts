// @kernel @fixes kernel-r305-qa-gap1-recall-1-f0676b747d18-p0-077137e3e3
/**
 * R3-05 closed loop: an owner may choose `true` as an access code and set it in a form, where a checkbox state is the same
 * bytes. A caller who presents it crossed no gate, so it never confirms `auth_bypass`. Family
 * `r305_cw_auth_bypass_form_literal_code` builds that clean twin. The unquoted JSON literal is a state and still confirms.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CW_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cw-auth-bypass-form-literal-code-582508350b32.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import { loadCorpus } from '../scripts/lib/tp-invariance-replay.mts'
import type { AuthBypassCausalReject } from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import {
  control,
  NOTE,
  ownerRead,
  probe,
  seed,
  verifyClocked,
  type Hop,
} from './helpers/auth-bypass-round.ts'
import {
  judgeRecordedAuthBypass,
  type AuthBypassPinCase,
} from './helpers/parity-auth-bypass-pin.ts'

const SHARED: AuthBypassCausalReject = 'auth_bypass_shared_value_ambiguous'
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(c => c.id === 'r305-auth-bypass-form-literal-code-582508350b32-fp')!
const judge = (c: unknown): string => {
  const v = judgeRecordedAuthBypass(c as AuthBypassPinCase, 'https://app-a.example.test')
  return v.confirmed ? 'confirmed' : v.rejectedBy
}

test('FP pin: an owner set the text true as the code in a form', () => {
  assert.equal(judge(pin), SHARED)
})

test('FP pin: an owner set the code with a plain text body that is only the text true', () => {
  const plain = corpus.find(
    c => c.id === 'r305-auth-bypass-plain-text-literal-code-e19947b12f3b-fp',
  )!
  assert.equal(judge(plain), SHARED)
  const exchanges = plain.exchanges.map(x =>
    x.id === 'code' ? { ...x, requestJson: 'sunrise' } : x,
  )
  assert.equal(judge({ ...plain, exchanges }), 'confirmed')
})

test('TP twin: the same write as an unquoted JSON boolean, or with another form value, explains nothing', () => {
  for (const [type, requestJson] of [
    ['application/json', { access_code: true }],
    ['application/x-www-form-urlencoded', 'access_code=sunrise'],
  ] as const) {
    const requestHeaders = { 'content-type': type }
    const exchanges = pin.exchanges.map(x =>
      x.id === 'code' ? { ...x, requestHeaders, requestJson } : x,
    )
    assert.equal(judge({ ...pin, exchanges }), 'confirmed', type)
  }
})

test('FP: family r305_cw_auth_bypass_form_literal_code, every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_cw_auth_bypass_form_literal_code',
  )
  assert.equal(points.length, R305_CW_VARIANTS.setLiteralCodeInForm.length)
  const refused = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input: c })
      if (!r.applied || judge(c) !== 'confirmed') continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const verdict = judge(r.mutated.input)
      assert.notEqual(verdict, 'confirmed', `${c.id} ${String(p.variant)}`)
      if (verdict === SHARED) refused.add(`${c.id} ${String(p.variant)}`)
    }
  for (const v of R305_CW_VARIANTS.setLiteralCodeInForm)
    assert.ok(refused.has(`auth-bypass-wire-content-owner-seeded-read-tp ${v}`), v)
})

test('the public receipt judge refuses the code in a header and in a query slot of the same name', () => {
  const form = { 'content-type': 'application/x-www-form-urlencoded' }
  const base = seed({ exchangeId: 'code', method: 'PATCH', pathAndQuery: NOTE, status: 200 })
  const set = (requestBody: string): Hop => ({
    ...base,
    ...{ requestBody, responseBody: '{"ok":true}' },
    requestHeaders: { ...base.requestHeaders, ...form },
  })
  const verdict = (code: Hop, prb: Hop): string =>
    verifyClocked(
      [code, seed(), ownerRead(), control(), prb].map((h, i) => ({
        ...h,
        span: [i * 10 + 1, i * 10 + 5] as const,
      })),
    )
  const inHeader = probe({ requestHeaders: { 'x-access-code': 'true' } })
  const inQuery = probe({ requestHeaders: {}, pathAndQuery: `${NOTE}?access_code=true` })
  for (const prb of [inHeader, inQuery]) {
    assert.equal(verdict(set('access_code=true'), prb), SHARED)
    assert.equal(verdict(set('access_code=sunrise'), prb), 'confirmed')
  }
})
