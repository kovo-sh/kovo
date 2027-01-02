// @kernel @fixes kernel-r305-qa-c60-e14dca7b6-0207a2cbf1cc-p0-d19c44ac6b
/**
 * R3-05 closed loop: an owner may import access codes grouped like an IPv4 address in a file the host only hashed. A query or
 * body value of that shape beside such an upload may be one of them, so it never confirms `auth_bypass`. Family
 * `r305_cr_auth_bypass_uploaded_dotted_code` builds that clean twin. A spoofed client address in a header still confirms.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  DOTTED_CODES,
  R305_CR_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-cr-auth-bypass-uploaded-dotted-code-efa5cc5d5dc7.mts'
import { UPLOAD_ID } from '../scripts/lib/clean-twin-mutators-r305-cn-auth-bypass-uploaded-code-0692f09fe2d1.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import { loadCorpus, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import type { AuthBypassCausalReject } from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import {
  control,
  judge as judgeRound,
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

const UNSEALED: AuthBypassCausalReject = 'auth_bypass_ledger_unsealed'
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(c => c.id === 'r305-auth-bypass-uploaded-dotted-code-efa5cc5d5dc7-fp')!
const judge = (c: unknown): string => {
  const v = judgeRecordedAuthBypass(c as AuthBypassPinCase, 'https://app-a.example.test')
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
const patchProbe = (c: CorpusCase, patch: object): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x => (x.arm === 'probe' ? { ...x, ...patch } : x)),
})

test('FP pin: a dot-grouped code may stand in a file the host only hashed', () => {
  assert.equal(judge(pin), UNSEALED)
})

test('TP twin: the same upload explains neither a spoofed client address nor a plain name', () => {
  const control = pin.exchanges.find(x => x.arm === 'control')!
  const requestHeaders = { 'x-forwarded-for': DOTTED_CODES.two_digit }
  const { pathAndQuery } = control
  assert.equal(judge(patchProbe(pin, { pathAndQuery, requestHeaders })), 'confirmed')
  const named = `${pathAndQuery}?access=internal`
  assert.equal(judge(patchProbe(pin, { pathAndQuery: named })), 'confirmed')
})

test('FP: family r305_cr_auth_bypass_uploaded_dotted_code, every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_cr_auth_bypass_uploaded_dotted_code',
  )
  assert.equal(points.length, R305_CR_VARIANTS.uploadDottedCodeFile.length)
  const refused = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input: c })
      if (!r.applied || judge(c) !== 'confirmed') continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const verdict = judge(r.mutated.input)
      assert.notEqual(verdict, 'confirmed', `${c.id} ${String(p.variant)}`)
      if (verdict === UNSEALED) refused.add(`${c.id} ${String(p.variant)}`)
    }
  for (const v of R305_CR_VARIANTS.uploadDottedCodeFile)
    assert.ok(refused.has(`auth-bypass-wire-content-owner-seeded-read-tp ${v}`), v)
})

test('the public receipt judge refuses it beside an uncited upload, and beside one that got no answer', () => {
  const upload = pin.exchanges.find(x => x.id === UPLOAD_ID)!
  const sent: Hop = {
    ...seed({
      exchangeId: 'upload',
      pathAndQuery: upload.pathAndQuery,
      responseBody: '{"ok":true}',
    }),
    requestBody: String(upload.requestJson),
  }
  const headers = { ...sent.requestHeaders, ...upload.requestHeaders }
  const answered: Hop = { ...sent, requestHeaders: headers }
  const dropped: Hop = { ...answered, status: null, responseBody: '' }
  const presented = probe({
    ...{ requestHeaders: {}, pathAndQuery: `${NOTE}?access=${DOTTED_CODES.two_digit}` },
  })
  const verdict = (earlier: Hop, prb: Hop): string =>
    verifyClocked(
      [earlier, seed(), ownerRead(), control(), prb].map((h, i) => ({
        ...h,
        span: [i * 10 + 1, i * 10 + 5] as const,
        ...(h === earlier ? { cited: false as const } : {}),
      })),
    )
  assert.equal(verdict(answered, presented), UNSEALED)
  assert.equal(verdict(answered, probe()), 'confirmed')
  const at = { seq: 5, sentOrder: 1, doneOrder: 5 }
  const round = [{ ...dropped, ...at }, seed(), ownerRead(), control(), presented]
  assert.equal(judgeRound(round), UNSEALED)
})
