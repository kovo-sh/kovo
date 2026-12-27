/**
 * P0 04b780a33b66 @kernel (second fix-forward on the derived_copy owner-sent capability veto, after P0 cad31cdcf42c): the
 * veto attributes each principal_b request value by plane (`OwnerSentValue`). Client framing headers every principal sends
 * the same way (one operator-profile or headless-Chromium `User-Agent`, `Sec-CH-UA`) carry no capability and never feed
 * the veto, so a real cross-tenant clone sharing that client still confirms. Owner-sent argument values (cad31cdcf42c) and
 * an owner-sent application header still veto, even when the prober's direct-read twin repeats that header (a
 * cross-tenant sender count would wrongly call it shared).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const BODY_KEY_PIN = 'tests/parity/corpus/r305-pgi-optc-owner-sent-clone-key-cad31cdcf42c-fp.json'
const HEADER_KEY_PIN =
  'tests/parity/corpus/r305-pgi-optc-owner-sent-clone-key-header-04b780a33b66-fp.json'
const SEC_KEY_PIN =
  'tests/parity/corpus/r305-pgi-optc-owner-sent-clone-key-sec-header-04b780a33b66-fp.json'
const load = (p: string): PinnedCorpusCase =>
  JSON.parse(readFileSync(p, 'utf8')) as PinnedCorpusCase
/** One headless-Chromium client every principal (and the anonymous arm) shares. */
const CLIENT = {
  'user-agent':
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.6099.71 Safari/537.36',
  'sec-ch-ua': '"Not_A Brand";v="8", "Chromium";v="120", "HeadlessChrome";v="120"',
  accept: 'application/json',
}
const withClient = (c: PinnedCorpusCase, keyless: boolean): PinnedCorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(e => ({
    ...e,
    requestHeaders: { ...e.requestHeaders, ...CLIENT },
    ...(keyless && (e.id === 'probe' || e.id === 'anonDerive') ? { requestJson: {} } : {}),
  })),
})

describe('P0 04b780a33b66: client framing headers never feed the derived_copy owner-sent veto @kernel', () => {
  it('a keyless cross-tenant clone over one shared Chromium client confirms (recall kept) (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(withClient(load(BODY_KEY_PIN), true)))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('the owner-sent body clone key still vetoes over the shared client (cad31cdcf42c path)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(withClient(load(BODY_KEY_PIN), false)))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('an owner-sent clone-key header both tenants sent still vetoes on the setup exchange (0 FP)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(load(HEADER_KEY_PIN)))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.deepEqual(
      v.citations?.exchangeIds.map(id => id.split('#')[0]),
      ['setup'],
    )
  })

  it('the same round without the clone-key header confirms (the pin isolates the header plane) (now an open policy, Tier 2)', () => {
    const c = load(HEADER_KEY_PIN)
    const v = judgeRecordedTenancy(
      corpusTenancyInput({
        ...c,
        exchanges: c.exchanges.map(e => {
          const { 'x-clone-key': _key, ...rest } = e.requestHeaders ?? {}
          return { ...e, requestHeaders: rest }
        }),
      }),
    )
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('an owner-sent key under an app-defined Sec-* name still vetoes; only Sec-CH-* / Sec-Fetch-* are framing (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(load(SEC_KEY_PIN)))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    const c = load(SEC_KEY_PIN)
    const keyless = judgeRecordedTenancy(
      corpusTenancyInput({
        ...c,
        exchanges: c.exchanges.map(e => {
          const { 'sec-clone-key': _key, ...rest } = e.requestHeaders ?? {}
          return { ...e, requestHeaders: rest }
        }),
      }),
    )
    assert.equal(keyless.rejectedBy, 'effect_policy_open', keyless.reason)
  })
})
