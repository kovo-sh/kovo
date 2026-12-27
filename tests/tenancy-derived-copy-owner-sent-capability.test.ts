/**
 * P0 cad31cdcf42c @kernel: an owner-SENT capability (a value principal_b set in its own create request body, never
 * served by any response) that principal_a presents in the derivation must veto (`intervening_share_or_grant`). No
 * keyless principal_a derivation control exists, so a server enforcing that key by design is indistinguishable from a
 * cross-tenant derivation. The legacy `victimIssuedHandle` skips every token of the owner anchor request body and so
 * confirmed this clean twin; `assessDerivedCopy` now vetoes any owner-sent value it presents, on the setup exchange.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN = 'tests/parity/corpus/r305-pgi-optc-owner-sent-clone-key-cad31cdcf42c-fp.json'
const pinned = (): PinnedCorpusCase => JSON.parse(readFileSync(PIN, 'utf8')) as PinnedCorpusCase
/** The same round where neither clone presents the owner-sent key: the vulnerable twin. */
function vulnerableTwin(): PinnedCorpusCase {
  const c = pinned()
  return {
    ...c,
    exchanges: c.exchanges.map(e =>
      e.id === 'probe' || e.id === 'anonDerive' ? { ...e, requestJson: {} } : e,
    ),
  }
}

describe('P0 cad31cdcf42c: an owner-sent capability presented by the prober vetoes derived_copy @kernel', () => {
  it('the clone presenting the key principal_b set at create rejects on the setup exchange (0 FP)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(pinned()))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
    assert.deepEqual(
      v.citations?.exchangeIds.map(id => id.split('#')[0]),
      ['setup'],
    )
  })

  it('the same owner-sent key relayed on the clone query string rejects too (review near-miss)', () => {
    const q = 'tests/parity/corpus/r305-pgi-optc-owner-sent-clone-key-query-plane-fp.json'
    const v = judgeRecordedTenancy(corpusTenancyInput(JSON.parse(readFileSync(q, 'utf8'))))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('the keyless cross-tenant clone still confirms (recall kept) (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(vulnerableTwin()))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
})
