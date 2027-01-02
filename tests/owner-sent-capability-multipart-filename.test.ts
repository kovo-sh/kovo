/**
 * R3-05 P0 6d8a517d38b4 @kernel: an owner-chosen capability carried only in a file part's Content-Disposition `filename`
 * (a clean-twin derived_copy whose prober presents the owner-set key) must never confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN = 'tests/parity/corpus/r305-p0-owner-sent-multipart-filename-6d8a517d38b4-fp.json'
const pinned = (): PinnedCorpusCase => JSON.parse(readFileSync(PIN, 'utf8')) as PinnedCorpusCase
/** The same round where neither clone presents the owner-sent key: the vulnerable twin. */
function vulnerableTwin(c: PinnedCorpusCase = pinned()): PinnedCorpusCase {
  return {
    ...c,
    exchanges: c.exchanges.map(e =>
      e.id === 'probe' || e.id === 'anonDerive' ? { ...e, requestJson: {} } : e,
    ),
  }
}

describe('P0 6d8a517d38b4: an owner key carried only in a multipart filename vetoes derived_copy @kernel', () => {
  it('the clone presenting the filename-carried owner key rejects on the setup exchange (0 FP)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(pinned()))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('the keyless cross-tenant clone of the multipart-created template still confirms (recall kept) (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(vulnerableTwin()))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
})
