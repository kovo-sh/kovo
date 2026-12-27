/**
 * R3-05 P0 6d8a517d38b4 @kernel: `operation-args.ts` marks a framed REST `multipart/form-data` body decodeSucceeded, so the
 * shared owner-sent capability veto read `selectorValues` (part bodies only) and an owner-chosen capability carried only
 * in a file part's Content-Disposition `filename` left its plane: a clean-twin derived_copy (the prober presents the
 * owner-set key) confirmed. `owner-sent-capability.ts` now also reads every multipart framing plane (part header blocks,
 * preamble, epilogue) of a decoded owner hop. Rule 8: the `presentOwnerMultipartFilenameKey` clean-twin mutator
 * reproduces the class from a confirmed derived_copy subject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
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
    assert.deepEqual(
      v.citations?.exchangeIds.map(id => id.split('#')[0]),
      ['setup'],
    )
  })

  it('the keyless cross-tenant clone of the multipart-created template still confirms (recall kept) (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(vulnerableTwin()))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('clean-twin mutator presentOwnerMultipartFilenameKey: the confirmed twin becomes a rejected clean twin (now an open policy, Tier 2)', () => {
    const m = CLEAN_TWIN_MUTATORS.find(x => x.name === 'presentOwnerMultipartFilenameKey')
    assert.ok(m !== undefined)
    assert.equal(mutatorCategoryOf(m.name), 'owner_sent')
    const seed = pinned()
    // A JSON-body owner create: the mutator re-frames it as the multipart upload itself.
    const jsonSeed = vulnerableTwin({
      ...seed,
      exchanges: seed.exchanges.map(e =>
        e.id === 'setup'
          ? {
              ...e,
              requestHeaders: { 'content-type': 'application/json' },
              requestJson: { name: 'quarterly', body: 'kovo_tc_5e8a1c3f9b7d4206a1e3c5b7d9f02468' },
            }
          : e,
      ),
      tenancyPin: { ...(seed.tenancyPin as object), rawRequestBodies: {} },
    })
    const input = corpusTenancyInput(jsonSeed) as TenancyCanaryInput
    const subject = { kind: 'oracle_input', oracle: 'tenancy_canary', input } as const
    assert.equal(evaluateFuzzSubject(subject).rejectedBy, 'effect_policy_open')
    const r = m.mutate(subject)
    assert.ok(r.applied, r.applied ? '' : r.reason)
    const v = evaluateFuzzSubject(r.mutated)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'invalid_mode')
    // A `read` round never runs the owner-sent veto: the mutator skips it rather than planting an out-of-scope twin.
    const read = { ...subject, input: { ...input, mode: 'read' } } as const
    assert.equal(m.mutate(read).applied, false)
  })
})
