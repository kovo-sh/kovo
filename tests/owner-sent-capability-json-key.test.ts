/**
 * Proof (P1 candidate 2, lossy-adapter): a decodable owner REST JSON body routes the owner-sent capability veto through
 * `selectorValues`, which walks JSON values only. An owner-chosen capability carried only as an object KEY of principal_b's
 * create body (e.g. `{ "cloneKeys": { "<key>": true } }`) never enters `sent`, so a clean twin where the prober presents
 * that owner-set key confirms derived_copy. Clean-twin positive: the value-carried pin still vetoes, the keyless clone
 * still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN = 'tests/parity/corpus/r305-pgi-optc-owner-sent-clone-key-cad31cdcf42c-fp.json'
const KEY = 'ck_9Zp3Wq7Lm2Xv'
const pinned = (): PinnedCorpusCase => JSON.parse(readFileSync(PIN, 'utf8')) as PinnedCorpusCase
const withSetup = (c: PinnedCorpusCase, requestJson: unknown): PinnedCorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(e => (e.id === 'setup' ? { ...e, requestJson } : e)),
})
/** The owner create carries the clone key only as an object key; the prober clone presents it as a value. */
const keyCarried = (): PinnedCorpusCase =>
  withSetup(pinned(), {
    name: 'quarterly',
    body: 'kovo_tc_5e8a1c3f9b7d4206a1e3c5b7d9f02468',
    cloneKeys: { [KEY]: true },
  })
const keyless = (c: PinnedCorpusCase): PinnedCorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(e =>
    e.id === 'probe' || e.id === 'anonDerive' ? { ...e, requestJson: {} } : e,
  ),
})

describe('owner-sent capability carried only as a JSON object key vetoes derived_copy @kernel', () => {
  it('clean twin: the value-carried owner clone key still vetoes', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(pinned()))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('recall: the keyless clone of the key-carrying owner create still confirms', () => {
    const v = judgeRecordedGrants(corpusTenancyInput(keyless(keyCarried())))
    assert.equal(v.confirmed, true, v.reason)
  })

  it('the clone presenting a JSON-key-carried owner clone key rejects (0 FP)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(keyCarried()))
    assert.equal(v.confirmed, false, `confirmed a clean twin: ${v.reason}`)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
})
