/**
 * P0 3944aae8fd67 @kernel: `assessDerivedCopy` asserts handle-flow's `single_timeline` axis only when every exchange's
 * compared raw `seq` IS its unique host fact-log sequence. A prior-run issuer the fact log stamps earliest, but whose raw
 * `seq` sits above the unstamped proof round, must never be discharged as `hop_precedes_issuer`: unique fact-log stamps
 * alone do not order an unstamped pair on the raw `seq` the cone compares.
 *
 * principal_a presents the invite code on a round relay hop (`join`) before the clone. The transcript keeps only that hop
 * so the slot exchanges carry each fact-log stamp exactly once (the reviewer's shape).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { assessDerivedCopy } from '../src/server/kernel/oracles/tenancy-derived-copy.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'

const PIN = 'tests/parity/corpus/r305-pgi-w111-c1-flseq-raw-seq-3944aae8fd67-fp.json'
const pinned = (): PinnedCorpusCase => JSON.parse(readFileSync(PIN, 'utf8')) as PinnedCorpusCase

/** The pinned input, transcript disjoint from the slot exchanges; `invite` re-sequenced by `inviteSeq`. */
function input(c: PinnedCorpusCase, inviteSeq?: number): TenancyCanaryInput {
  const base = corpusTenancyInput(c)
  const prior = (base.priorRunGrants ?? []).map(x =>
    inviteSeq !== undefined && x.exchangeId === 'invite' ? { ...x, seq: inviteSeq } : x,
  )
  // The relay hop only: every slot exchange stays out of the transcript (one fact-log stamp each).
  const transcript = (base.transcript ?? []).filter(x => x.exchangeId === 'join')
  return { ...base, transcript, priorRunGrants: prior }
}

/** The same round with no prober hop presenting the invite code: the vulnerable twin. */
function vulnerableTwin(): PinnedCorpusCase {
  const c = pinned()
  const strip = (h: Record<string, string> = {}) =>
    Object.fromEntries(Object.entries(h).filter(([k]) => k !== 'x-workspace-invite'))
  return {
    ...c,
    exchanges: c.exchanges.map(e =>
      e.id === 'probe' || e.id === 'join' ? { ...e, requestHeaders: strip(e.requestHeaders) } : e,
    ),
  }
}

describe('P0 3944aae8fd67: derived_copy single_timeline needs raw seq == fact-log seq @kernel', () => {
  it('a prior-run invite issuer stamped earliest but raw-sequenced above the round rejects (0 FP)', () => {
    const v = assessDerivedCopy(input(pinned()))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
    assert.deepEqual(
      v.citations?.exchangeIds.map(id => id.split('#')[0]),
      ['invite'],
    )
  })

  it('control: the invite on the fact-log axis (raw seq = its stamp, before the round) rejects too', () => {
    const v = assessDerivedCopy(input(pinned(), 1))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
  })

  it('R3-05 near-miss: the round relay hop raw-sequenced below an on-axis prior-run issuer rejects (0 FP)', () => {
    const skew = 'tests/parity/corpus/r305-pgi-w111-c1-flseq-round-hop-seq-skew-fp.json'
    const v = assessDerivedCopy(input(JSON.parse(readFileSync(skew, 'utf8')) as PinnedCorpusCase))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
  })

  it('recall: the clone with no hop presenting an owner-issued value confirms on the same prior-run shape', () => {
    const v = assessDerivedCopy(input(vulnerableTwin()))
    assert.equal(v.confirmed, true, v.reason)
  })
})
