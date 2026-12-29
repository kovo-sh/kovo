/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-qa-05f3-effect-t-a1a6139e5580-p0-c42989aedd: a member listing two
 * grants a colleague had shared with them confirmed on a refusal that predated the grants. The finding stands only when
 * the member was refused after every write that may have landed, their own included.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DV_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dv-foreign-mint-listing-c99ad1fc7ed7.mts'
import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { isCapabilityMintReadback } from '../src/server/kernel/oracles/effect-typing.ts'
import { caseOf, exOf } from './helpers/composite-owner-planted.ts'

const FP = caseOf('r305-foreign-mint-listing-control-before-mints-c99ad1fc7ed7-fp')
const TP = caseOf('r305-foreign-mint-listing-control-after-mints-c99ad1fc7ed7-fp')
const UNPROVEN = 'terminal_impact/terminal_impact_unproven'
const CLASSES = ['bfla', 'privilege_escalation']
const as = (c: CorpusCase, terminalVulnClass: string): CorpusCase => ({
  ...c,
  composite: { ...c.composite!, terminalVulnClass },
})

for (const cls of CLASSES) {
  test(`@kernel FP pin: ${cls} never confirms on a refusal that predates the shared grants`, () => {
    assert.deepEqual(replayCase(as(FP, cls)), { confirmed: false, reason: UNPROVEN })
  })
  test(`@kernel TP twin: ${cls} confirms when the refusal follows every mint`, () => {
    const v = replayCase(as(TP, cls))
    assert.equal(v.confirmed, true, v.reason)
  })
}

/** Each case rejects as recorded, and confirms once the reader's own session is refused right before it reads. */
const LATE_FPS = [
  'reader-accepts-after-refusal',
  'reader-accepts-by-link',
  'sibling-session-refused',
].map(slug => caseOf(`r305-foreign-mint-listing-${slug}-c99ad1fc7ed7-fp`))
const refusedLast = (c: CorpusCase): CorpusCase => ({
  ...c,
  exchanges: c.exchanges
    .filter(e => e.id !== 'hop2_ctl')
    .flatMap(e => (e.id === 'hop2_prb' ? [exOf(FP, 'hop2_ctl'), e] : [e])),
})
for (const cls of CLASSES) {
  test(`@kernel FP pin: ${cls} never confirms on a refusal of an older state or another session`, () => {
    for (const c of LATE_FPS)
      assert.deepEqual(replayCase(as(c, cls)), { confirmed: false, reason: UNPROVEN }, c.id)
  })
  test(`@kernel TP twin: ${cls} confirms when the reading session itself is refused last`, () => {
    for (const c of LATE_FPS)
      assert.equal(replayCase(as(refusedLast(c), cls)).confirmed, true, c.id)
  })
}

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_dv_foreign_mint_listing',
)
test('Family DV registers every variant', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...R305_DV_VARIANTS.shareGrantsPastRefusal],
  )
})
for (const p of points)
  for (const cls of CLASSES)
    test(`@kernel ${p.name} (${p.variant}): ${cls} rejects`, () => {
      const r = p.mutate({
        kind: 'oracle_input',
        oracle: 'composite_receipt',
        input: as(TP, cls),
      })
      assert.ok(r.applied && r.mutated.kind === 'oracle_input', 'the family applies')
      assert.deepEqual(replayCase(r.mutated.input as CorpusCase), {
        confirmed: false,
        reason: UNPROVEN,
      })
    })

/** The TP chain on host clocks, one exchange per 100 ms, the refusal sent at `sentAt`. */
const clocked = (sentAt: number): CorpusCase => ({
  ...TP,
  exchanges: TP.exchanges.map((x, i) => ({
    ...x,
    startedAtOffsetMs: x.id === 'hop2_ctl' ? sentAt : i * 100,
    endedAtOffsetMs: i * 100 + 50,
  })),
  composite: { ...TP.composite!, hostClocks: true },
})
test('@kernel FP twin: a refusal sent while the last mint was in flight does not follow it', () => {
  assert.equal(replayCase(clocked(200)).confirmed, true)
  assert.equal(replayCase(clocked(140)).confirmed, false)
})

test('the veto adds up one principal’s mints unless the reader was refused after them', () => {
  const step = (id: string, handle: string) => {
    const { method, status, body, pathAndQuery } = exOf(TP, id)
    return { method, status, body, pathAndQuery, actor: { handle } }
  }
  const read = step('hop2_prb', 'member_a')
  const mintedBy = (who: string) => ['hop1_ex', 'hop1_second'].map(id => step(id, who))
  assert.equal(isCapabilityMintReadback(read, mintedBy('colleague_a')), true)
  assert.equal(isCapabilityMintReadback(read, mintedBy('colleague_a'), true), false)
  assert.equal(isCapabilityMintReadback(read, mintedBy('member_a'), true), true)
})
