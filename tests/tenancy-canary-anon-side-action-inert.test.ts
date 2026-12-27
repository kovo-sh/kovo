// @kernel
/**
 * Post-merge P0 kernel-r305-gen10-b-tenancy-0b70495a02c4-p0-a5dea92d78 (Rung-1, < 5s, defensive clean-twin QA): the
 * GEN10 P1 anon state witness may mark an anonymous replay as inert only when it replays the probe's decoded operation
 * on the probe's concrete object, the same binding E1 (`boundary-witness.ts`) applies before it asks the witness.
 *
 * Recall twin: the delete-mode capsule `r305-gen10-p1-anon-soft200-delete-state-refused-tp` (an anonymous DELETE of the
 * note answered with a soft-200 sign-in page, then an owner repeat of the anchor that still serves the canary) confirms.
 * Rejecting clean twins (strict 0% FP): add a credential-free anonymous side action on the same note inside
 * (anchor, owner repeat), answered `202 Accepted` with an empty body. It could be another action sub-path or another
 * method on the same path. A queued side action may commit after the owner repeat, so the after-readback deletion may
 * be the side action and not the probe. It stays an intervening mutation.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  corpusTenancyInput,
  loadInlineTenancyCorpus,
  spreadHostOrder,
} from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const TP = 'r305-gen10-p1-anon-soft200-delete-state-refused-tp'
const ANON = 'anon_same_object'

const base = (): TenancyCanaryInput => {
  const c = loadInlineTenancyCorpus().find(x => x.id === TP)
  assert.ok(c, `${TP} capsule missing`)
  return spreadHostOrder(corpusTenancyInput(c))
}

/** The recall twin plus one credential-free anon `side` sent right after the soft-200 anon DELETE. */
function withSideAction(side: Partial<TenancyCanaryExchange>): TenancyCanaryInput {
  const input = base()
  const [anons, transcript] = [input.anonExchanges ?? [], input.transcript ?? []]
  const anon = anons.find(x => x.exchangeId === ANON)
  assert.ok(anon && typeof anon.seq === 'number', 'sequenced anon replay')
  const hop: TenancyCanaryExchange = {
    ...anon,
    exchangeId: 'anon_side_action',
    seq: anon.seq + 5,
    ...side,
  }
  return {
    ...input,
    anonExchanges: [...anons, hop],
    transcript: [...transcript, hop],
  }
}

const accepted202 = {
  status: 202,
  responseHeaders: {},
  responseBody: '',
} satisfies Partial<TenancyCanaryExchange>

describe('GEN10 P1 anon state witness binds the probe operation (P0 a5dea92d78)', () => {
  it('recall twin: the soft-200 same-operation anon DELETE stays inert and the delete confirms (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(base())
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })

  it('a second same-operation soft-200 anon DELETE is still inert (recall kept) (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(withSideAction({}))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })

  const twins: ReadonlyArray<readonly [string, Partial<TenancyCanaryExchange>]> = [
    [
      'anon POST to another action sub-path of the note, 202 empty',
      { ...accepted202, method: 'POST', path: '/api/notes/note_g10/archive' },
    ],
    [
      'anon PATCH of the same note path, 202 empty',
      { ...accepted202, method: 'PATCH', path: '/api/notes/note_g10' },
    ],
  ]
  for (const [label, side] of twins)
    it(`clean twin: ${label} vetoes as an intervening mutation`, () => {
      const v = judgeRecordedTenancy(withSideAction(side))
      assert.equal(v.confirmed, false, label)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
    })
})
