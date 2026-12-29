/**
 * @kernel R3-05 review of the refused-sibling rule: a sibling clears the planted object only when no exchange shows it apart:
 * by an answer alone, by another write, endpoint, creator or container. Counts, clocks and ids alone tell no two apart.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { evaluateCompositeAuthzTerminal } from '../src/server/kernel/authz/composite-authz-adapter.ts'
import {
  caseOf,
  exOf,
  inserted,
  patched,
  terminalOf,
  type Ex,
} from './helpers/composite-owner-planted.ts'

const PIN = caseOf('r305-owner-planted-sibling-answered-state-8c77fb69a1ec-fp')
const SENT = caseOf('r305-owner-planted-draft-sibling-refusal-ac8e1689d1bd-fp')
const UNBOUND = 'not_claimed:owner_planted_missing_denied_control'
const SIBLING = String(exOf(SENT, 'hop2_ctl').pathAndQuery)
const TEXT = {
  sibling_ex: { title: 'Retainer April', content: 'Draft terms for the southern office' },
  hop1_ex: { title: 'Retainer March', content: 'Settlement terms agreed with the northern office' },
}
type Side = { readonly sent?: object; readonly answered?: object }
const sideOf = (c: CorpusCase, id: keyof typeof TEXT, { sent, answered }: Side): CorpusCase => {
  const { id: minted } = JSON.parse(String(exOf(c, id).body)) as { id: string }
  const body = JSON.stringify({ id: minted, ...TEXT[id], ...sent, ...answered })
  return patched(c, id, { requestJson: { ...TEXT[id], ...sent }, body })
}
const chain = (sibling: Side, object: Side): CorpusCase =>
  sideOf(sideOf(SENT, 'sibling_ex', sibling), 'hop1_ex', object)
/** The sibling's create is not recorded: the owner's read alone shows it. */
const readOnly = (c: CorpusCase): CorpusCase => {
  const { requestJson: _sent, ...rest } = exOf(c, 'sibling_ex')
  const seen = { ...rest, method: 'GET', pathAndQuery: SIBLING, status: 200 } as Ex
  return { ...c, exchanges: c.exchanges.map(e => (e.id === 'sibling_ex' ? seen : e)) }
}
const forbidden = (c: CorpusCase): CorpusCase =>
  patched(c, 'hop2_ctl', { status: 403, body: '{"error":"forbidden"}' })
const ALIKE = chain({}, {})
const rejects = (name: string, c: CorpusCase): void => {
  assert.equal(terminalOf(evaluateCompositeAuthzTerminal, c), UNBOUND, name)
  assert.equal(replayCase(c).confirmed, false, name)
}
const confirms = (name: string, c: CorpusCase): void => {
  assert.equal(terminalOf(evaluateCompositeAuthzTerminal, c), 'qualified', name)
  assert.equal(replayCase(c).confirmed, true, name)
}

test('@kernel FP pin: an owner read alone shows the refused sibling as a draft', () => {
  rejects('pin', PIN)
})

test('@kernel FP twins: only the answers show the two objects apart', () => {
  const rows: readonly (readonly [object, object])[] = [
    [{ status: 'draft' }, { status: 'published' }],
    [{ is_private: true }, { is_private: false }],
    [{ published_at: null }, { published_at: '2026-01-05T10:00:00Z' }],
    [{ workspace_id: 'ws_8Hd3Kq9z' }, { workspace_id: 'ws_2Pf7Wn4r' }],
    [{ space: { id: 'ws_8Hd3Kq9z' } }, { space: { id: 'ws_2Pf7Wn4r' } }],
  ]
  for (const [a, b] of rows) {
    const c = chain({ answered: a }, { answered: b })
    rejects(`create ${JSON.stringify(a)}`, c)
    rejects(`read ${JSON.stringify(a)}`, readOnly(c))
  }
  const level = chain({ answered: { access_level: 3 } }, { answered: { access_level: 1 } })
  rejects('a level only a read shows', readOnly(level))
  const bare = patched(level, 'hop1_ex', { body: '{"id":"inv_7Kq2Lm5x"}' })
  const served = JSON.stringify({ id: 'inv_7Kq2Lm5x', ...TEXT.hop1_ex, access_level: 1 })
  rejects('a level only the terminal shows', readOnly(patched(bare, 'hop2_prb', { body: served })))
})

test('@kernel FP twins: the sibling came from, or went through, another write', () => {
  const write = (over: object): Ex =>
    ({
      ...exOf(ALIKE, 'sibling_ex'),
      ...{ id: 'hide_ex', arm: 'cleanup', role: 'cleanup', status: 204, body: '' },
      ...{ method: 'PATCH', pathAndQuery: SIBLING, requestJson: { status: 'draft' }, ...over },
    }) as Ex
  const c = forbidden(ALIKE)
  confirms('alike', c)
  rejects('an unanswered patch', inserted(c, 'hop1_ex', write({})))
  const action = { method: 'POST', pathAndQuery: `${SIBLING}/unpublish`, requestJson: undefined }
  rejects('a bodiless action', inserted(c, 'hop1_ex', write(action)))
  rejects('another endpoint', patched(c, 'sibling_ex', { pathAndQuery: '/api/drafts' }))
  rejects('a query', patched(c, 'sibling_ex', { pathAndQuery: '/api/pages?draft=1' }))
  const ws = (id: string): Side => ({ sent: { workspace_id: id } })
  rejects('another container', chain(ws('ws_8Hd3Kq9z'), ws('ws_2Pf7Wn4r')))
  confirms('one container', chain(ws('ws_2Pf7Wn4r'), ws('ws_2Pf7Wn4r')))
  const late = { ...exOf(readOnly(chain({ answered: { status: 'draft' } }, {})), 'sibling_ex') }
  const unseen = { ...c, exchanges: c.exchanges.filter(e => e.id !== 'sibling_ex') }
  const shown = patched(unseen, 'hop1_ex', {
    body: JSON.stringify({ id: 'inv_7Kq2Lm5x', ...TEXT.hop1_ex, status: 'published' }),
  })
  rejects('a read after the refusal', inserted(shown, 'hop2_ctl', late, 'after'))
})

test('@kernel FP twins: another principal created or read the sibling', () => {
  const [owner] = ALIKE.personas!
  const user_c = {
    ...{ ...owner!, handle: 'user_c', tenant: 'tenant_c', roleLabel: 'member (tenant_c)' },
    headerValue: 'Bearer aks-w1d-chain-user-c-token',
  }
  const c: CorpusCase = { ...ALIKE, personas: [...ALIKE.personas!, user_c] }
  rejects('created', patched(c, 'sibling_ex', { persona: 'user_c' }))
  rejects('read', patched(readOnly(c), 'sibling_ex', { persona: 'user_c' }))
})

test('@kernel TP twins: counts, clocks and own ids tell no two alike objects apart', () => {
  const a = {
    number: 17,
    created_at: '2026-01-05T10:00:00Z',
    status: 'open',
    slug: 'april-9Rt4Vb8c',
  }
  const b = {
    number: 18,
    created_at: '2026-01-05T10:00:02Z',
    status: 'open',
    slug: 'march-7Kq2Lm5x',
  }
  confirms('created', chain({ answered: a }, { answered: b }))
  const { number: _a, ...seen } = a
  confirms('read', readOnly(chain({ answered: seen }, { answered: b })))
})
