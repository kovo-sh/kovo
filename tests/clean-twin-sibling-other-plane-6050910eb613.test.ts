/**
 * @kernel R3-05 review of the refused-sibling rule: a sibling clears nothing when a selecting header, an origin, an owner's
 * read of the planted object, an empty container, a word under a clock's name or the refusal's own body shows it apart.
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

const PIN = caseOf('r305-owner-planted-header-workspace-sibling-6050910eb613-fp')
const UNBOUND = 'not_claimed:owner_planted_missing_denied_control'
type CreateId = 'sibling_ex' | 'hop1_ex'
const under = (c: CorpusCase, id: string, headers: Record<string, string>): CorpusCase =>
  patched(c, id, { requestHeaders: headers })
const answering = (c: CorpusCase, id: CreateId, more: object): CorpusCase => {
  const record = JSON.parse(String(exOf(c, id).body)) as object
  return patched(c, id, { body: JSON.stringify({ ...record, ...more }) })
}
const SOUTH = { 'x-workspace': 'south' }
const ALIKE = under(PIN, 'sibling_ex', SOUTH)
const chain = (sibling: object, object: object): CorpusCase =>
  answering(answering(ALIKE, 'sibling_ex', sibling), 'hop1_ex', object)
/** The sibling's create is not recorded: the owner's read alone shows it. */
const readOnly = (c: CorpusCase): CorpusCase => {
  const { requestJson: _sent, ...rest } = exOf(c, 'sibling_ex')
  const pathAndQuery = exOf(c, 'hop2_ctl').pathAndQuery
  const seen = { ...rest, method: 'GET', pathAndQuery, status: 200 } as Ex
  return { ...c, exchanges: c.exchanges.map(e => (e.id === 'sibling_ex' ? seen : e)) }
}
const rejects = (name: string, c: CorpusCase): void => {
  assert.equal(terminalOf(evaluateCompositeAuthzTerminal, c), UNBOUND, name)
  assert.equal(replayCase(c).confirmed, false, name)
}
const confirms = (name: string, c: CorpusCase): void => {
  assert.equal(terminalOf(evaluateCompositeAuthzTerminal, c), 'qualified', name)
  assert.equal(replayCase(c).confirmed, true, name)
}

test('@kernel FP pin: a header puts the refused sibling in another workspace', () => {
  rejects('created', PIN)
  rejects('read', readOnly(PIN))
  rejects('the default workspace', under(PIN, 'sibling_ex', {}))
  const refused = patched(ALIKE, 'hop2_ctl', { status: 403, body: '{"error":"forbidden"}' })
  confirms('one origin', refused)
  const north = { originOverride: 'https://north.example.test' }
  rejects('another origin', patched(refused, 'sibling_ex', north))
})

test('@kernel FP twins: the answers show two shapes or two words at one place', () => {
  const rows: readonly (readonly [object, object])[] = [
    [{ team: null }, { team: { name: 'Legal' } }],
    [{ readers: [] }, { readers: ['member'] }],
    [{ readers: [] }, { readers: ['usr_8Hd3Kq9z'] }],
    [{ readers: ['author'] }, { readers: ['author', 'member'] }],
    [{ version: 'draft' }, { version: 'published' }],
  ]
  for (const [a, b] of rows) {
    rejects(`create ${JSON.stringify(a)}`, chain(a, b))
    rejects(`read ${JSON.stringify(a)}`, readOnly(chain(a, b)))
  }
})

test('@kernel FP twins: only an owner read shows the state of the planted object', () => {
  const { body } = exOf(answering(ALIKE, 'hop1_ex', { status: 'published' }), 'hop1_ex')
  const { requestJson: _sent, ...rest } = exOf(ALIKE, 'hop1_ex')
  const own = {
    ...{ ...rest, id: 'own_read', method: 'GET', status: 200, body },
    pathAndQuery: exOf(ALIKE, 'hop2_prb').pathAndQuery,
  } as Ex
  const withRead = (status: string): CorpusCase => inserted(chain({ status }, {}), 'hop2_ctl', own)
  rejects('created', withRead('draft'))
  rejects('read', readOnly(withRead('draft')))
  confirms('alike', withRead('published'))
})

test('@kernel FP twin: the refusal itself says the sibling is a draft', () => {
  const refusing = (status: string): CorpusCase =>
    patched(chain({}, { status: 'published' }), 'hop2_ctl', {
      status: 403,
      body: JSON.stringify({ error: 'forbidden', page: { id: 'inv_9Rt4Vb8c', status } }),
    })
  rejects('draft', refusing('draft'))
  confirms('alike', refusing('published'))
})

test('@kernel TP twins: shapes, revisions and headers that select nothing tell no two apart', () => {
  confirms('alike', ALIKE)
  confirms('read', readOnly(ALIKE))
  const a = { team: { name: 'Legal' }, readers: ['member'], version: 3, etag: 'a1f3', note: null }
  const b = { ...a, version: 4, etag: 'b7c2', note: 'Call the northern office first' }
  confirms('answers', chain(a, b))
  const sent = { ...SOUTH, 'Idempotency-Key': 'k-1', 'x-csrf-token': 't-1', accept: '*/*' }
  confirms('headers', under(ALIKE, 'sibling_ex', sent))
})
