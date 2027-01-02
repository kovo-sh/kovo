/**
 * What a later read shows of a write, when it shows no record (rung 1, `<5s`, `$0`, SYNTHETIC `app-a`). Every exchange is
 * decoded and settled by the production code:
 *   1. an answer with only errors is no state of a record, before or after the write, whoever reads it;
 *   2. the same reads with data, and a REST record that changes, stay credited;
 *   3. an answer nobody read, an empty list and an unchanged record give what they always gave;
 *   4. the answer of a write that was not read is not an empty one (`record-id-handover.ts`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import { counterpartyDeletionOf } from '../src/server/verify/policy-corroboration/counterparty-deletion.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { settleWitnessEffect } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const CUT_MARK = { ...JSON_TYPE, [BROKER_CUT_MARK_HEADER]: '1' }
type Answer = Partial<KisFact>
const ok = (json: unknown): Answer => ({ responseBody: JSON.stringify(json) })

const fact = (
  exchangeId: string,
  seq: number,
  who: string | null,
  [method, path]: readonly [string, string],
  over: Partial<KisFact>,
): KisFact => ({
  ...{ exchangeId, seq, sentOrder: seq * 10, doneOrder: seq * 10 + 1 },
  ...{ origin: 'http://app-a.test', method, path, status: 200 },
  ...{ requestHeaders: {}, responseHeaders: JSON_TYPE },
  ...{ actorPersona: who, actorTenant: who === null ? null : `team-${who}` },
  ...{ isAnonymous: who === null, stateUniverse: { kind: 'canonical' } },
  ...over,
})

const settledOf = (snapshot: KernelInputSnapshotV1): readonly string[] | string => {
  const { wire } = settleWitnessEffect(snapshot, WIRE_ONLY, NO_RUN_AUTHORITY)
  if (wire.kind !== 'live_effect') return wire.kind
  return wire.effect.kind === 'state_delta' ? wire.effect.changed : wire.effect.kind
}
const isDelta = (s: KernelInputSnapshotV1): boolean => Array.isArray(settledOf(s))

const TEXT = 'fair winds'
const TIMEOUT = ok({ data: null, errors: [{ message: 'The team service timed out' }] })
const TYPED = ok({
  data: null,
  errors: [{ message: 'members only', extensions: { code: 'FORBIDDEN' } }],
})
const ECHO = ok({ data: null, errors: [{ message: TEXT }] })
const team = (motto: string): Answer => ok({ data: { team: { id: 7, motto } } })

const READ = '{ team(id: 7) { id motto } }'
const readAt = (id: string, seq: number, answer: Answer): KisFact =>
  fact(id, seq, 'owner', ['GET', '/graphql'], { query: { query: READ }, ...answer })
/** A reader's GraphQL reads before a write of another team's member and after it. */
function graphql(befores: readonly Answer[], after: Answer, mutation: string) {
  const at = befores.length + 1
  const probe = fact('probe', at, 'member', ['POST', '/graphql'], {
    requestHeaders: JSON_TYPE,
    requestBody: JSON.stringify({ query: mutation, variables: VARIABLES[mutation] ?? {} }),
    ...ok({ data: { done: { ok: true } } }),
  })
  const reads = befores.map((answer, i) => readAt(`before-${i}`, i + 1, answer))
  return exportSnapshotOf([...reads, probe, readAt('after', at + 1, after)], 'probe')
}
const CLOSE = 'mutation { closeTeam(id: 7) { ok } }'
const RENAME = 'mutation($motto: String!) { renameTeam(id: 7, motto: $motto) { ok } }'
const CLOSE_SENT = 'mutation($id: ID!) { closeTeam(id: $id) { ok } }'
const VARIABLES: Readonly<Record<string, unknown>> = {
  [RENAME]: { motto: TEXT },
  [CLOSE_SENT]: { id: '7' },
}

const NOTE = '/api/notes/7'
/** The owner's reads of one REST record around a member's write to it. */
function rest(befores: readonly Answer[], after: Answer, over: Partial<KisFact> = {}) {
  const at = befores.length + 1
  const body = { requestHeaders: JSON_TYPE, requestBody: JSON.stringify({ title: TEXT }) }
  return exportSnapshotOf(
    [
      ...befores.map((a, i) => fact(`before-${i}`, i + 1, 'owner', ['GET', NOTE], a)),
      fact('probe', at, 'member', ['PUT', NOTE], { ...body, ...ok({ ok: true }), ...over }),
      fact('after', at + 1, 'owner', ['GET', NOTE], after),
    ],
    'probe',
  )
}

describe('1. an answer with only errors', () => {
  test('CLEAN: a timeout before the write and a typed refusal after it changed no record', () => {
    assert.equal(isDelta(graphql([TIMEOUT, TIMEOUT], TYPED, CLOSE)), false)
  })
  test('CLEAN: an error that repeats the text the write sent shows no record with it', () => {
    for (const before of [TIMEOUT, team('calm seas')])
      assert.equal(isDelta(graphql([before], ECHO, RENAME)), false)
  })
  test('CLEAN: an error entry that names the record and changes its words is no entry of a list', () => {
    const failed = (message: string): Answer =>
      ok({ data: null, errors: [{ message, extensions: { teamId: '7' } }] })
    const changed = (one: (text: string) => Answer) =>
      settledOf(graphql([one('busy'), one('busy')], one('down'), CLOSE_SENT))
    assert.equal(typeof changed(failed), 'string')
    // TWIN: the same change in a list of records.
    const listed = (state: string): Answer => ok({ data: { teams: [{ id: '7', state }] } })
    assert.deepEqual(changed(listed), ['data.teams.0.state'])
  })
  test('CLEAN: a timeout that turned into 404 took no record away', () => {
    const gone = { status: 404, ...ok({ error: 'not found' }) }
    const s = graphql([TIMEOUT, TIMEOUT], gone, CLOSE)
    assert.equal(isDelta(s), false)
    const probe = s.facts.find(f => f.exchangeId === 'probe')!
    assert.equal(counterpartyDeletionOf(s, probe), null)
  })
})

describe('2. the same reads with a record', () => {
  test('TP: a team that shows another state after the write', () => {
    const delta = settledOf(graphql([team('calm seas'), team('calm seas')], team('closed'), CLOSE))
    assert.deepEqual(delta, ['.data.team.motto'])
  })
  test('TP: a team that shows the text the write sent', () => {
    assert.deepEqual(settledOf(graphql([team('calm seas')], team(TEXT), RENAME)), [
      '.data.team.motto',
    ])
  })
  test('TP: data beside an error is a record', () => {
    const partial = (motto: string): Answer =>
      ok({ data: { team: { id: 7, motto } }, errors: [{ message: 'No logo' }] })
    assert.deepEqual(settledOf(graphql([partial('calm seas')], partial(TEXT), RENAME)), [
      '.data.team.motto',
    ])
  })
  test('TP: a REST record that changed', () => {
    assert.deepEqual(settledOf(rest([ok({ title: 'Plan' })], ok({ title: TEXT }))), ['.title'])
  })
})

describe('3. an answer that gives what it always gave', () => {
  const CUT: Answer = { responseHeaders: CUT_MARK, responseBody: '{"title":"Pl' }
  test('CLEAN: a cut answer, and an unchanged record', () => {
    assert.equal(isDelta(rest([CUT], ok({ title: TEXT }))), false)
    assert.equal(isDelta(rest([ok({ title: 'Plan' })], { ...CUT })), false)
    assert.equal(isDelta(rest([ok({ title: TEXT })], ok({ title: TEXT }))), false)
  })
  test('CLEAN: an earlier cut answer lets no later value count as moved', () => {
    const plan = ok({ state: 'open' })
    assert.equal(isDelta(rest([plan, plan], ok({ state: 'closed' }))), true)
    assert.equal(isDelta(rest([plan, CUT, plan], ok({ state: 'closed' }))), false)
  })
  test('TP: an empty list is a state', () => {
    assert.deepEqual(settledOf(rest([ok([])], ok([{ title: TEXT }]))), ['#0.title'])
  })
})
