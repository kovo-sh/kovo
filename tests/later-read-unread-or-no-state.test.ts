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
import { authorityGrantReaderOf } from '../src/server/verify/policy-corroboration/authority-grant.ts'
import { counterpartyDeletionOf } from '../src/server/verify/policy-corroboration/counterparty-deletion.ts'
import {
  isRecordAddressing,
  isRevocationReceipt,
  madeIdsOf,
} from '../src/server/verify/policy-corroboration/record-id-handover.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { settleWitnessEffect } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { stateLeavesOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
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
    assert.deepEqual(changed(listed), ['.data.teams#0.state'])
  })
  const GONE: Answer = { status: 404, ...ok({ error: 'not found' }) }
  test('CLEAN: a timeout that turned into 404 took no record away; TP: a record did go', () => {
    assert.equal(isDelta(graphql([TIMEOUT, TIMEOUT], GONE, CLOSE)), false)
    assert.equal(isDelta(graphql([team('calm seas'), team('calm seas')], GONE, CLOSE)), true)
  })
  test('the same for a probe that answers 404 itself (`counterpartyDeletionOf`)', () => {
    const changedOf = (before: Answer) => {
      const s = graphql([before, before], GONE, CLOSE)
      const probe = { ...s.facts.find(f => f.exchangeId === 'probe')!, status: 404 }
      const facts = s.facts.map(f => (f.exchangeId === 'probe' ? probe : f))
      return counterpartyDeletionOf({ ...s, facts }, probe)?.changed ?? null
    }
    assert.equal(changedOf(TIMEOUT), null)
    assert.deepEqual(changedOf(team('calm seas')), ['.data.team.id', '.data.team.motto'])
  })
  test('a mint that a write brought into the own view of its sender (`writeInducedDisclosureOf`)', () => {
    const MINT = 'kovo-seed-5f1e7a90c2d4'
    const settledFrom = (before: Answer, after: Answer) => {
      const s = graphql([before], after, CLOSE)
      const facts = s.facts.map(f =>
        f.exchangeId === 'probe' ? f : { ...f, actorPersona: 'member', actorTenant: 'team-member' },
      )
      const canary = {
        ...{
          value: MINT,
          purpose: 'victim_seed',
          ownerPersona: 'owner',
          ownerTenant: 'team-owner',
        },
        ...{ mintedInExchangeId: null, mintedSeq: null },
      } as const
      // The mint belongs to a principal the round recorded.
      const planted = fact('seed', 0, 'owner', ['GET', NOTE], ok({ title: 'Plan' }))
      return settledOf({ ...s, facts: [planted, ...facts], canaries: [canary] })
    }
    assert.equal(settledFrom(team('calm seas'), team(MINT)), 'disclosure')
    // A timeout before the write does not show that the mint was not there yet.
    assert.notEqual(settledFrom(TIMEOUT, team(MINT)), 'disclosure')
    // An error that names the mint after the write still discloses it.
    const named = ok({ data: null, errors: [{ message: `${MINT} is locked` }] })
    assert.equal(settledFrom(team('calm seas'), named), 'disclosure')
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

const CUT_BLANK: Answer = { responseHeaders: CUT_MARK, responseBody: '' }
const IMAGE: Answer = {
  ...{ responseHeaders: { 'content-type': 'image/png' }, responseBody: '' },
  responseBinary: {
    bodyBase64: Buffer.from('89504e47ffd8', 'hex').toString('base64'),
    truncated: false,
  },
}
const page = (body: string): Answer => ({
  ...{ responseHeaders: { 'content-type': 'text/html' }, responseBody: body },
})

describe('what a read shows, by kind', () => {
  const nested = (depth: number): unknown =>
    Array.from({ length: depth }).reduce<unknown>(inner => ({ inner }), 'x')
  const cases: readonly (readonly [string, Answer, string])[] = [
    ['a record', ok({ title: 'Plan' }), 'state'],
    ['an empty list', ok({ items: [] }), 'state'],
    ['an untyped REST error', ok({ error: 'try again' }), 'state'],
    ['a cut answer', CUT_BLANK, 'cut_off'],
    ['an image', IMAGE, 'undecodable'],
    ['an answer that nests too deep', ok(nested(40)), 'too_deep'],
    ['the same, recorded as JSON', { responseJson: nested(40) }, 'too_deep'],
    ['a list longer than the host walks', ok(Array.from({ length: 5000 }, () => 1)), 'cut_off'],
    ['a blank answer', { responseBody: '' }, 'no_text'],
    ['a page without words', page('<html><body></body></html>'), 'no_text'],
    ['no body on record', {}, 'not_recorded'],
  ]
  for (const [name, answer, expected] of cases)
    test(`${name}: ${expected}`, () => {
      const shown = stateLeavesOf(fact('r', 1, 'owner', ['GET', NOTE], answer))
      assert.equal(shown.kind === 'unread' ? shown.why : shown.kind, expected)
    })
})

describe('an answer to a multiplexed call', () => {
  const RPC = { jsonrpc: '2.0', id: 1 }
  const error = { code: -32000, message: 'busy' }
  const ENTRIES = [{ id: 'doc-1' }]
  const kindOf = (path: string, sent: unknown, answer: unknown): string => {
    const over = { requestHeaders: JSON_TYPE, requestBody: JSON.stringify(sent), ...ok(answer) }
    return stateLeavesOf(fact('r', 1, 'owner', ['POST', path], over)).kind
  }
  const rpc = (answer: unknown) => kindOf('/rpc', { ...RPC, method: 'docs/list' }, answer)
  const gql = (answer: unknown) => kindOf('/graphql', { query: READ }, answer)
  test('only errors: no state', () => {
    assert.equal(rpc({ ...RPC, error }), 'no_state')
    assert.equal(gql({ errors: [error] }), 'no_state')
    assert.equal(gql({ data: { team: null }, errors: [error] }), 'no_state')
    assert.equal(gql({ data: null, errors: [error], extensions: { cost: 1 } }), 'no_state')
  })
  test('data, beside an error or outside the envelope of the protocol: state', () => {
    assert.equal(rpc({ ...RPC, result: { entries: ENTRIES } }), 'state')
    assert.equal(rpc({ entries: ENTRIES }), 'state')
    assert.equal(rpc({ entries: ENTRIES, error }), 'state')
    assert.equal(rpc({ entries: ENTRIES, error: { code: 403, message: 'no' } }), 'state')
    assert.equal(gql({ entries: ENTRIES }), 'state')
    assert.equal(gql({ entries: ENTRIES, errors: [error] }), 'state')
    assert.equal(gql({ data: { team: { id: 7 } }, errors: [error] }), 'state')
  })
})

describe('4. the answer of a write', () => {
  const removal = (answer: Answer): KisFact => fact('d', 1, 'owner', ['DELETE', NOTE], answer)

  test('a DELETE only takes away when its whole answer says so', () => {
    for (const answer of [{ status: 204 }, { responseBody: '' }, ok({ id: 7 })])
      assert.equal(isRevocationReceipt(removal(answer)), true)
    const cutValues = { responseHeaders: CUT_MARK, responseBody: '{"id":7}' }
    for (const answer of [CUT_BLANK, cutValues, IMAGE, page('<p>Done</p>')])
      assert.equal(isRevocationReceipt(removal(answer)), false)
  })

  test('a page says what an id is only when it was read whole', () => {
    const ID = 'doc-81f3a9c2'
    const link = `<a href="/docs/${ID}">Plan</a>`
    const read = fact('r', 2, 'member', ['GET', `/docs/${ID}`], ok({ title: 'Plan' }))
    const isAddress = (answer: Answer): boolean =>
      isRecordAddressing(fact('l', 1, 'member', ['GET', '/docs'], answer), read, [ID])
    assert.equal(isAddress(page(link)), true)
    assert.equal(isAddress(ok([{ id: ID }])), true)
    assert.equal(isAddress(page(`${link}<p>\uFFFD</p>`)), false)
    const cut = { responseHeaders: { 'content-type': 'text/html', [BROKER_CUT_MARK_HEADER]: '1' } }
    assert.equal(isAddress({ ...page(link), ...cut }), false)
  })

  const ROLES = '/api/roles'
  const making = (answer: Answer): KisFact =>
    fact('g', 1, 'owner', ['POST', ROLES], { status: 201, ...answer })

  test('an unread answer does not say that nothing was made', () => {
    assert.deepEqual(madeIdsOf(making(ok({ id: 'r-1' }))), { kind: 'read', ids: ['r-1'] })
    assert.deepEqual(madeIdsOf(making({ responseBody: '' })), { kind: 'read', ids: [] })
    assert.deepEqual(madeIdsOf(making(CUT_BLANK)), { kind: 'unread', why: 'cut_off' })
    assert.deepEqual(madeIdsOf(making(IMAGE)), { kind: 'unread', why: 'undecodable' })
  })

  test('it never turns a grant into the making of an empty role', () => {
    const probe = fact('probe', 2, 'member', ['GET', NOTE], ok({ title: 'Plan' }))
    const isGrant = (answer: Answer): boolean => {
      const write = making(answer)
      const round = {
        inRound: () => true,
        isBefore: (a: KisFact, b: KisFact) => (a.seq ?? 0) < (b.seq ?? 0),
      }
      return authorityGrantReaderOf(exportSnapshotOf([write, probe], 'probe'), probe, round)(write)
    }
    assert.equal(isGrant(ok({ id: 'r-1' })), false)
    const cutId = { responseHeaders: CUT_MARK, responseBody: '{"id":"r-1"}' }
    for (const answer of [CUT_BLANK, cutId, IMAGE]) assert.equal(isGrant(answer), true)
  })
})
