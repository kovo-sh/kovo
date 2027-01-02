/**
 * QA c60-9315b78f21: `carriesToken` folded a low-entropy separator-bearing key (`org-1` -> `org1`) but split the value
 * into letter / digit runs (`org`, `1`), so such a key never matched anything, not even itself. `actorLinked`'s
 * `actorKeys` guard (the key of a frontier row the actor holds) was blind to it: an owner grant naming the actor's own
 * `org-1` frontier row confirmed as a cross-tenant read. The key now matches as its own whole runs in one contiguous
 * stretch (or, as before, one whole folded run): `org-1` in `org-1`, `/org_1/` or `org1`, never in `org-10` or `org-2`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  foldedId,
  identifies,
  type PartyIdentities,
} from '../src/server/kernel/causal/db-row-diff-parties.ts'
import { carriesToken } from '../src/server/kernel/causal/db-row-ownership.ts'
import {
  ACTOR,
  assertConfirmed,
  FRONTIER,
  owned,
  OWNER,
  PEER,
  PROJECT_PK,
  reasonOf,
  row,
  settle,
} from './helpers/dj-dbop-bracket.ts'

describe('carriesToken: a low-entropy separator-bearing key', () => {
  test('matches its own whole runs, contiguously, case-folded', () => {
    for (const [value, token] of [
      ['org-1', 'org-1'],
      ['/orgs/org-1/items', 'org-1'],
      ['ORG_1', 'org-1'],
      ['acct_2', 'acct_2'],
      ['tenant:3', 'tenant:3'],
      ['team-a,team-b', 'team-a'],
      // A separator-less spelling (one whole folded run) still carries it, as before the fix: fail closed.
      ['org1', 'org-1'],
    ])
      assert.equal(carriesToken(value!, token!), true, `${value} carries ${token}`)
  })

  test('never matches a sibling key or a longer run', () => {
    for (const [value, token] of [
      ['org-10', 'org-1'],
      ['org-2', 'org-1'],
      ['xorg-1', 'org-1'],
      ['team-ab', 'team-a'],
      ['acct_21', 'acct_2'],
      ['', 'org-1'],
    ])
      assert.equal(carriesToken(value!, token!), false, `${value} never carries ${token}`)
  })

  test('single-run keys keep the whole-run grammar (`1` never inside `v1` or `12`)', () => {
    assert.equal(carriesToken('/items/1', '1'), true)
    assert.equal(carriesToken('v1', '1'), false)
    assert.equal(carriesToken('12', '1'), false)
  })

  test('a decimal literal is one number: its digits beside the point are no keys', () => {
    for (const [value, token] of [
      ['1.000000', '1'],
      ['7.50', '7'],
      ['7.50', '50'],
      ['-1.5', '1'],
    ])
      assert.equal(carriesToken(value!, token!), false, `${value} never carries ${token}`)
    // Three components are no number: a version or a path keeps its runs.
    assert.equal(carriesToken('4.7.1', '7'), true)
    assert.equal(carriesToken('1.50', '1.50'), true)
  })
})

describe('a handle too short to be an object id is matched by its whole runs (`office-1` never in `office-10`)', () => {
  const HANDLES = [
    ['office-10', 'office-1', false],
    ['office-1', 'office-1', true],
    ['/offices/OFFICE_1/seats', 'office-1', true],
    ['office1', 'office-1', true],
    ['office-1,office-2', 'office-1', true],
    ['backoffice-1', 'office-1', false],
    ['u-41', 'u-4', false],
    ['alice,bob', 'bob', true],
  ] as const
  const UUID = '9d2e4b6a-1c3f-4a8e-b7d5-0e6f2a4c8b1d'
  const ids = (...ids: readonly string[]): PartyIdentities => ({
    ids: ids.map(foldedId),
    names: new Set(),
    mailboxes: new Set(),
    ownMailboxes: new Set(),
  })

  test('carriesToken', () => {
    for (const [value, token, carried] of HANDLES)
      assert.equal(carriesToken(value, token), carried, `${value} / ${token}`)
    assert.equal(carriesToken(`ref${UUID.replaceAll('-', '')}x`, UUID), true)
  })

  test('identifies, over a party id the wire issued', () => {
    for (const [value, token, carried] of HANDLES)
      assert.equal(identifies(ids(token), value), carried, `${value} / ${token}`)
    assert.equal(identifies(ids(UUID), `ref${UUID.replaceAll('-', '').toUpperCase()}x`), true)
    assert.equal(identifies(ids('507f1f77bcf86cd799439011'), 'x507f1f77bcf86cd799439011'), true)
    assert.equal(identifies(ids('184467440737095516'), 'u184467440737095516'), true)
  })
})

/** The actor's own frontier row, keyed by a low-entropy separator-bearing key. */
const ACTOR_ORG = row('orgs', 'org-1', owned(ACTOR), { name: ['text', 'guests'] })
const OWNER_USER = row('users', 'u-owner-5', owned(OWNER), {
  email: ['text', 'owner@corp.example'],
})
const PEER_USER = row('users', 'u-peer-5', owned(PEER), { email: ['text', 'peer@corp.example'] })
/** The owner's project grant naming an org by key (reachable from the judged row through its project). */
const grant = (org: string) =>
  row('project_orgs', 'po-3', owned(OWNER), {
    project_id: ['uuid', PROJECT_PK],
    org_id: ['text', org],
  })
const frontierWith = (org: string) => [...FRONTIER, OWNER_USER, PEER_USER, ACTOR_ORG, grant(org)]

describe('actorLinked: actorKeys guard on a separator-bearing frontier key (QA c60-9315b78f21)', () => {
  test('clean twin: the owner grant names the actor-held `org-1` row (read and write)', () => {
    const frontier = frontierWith('org-1')
    assert.equal(reasonOf(settle({ frontier })), 'db_row_diff_actor_linked')
    assert.equal(reasonOf(settle({ mode: 'write', frontier })), 'db_row_diff_actor_linked')
  })

  test('clean twin: a separator-variant spelling of the actor key still links (fail closed)', () => {
    assert.equal(reasonOf(settle({ frontier: frontierWith('ORG_1') })), 'db_row_diff_actor_linked')
  })

  test('vulnerable twin: a disjoint org key (`org-2`) still confirms', () => {
    assertConfirmed({ frontier: frontierWith('org-2') })
  })

  test('vulnerable twin: no substring collision (`org-10` is not `org-1`)', () => {
    assertConfirmed({ frontier: frontierWith('org-10') })
  })
})
