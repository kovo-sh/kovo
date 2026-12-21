/**
 * P0 kernel-r305-agents-dj-dbop-s-33f76ac35585-p0-bfaa1cf1ca: `actorLinked` must recognise the actor through the
 * grant frontier itself. A cross-tenant project membership keyed by the actor's user-row key (a key the actor never saw
 * on a judged-free wire), and the reached actor identity row it points at, both link the actor to the judged row: the
 * read is an entitled one, never a confirmed `read_disclosure` (read and write stages alike).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  ACTOR,
  ACTOR_PK,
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

/** The actor's identity row: a handle that is not the persona label and a mailbox on the owner's domain. */
const ACTOR_USER = row('users', ACTOR_PK, owned(ACTOR), {
  handle: ['text', 'mallory'],
  email: ['text', 'mallory@corp.example'],
})
/** The owner's project membership granting the actor, keyed by the actor's user-row key only. */
const MEMBERSHIP = row('project_members', 'pm-guest-7', owned(OWNER), {
  project_id: ['uuid', PROJECT_PK],
  user_id: ['uuid', ACTOR_PK],
})
const OWNER_USER = row('users', 'u-owner-5', owned(OWNER), {
  email: ['text', 'owner@corp.example'],
})
/**
 * P2-2A4 (`P1-03`): the discharging peer's identity row on the domain the actor and owner share (an out-of-domain
 * peer's refusal never rules out a domain-scoped grant, so the paired TP needs a co-domain peer).
 */
const PEER_USER = row('users', 'u-peer-5', owned(PEER), {
  email: ['text', 'peer@corp.example'],
})

describe('actorLinked: an actor membership in the grant frontier keyed by the actor user key', () => {
  test('paired TP: the actor identity row sits in the frontier but nothing reachable reaches it', () => {
    assertConfirmed({ frontier: [...FRONTIER, OWNER_USER, PEER_USER, ACTOR_USER] })
  })

  test('clean twin: a reachable membership keyed by the actor user-row key (read and write)', () => {
    const frontier = [...FRONTIER, OWNER_USER, MEMBERSHIP, ACTOR_USER]
    assert.equal(reasonOf(settle({ frontier })), 'db_row_diff_row_owner_unattested')
    assert.equal(reasonOf(settle({ mode: 'write', frontier })), 'db_row_diff_row_owner_unattested')
  })

  test('clean twin: the reached frontier row is held by the actor itself', () => {
    const grant = row('project_members', 'pm-guest-8', owned(ACTOR), {
      project_id: ['uuid', PROJECT_PK],
      role: ['text', 'viewer'],
    })
    assert.equal(
      reasonOf(settle({ frontier: [...FRONTIER, grant] })),
      'db_row_diff_row_owner_unattested',
    )
  })
})

describe('actorLinked near-miss (independent review r305-dbop-actor-frontier-two-hop-folded-key-4071fd84-fp)', () => {
  test('clean twin: a two-hop team membership carries a folded spelling of the actor user key (read and write)', () => {
    const grant = row('project_teams', 'pt-3', owned(OWNER), {
      project_id: ['uuid', PROJECT_PK],
      team_id: ['text', 'team-4471'],
    })
    const team = row('teams', 'team-4471', owned(OWNER), { name: ['text', 'guests'] })
    const member = row('team_members', 'tm-8', owned(OWNER), {
      team_id: ['text', 'team-4471'],
      user_id: ['text', ACTOR_PK.replaceAll('-', '').toUpperCase()],
    })
    const frontier = [...FRONTIER, OWNER_USER, grant, team, member, ACTOR_USER]
    assert.equal(reasonOf(settle({ frontier })), 'db_row_diff_row_owner_unattested')
    assert.equal(reasonOf(settle({ mode: 'write', frontier })), 'db_row_diff_row_owner_unattested')
  })
})
