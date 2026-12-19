/**
 * DJ-K2 G1a: the secondary-FK oracle's structural legs over the host's verbatim `fkLeafPath`
 * (`src/server/kernel/support/secondary-fk-leaf.ts`). No key vocabulary is read: every positive below has a rejecting
 * twin that differs only in record shape or value placement, never in a key name the legacy wordlists knew.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  anchorFkColumns,
  baselineHoldsAnalog,
  fkLeafPathOf,
  objectReadbackCarries,
  probeCarriesFkLeaf,
  recordBindsFkLeaf,
  type FkLeafPath,
} from '../src/server/kernel/support/secondary-fk-leaf.ts'
import { isValidBaselineObjectId } from '../src/server/kernel/support/value-provenance.ts'

const V = 'team_a_5c1e93d7a2'
const V2 = 'team_a_8f04b6e1c3'
const B = 'team_b_2d7a40c9f6'
const CANARY = 'kovo_tc_3e9b1f7c5a2d4806b9e1c3a5f7d20b64'
const path = (s: string): FkLeafPath => {
  const p = fkLeafPathOf(s)
  assert.ok(p, s)
  return p
}

describe('fkLeafPath grammar', () => {
  it('admits dotted key paths and refuses error envelopes and non-paths', () => {
    assert.deepEqual(fkLeafPathOf('task.team_id'), ['task', 'team_id'])
    for (const bad of ['', 'errors.team_id', 'team id', '.team_id', 'a.b.c.d.e.f.g'])
      assert.equal(fkLeafPathOf(bad), null, bad)
  })
})

describe('probe leg: the FK id sits at the whole fkLeafPath', () => {
  const json = 'literal' as const
  it('binds the exact path (key fold: case, `_`, `-`) and refuses the id under any other path', () => {
    assert.equal(probeCarriesFkLeaf({ title: CANARY, team_id: V }, path('team_id'), V, json), true)
    assert.equal(probeCarriesFkLeaf({ teamId: V }, path('team_id'), V, json), true)
    assert.equal(probeCarriesFkLeaf({ task: { team_id: V } }, path('task.team_id'), V, json), true)
    assert.equal(probeCarriesFkLeaf({ note: V, team_id: B }, path('team_id'), V, json), false)
    assert.equal(probeCarriesFkLeaf({ team_id: V }, path('task.team_id'), V, json), false)
  })
})

describe('attach leg: ONE readback record binds the FK and owns the canary', () => {
  const NONE = { tasks: [] }
  const binds = (data: unknown, p: string, before: unknown = NONE): boolean =>
    recordBindsFkLeaf(data, before, path(p), V, CANARY)
  it('binds a flat, relation-object, ORM-wrapped and to-many record', () => {
    assert.equal(binds({ tasks: [{ title: CANARY, team_id: V }] }, 'team_id'), true)
    assert.equal(binds({ title: CANARY, team: { id: V } }, 'team.id'), true)
    assert.equal(binds({ title: CANARY, parent: { id: V } }, 'data.parent.connect.id'), true)
    assert.equal(binds({ title: CANARY, team_ids: [B, V] }, 'team_ids'), true)
  })
  it('refuses echo containers the probe never wrote, listed children and nested own records', () => {
    assert.equal(binds({ team_id: V, items: [{ title: CANARY, team_id: B }] }, 'team_id'), false)
    assert.equal(binds({ team_id: V, latest: { title: CANARY, team_id: B } }, 'team_id'), false)
    assert.equal(binds({ title: CANARY, team_id: B, note: V }, 'team_id'), false)
    for (const echo of [{ rejectedConnect: { id: V } }, { metadata: { parent: { id: V } } }])
      assert.equal(binds({ title: CANARY, parent: null, ...echo }, 'data.parent.connect.id'), false)
  })
  it('a settled row of the relation in the before readback demands a key-shape twin', () => {
    const before = { tasks: [{ id: 't0', title: 'old', team_id: B }] }
    assert.equal(
      binds({ tasks: [{ id: 't1', title: CANARY, team_id: V }] }, 'team_id', before),
      true,
    )
    const pending = { tasks: [{ id: 't1', title: CANARY, team_id: V, approval: 'x' }] }
    assert.equal(binds(pending, 'team_id', before), false)
  })
})

describe('R3-05 P0: a same-shape pending / unapproved row is never a persisted attach or child', () => {
  const binds = (data: unknown, before: unknown): boolean =>
    recordBindsFkLeaf(data, before, path('team_id'), V, CANARY)
  const row = (id: string, team: string, note: string, state: Record<string, unknown>) => ({
    id,
    team_id: team,
    note,
    ...state,
  })
  it('attach: a pending / unapproved membership twin of a settled sibling refuses; the settled control binds', () => {
    for (const [settled, pending] of [
      [{ status: 'active' }, { status: 'pending' }],
      [{ approvalState: 'approved' }, { approvalState: 'proposed' }],
      [{ approved: true }, { approved: false }],
    ] as const) {
      const before = { memberships: [row('m0', B, 'own', settled)] }
      const after = (s: Record<string, unknown>) => ({
        memberships: [row('m0', B, 'own', settled), row('m1', V, CANARY, s)],
      })
      assert.equal(binds(after(pending), before), false, JSON.stringify(pending))
      assert.equal(binds(after(settled), before), true, JSON.stringify(settled))
    }
    assert.equal(
      binds({ memberships: [row('m1', V, CANARY, { status: 'pending' })] }, { memberships: [] }),
      false,
    )
    const relationPending = { title: CANARY, team: { id: V, status: 'requested' } }
    assert.equal(recordBindsFkLeaf(relationPending, {}, path('team.id'), V, CANARY), false)
  })
  it('owner readback: an inbox child twin of an earlier pending request refuses; a settled child credits', () => {
    const req = (id: string, msg: string, status: string) => ({
      id,
      user: 'usr_b_2d7a40c9f6',
      msg,
      status,
    })
    const before = { requests: [req('r0', 'hello', 'pending')] }
    const after = (status: string) => ({
      requests: [req('r0', 'hello', 'pending'), req('r1', CANARY, status)],
    })
    assert.equal(objectReadbackCarries(after('pending'), before, V, CANARY), false)
    assert.equal(objectReadbackCarries(after('active'), before, V, CANARY), true)
    const withFk = (status: string) => ({ requests: [{ team_id: V, msg: CANARY, status }] })
    assert.equal(objectReadbackCarries(withFk('invited'), before, V, CANARY), false)
    assert.equal(objectReadbackCarries(withFk('active'), before, V, CANARY), true)
  })
})

describe('anchor witness and attacker analog', () => {
  const p = path('task.team_id')
  const cols = (data: unknown, id = V) =>
    anchorFkColumns(data, p, id, 'org-a', isValidBaselineObjectId).bound.map(c => c.join('.'))
  it('own row: a total, pairwise-distinct column of a >= 2-row listing', () => {
    assert.deepEqual(
      cols({
        teams: [
          { id: V, name: 'Alpha' },
          { id: V2, name: 'Ops' },
        ],
      }),
      ['id'],
    )
    assert.deepEqual(
      cols({
        teams: [
          { id: V, name: 'Alpha' },
          { id: V, name: 'Ops' },
        ],
      }),
      [],
    )
    const rival = [
      { id: V, owner_ref: 'user_a_6f0b3d91c2' },
      { id: V2, owner_ref: 'user_a_0d5f28a6e4' },
    ]
    assert.deepEqual(cols({ teams: rival }), [])
  })
  it('a single object binds the anchor but is never a parent-collection (listed) witness', () => {
    const w = anchorFkColumns(
      { team: { id: V, org: 'org-a' } },
      p,
      V,
      'org-a',
      isValidBaselineObjectId,
    )
    assert.deepEqual([w.bound.length > 0, w.listed.length], [true, 0])
  })
  it('owner-attributed row: the victim tenant handle as a value beside its only entity id', () => {
    assert.deepEqual(cols({ teams: [{ id: V, org: 'org-a', name: 'Alpha' }] }), ['id'])
    assert.deepEqual(cols({ teams: [{ id: V, name: 'Alpha' }] }), [])
    assert.deepEqual(cols({ teams: [{ id: V, org: 'org-a', ref: 'user_a_6f0b3d91c2' }] }), [])
  })
  it('FK reference: a victim record holds the id at a suffix of fkLeafPath', () => {
    assert.deepEqual(cols({ tasks: [{ id: 'task_a_1', team_id: V }] }), ['teamid'])
  })
  it('analog: only a listing of the attacker own ids, disjoint from the anchor, witnesses absence', () => {
    const anchor = { teams: [{ id: V }, { id: V2 }] }
    const c = anchorFkColumns(anchor, p, V, 'org-a', isValidBaselineObjectId).listed
    const ok = (base: unknown) => baselineHoldsAnalog(base, anchor, c, isValidBaselineObjectId)
    assert.equal(ok({ teams: [{ id: B }] }), true)
    assert.equal(ok({ id: B }), false)
    assert.equal(ok({ teams: [{ id: B }, { id: V2 }] }), false)
    assert.equal(ok({ teams: [{ id: '1734012345678' }] }), false)
  })
})
