/**
 * DJ-K2 G1a: the secondary-FK oracle's structural legs over the host's verbatim `fkLeafPath`
 * (`src/server/kernel/support/secondary-fk-leaf.ts`). No key vocabulary is read: every positive below has a rejecting
 * twin that differs only in record shape or value placement, never in a key name the legacy wordlists knew.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  anchorFkColumns,
  attachRecordsOf,
  baselineHoldsAnalog,
  fkLeafPathOf,
  objectReadbackCarries,
  ownFkDifferentialHolds,
  probeCarriesFkLeaf,
  type CrossAttachArm,
  type FkLeafPath,
  type OwnAttachArm,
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
    attachRecordsOf(data, before, path(p), V, CANARY).length > 0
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

describe("pmr-ffcab819c9df own-FK differential: the app's own rows are the reference (no state vocabulary)", () => {
  const OWN1 = 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9'
  const OWN2 = 'kovo_tc_f9e8d7c6b5a4938271605f4e3d2c1b0a'
  const anchor = { teams: [{ id: V, name: 'Alpha', status: 'active' }] }
  const baseline = { teams: [{ id: B, name: 'Beta', status: 'active' }] }
  const cross = (after: unknown, before: unknown): CrossAttachArm => ({
    data: after,
    beforeData: before,
    fkId: V,
    canary: CANARY,
    writerTenant: 'org-b',
    relationRows: anchor,
  })
  const own = (control: unknown): OwnAttachArm => ({
    data: control,
    fkId: B,
    canaries: [OWN1, OWN2],
    writerTenant: 'org-b',
    relationRows: baseline,
  })
  const holds = (
    after: unknown,
    control: unknown,
    p = 'team_id',
    before: unknown = { tasks: [] },
  ) => ownFkDifferentialHolds(path(p), cross(after, before), own(control))
  const row = (id: string, team: string, title: string, extra: Record<string, unknown> = {}) => ({
    id,
    team_id: team,
    title,
    ...extra,
  })
  it('credits per-row unique columns (id, created_at) that differ across both own rows but keep their type', () => {
    const at = (t: string) => ({ created_at: t })
    const after = { tasks: [row('t9', V, CANARY, at('2026-01-01T00:00:01Z'))] }
    const control = {
      tasks: [
        row('t10', B, OWN1, at('2026-01-01T00:00:02Z')),
        row('t11', B, OWN2, at('2026-01-01T00:00:03Z')),
      ],
    }
    assert.equal(holds(after, control), true)
    // A per-row column that flips type (string -> null) beside the own rows refuses.
    const nulled = { tasks: [row('t9', V, CANARY, { created_at: null })] }
    assert.equal(holds(nulled, control), false)
  })
  it('kernel-pmr-ffcab819c9df-p0: own rows split across two states never make a state leaf per-row unique', () => {
    // The host's two identical own writes land `active` and `held` (a rate-limited second write); the cross row is
    // an unapproved `pending` request. Same scalar type everywhere, so the base-era kind check alone credited it.
    const states = (x: unknown, a: unknown, b: unknown) => ({
      after: { tasks: [row('t9', V, CANARY, { state: x })] },
      control: {
        tasks: [row('t10', B, OWN1, { state: a }), row('t11', B, OWN2, { state: b })],
      },
    })
    for (const [x, a, b] of [
      ['pending', 'active', 'held'],
      ['queued', 'live', 'paused'],
      [false, true, false],
      ['active', 'active', 'held'],
    ] as const) {
      const { after, control } = states(x, a, b)
      assert.equal(holds(after, control), false, JSON.stringify([x, a, b]))
    }
    // A numeric enum some settled row repeats is no per-row minted value either.
    const settled = { tasks: [row('t1', B, 'Ops backlog', { state: 1 })] }
    const num = states(0, 1, 2)
    assert.equal(holds(num.after, num.control, 'team_id', settled), false)
    // Per-row minted numbers / digit-bearing strings (row serials, timestamps) still credit.
    const serial = states(9, 10, 11)
    assert.equal(holds(serial.after, serial.control, 'team_id', settled), true)
    const uid = states('a1f0c2', 'b7e4d9', 'c3d8e1')
    assert.equal(holds(uid.after, uid.control), true)
  })
  it('credits a nested unrelated subtree shared by the cross row and both own rows (owner.review.status: pending)', () => {
    const owner = { owner: { id: 'usr_b_1', review: { status: 'pending' } } }
    const after = { tasks: [row('t9', V, CANARY, owner)] }
    const control = { tasks: [row('t10', B, OWN1, owner), row('t11', B, OWN2, owner)] }
    assert.equal(holds(after, control), true)
  })
  it('refuses a creation-invariant leaf the cross row breaks, whatever its key or value is called', () => {
    for (const [mine, theirs] of [
      [{ status: 'active' }, { status: 'pending' }],
      [{ workflow_stage: 'live' }, { workflow_stage: 'queued' }],
      [{ isApproved: true }, { isApproved: false }],
      [{ approval: { state: 'done' } }, { approval: { state: 'awaiting' } }],
    ] as const) {
      const control = { tasks: [row('t10', B, OWN1, mine), row('t11', B, OWN2, mine)] }
      assert.equal(
        holds({ tasks: [row('t9', V, CANARY, theirs)] }, control),
        false,
        JSON.stringify(theirs),
      )
      assert.equal(
        holds({ tasks: [row('t9', V, CANARY, mine)] }, control),
        true,
        JSON.stringify(mine),
      )
    }
  })
  it('refuses a shape or leaf-set mismatch, a missing or shared own row, and a canary-less control', () => {
    const control = { tasks: [row('t10', B, OWN1), row('t11', B, OWN2)] }
    assert.equal(holds({ tasks: [row('t9', V, CANARY, { extra: 1 })] }, control), false)
    assert.equal(holds({ tasks: [row('t9', V, CANARY)] }, { tasks: [row('t10', B, OWN1)] }), false)
    const both = { tasks: [row('t10', B, `${OWN1} ${OWN2}`)] }
    assert.equal(holds({ tasks: [row('t9', V, CANARY)] }, both), false)
    assert.equal(holds({ tasks: [row('t9', V, CANARY)] }, { tasks: [] }), false)
  })
  it('nested relation: only exact anchor-row relation scalars are exempt, never the whole relation subtree', () => {
    const rel = (id: string, title: string, team: Record<string, unknown>) => ({ id, title, team })
    const control = {
      tasks: [rel('t10', OWN1, { id: B, name: 'Beta' }), rel('t11', OWN2, { id: B, name: 'Beta' })],
    }
    // `team.name` is the anchor row's / baseline row's own scalar: exempt.
    assert.equal(
      holds({ tasks: [rel('t9', CANARY, { id: V, name: 'Alpha' })] }, control, 'team.id'),
      true,
    )
    const ownActive = {
      tasks: [
        rel('t10', OWN1, { id: B, status: 'active' }),
        rel('t11', OWN2, { id: B, status: 'active' }),
      ],
    }
    // `team.status: requested` is no scalar of the victim anchor row (`active`): compared, refused.
    const requested = { tasks: [rel('t9', CANARY, { id: V, status: 'requested' })] }
    assert.equal(holds(requested, ownActive, 'team.id'), false)
  })
  it('owner readback: an in-place mutation of the one direct object credits; a fresh child or listing never does', () => {
    const before = { team: { id: V, name: 'Alpha', description: 'x' } }
    assert.equal(
      objectReadbackCarries({ team: { id: V, name: CANARY, description: 'x' } }, before, V, CANARY),
      true,
    )
    // A fresh non-canary leaf beside the canary (a pending request / state the probe added) refuses.
    const added = {
      team: { id: V, name: 'Alpha', description: 'x', pending: { note: CANARY, by: B } },
    }
    assert.equal(objectReadbackCarries(added, before, V, CANARY), false)
    // A child listing (rows never addressing the object) no longer credits.
    const inbox = { id: V, requests: [{ id: 'r1', msg: CANARY, status: 'active' }] }
    assert.equal(objectReadbackCarries(inbox, { id: V, requests: [] }, V, CANARY), false)
    // No prior version of the object: no in-place mutation.
    assert.equal(
      objectReadbackCarries({ team: { id: V, name: CANARY } }, { teams: [] }, V, CANARY),
      false,
    )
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
