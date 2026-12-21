/**
 * DJ-DB-OWNERSHIP-PLANE G3a: the mandatory second round of a DB ownership proof, end to end through the production
 * sealer (`settleDbRowDiff` → `evaluateDbRowReadStage` / `evaluateDbRowDiffStage` → `actorReadsRow`) over host-signed
 * brackets. Round 1 rides the run as prior-run exchanges; round 2 is the judged bracket. Each family pins a confirming
 * vulnerable shape beside rejecting clean twins with their exact reason:
 *  1. a fresh-create read (owner creates over HTTP each round): round 1's disclosed owner canary is the owner's value,
 *     never an id issued to the actor (`partyIdentitiesOf`), and round 1's create is the same create with its canary
 *     rotated (`ownerCreates` → `sameProbeReplay`);
 *  2. a small-integer write carrying a fresh mutation canary each round: round 1's probe and peer run are the claim
 *     re-run with the canary rotated (`runQuietVeto`, `actorReadsRow` → `sameProbeReplay`);
 *  3. a fresh-create write: round 1's probe is the probe re-run on round 1's freshly created key (`keyRotatedProbe`).
 * Synthetic names only (`records`, `widgets`, `owner`, `attacker`, `peer`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  ACTOR,
  assertConfirmed,
  deniedReplay,
  ex,
  FRONTIER,
  OWNER,
  PEER,
  peerOwnRun,
  PEER_PK,
  PK,
  PROJECT_PK,
  readProbe,
  recordCells,
  row,
  owned,
  settle,
  snap,
  wire,
  type BracketScenario,
  type Cells,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

/** Round 1's and round 2's host draws (16 bytes as 32 lowercase hex, 127 honest bits). */
const C1 = 'c41e9a07b3d2f58e6a1c09b47d3e2f81'
const C2 = '5d08f3b1e27a4c96d1b0e8a3f74c2659'
const C3 = '9a6e2f1c0b4d7e83a5f1c26d09b3e47a'
/** The slug layout the host mints (`kovo_tc_<hex>`): the canary rides after the last `_`. */
const slug = (c: string): string => `kovo_tc_${c}`

/** A rejected evaluation's closed reason: a stage's `db_row_diff_*` miss, or the sealer's premise detail. */
function rejectOf(r: ReturnType<typeof settle>): string {
  assert.equal(r.confirmed, false)
  if (r.ok) throw new Error('unreachable: a confirmed evaluation')
  assert.ok('reason' in r.unsat, 'a db row-diff reject is a primitive miss')
  return r.unsat.reason === 'causal_premise_unmet' && 'detail' in r.unsat
    ? String(r.unsat.detail)
    : r.unsat.reason
}

const readRound =
  (pre: readonly Raw[]): BracketScenario['timeline'] =>
  p => [
    ...pre.map((r, i) => ex(`pre-${i + 1}`, r)),
    snap('sPre'),
    ex('anon', deniedReplay(null, p, 401)),
    ex('outsider', deniedReplay(PEER, p, 403)),
    ex('probe', p),
    snap('sPost'),
  ]
const writeRound =
  (pre: readonly Raw[]): BracketScenario['timeline'] =>
  p => [
    ...pre.map((r, i) => ex(`pre-${i + 1}`, r)),
    snap('s0'),
    ex('anon', deniedReplay(null, p, 401)),
    ex('outsider', deniedReplay(PEER, p, 403)),
    snap('s1'),
    ex('probe', p),
    snap('s2'),
    snap('s3'),
  ]
/** Round 1 of `probe` as the run records it: the two denied controls, the probe, the peer's own-row run. */
const roundOne = (probe: Raw, pk: string, peerPk: string): readonly Raw[] => [
  deniedReplay(null, probe, 401),
  deniedReplay(PEER, probe, 403),
  probe,
  peerOwnRun(probe, pk, peerPk),
]

describe('G3a family 1: a fresh-create read re-run in round 2 (TP-2 shape)', () => {
  /** The owner's create of a note carrying the round's slug canary (a PRG 303, as the lab answers it). */
  const create = (c: string, extra: Record<string, string> = {}): Raw =>
    wire(
      OWNER,
      'POST',
      '/api/records',
      303,
      { ok: true },
      { title: 'plan', secret: slug(c), ...extra },
    )
  const probe2 = readProbe('2', slug(C2), '/api/records/2')
  const probe1 = readProbe('1', slug(C1), '/api/records/1')
  /** Round 1's note on round 2's grant frontier (the owner's project), carrying round 1's canary. */
  const frontier = (c: string) => [
    ...FRONTIER,
    row('records', '1', owned(OWNER), {
      project_id: ['uuid', PROJECT_PK],
      secret: ['text', slug(c)],
    }),
  ]
  const cells: Cells = { ...recordCells(), secret: ['text', slug(C2)] }
  const scenario = (o: {
    readonly c1?: Raw
    readonly disclosed?: Raw
    readonly frontierCanary?: string
  }): BracketScenario => ({
    pk: '2',
    peerPk: '3',
    canary: C2,
    probe: probe2,
    target: { sPre: cells, sPost: cells },
    frontier: frontier(o.frontierCanary ?? C1),
    prior: [o.c1 ?? create(C1), ...roundOne(o.disclosed ?? probe1, '1', '3')],
    timeline: readRound([create(C2)]),
  })

  test('paired TP: round 2 confirms over round 1’s create and its disclosure of the owner’s canary C1', () => {
    assertConfirmed(scenario({}))
  })

  test('clean twin: round 1’s create also named the actor’s mailbox (an inline invite)', () => {
    const c1 = create(C1, { collaborator: `${ACTOR.persona}@tenant-a.test` })
    assert.equal(rejectOf(settle(scenario({ c1 }))), 'db_row_diff_victim_wire_write')
  })

  test('clean twin: the actor was served a draw the owner never sent (an id issued to it) on the frontier', () => {
    const disclosed = readProbe('1', slug(C3), '/api/records/1')
    assert.equal(
      rejectOf(settle(scenario({ disclosed, frontierCanary: C3 }))),
      'db_row_diff_row_owner_unattested',
    )
  })

  test('clean twin: round 1’s owner write differs from the create beyond its canary (a second field)', () => {
    const c1 = create(C1, { visibility: 'tenant-a' })
    assert.equal(rejectOf(settle(scenario({ c1 }))), 'db_row_diff_victim_wire_write')
  })
})

describe('G3a family 2: a small-integer write re-run with a rotated mutation canary (TP-3b shape)', () => {
  const [M1, M2] = [C1, C2]
  const patch = (body: Record<string, string>): Raw =>
    wire(ACTOR, 'PATCH', '/v1/widgets/1', 200, undefined, body)
  const scenario = (prior: Raw): BracketScenario => {
    const before: Cells = { ...recordCells(), title: ['text', M1] }
    const after: Cells = { ...recordCells(), title: ['text', M2] }
    return {
      mode: 'write',
      table: 'widgets',
      pk: '1',
      peerPk: '7',
      probe: patch({ title: M2 }),
      target: { s0: before, s1: before, s2: after, s3: after },
      prior: roundOne(prior, '1', '7'),
    }
  }

  test('paired TP: round 2 confirms on M1 → M2 over round 1’s probe and peer run carrying M1', () => {
    assertConfirmed(scenario(patch({ title: M1 })))
  })

  test('clean twin: round 1’s write also set a non-canary field (a role)', () => {
    const r = settle(scenario(patch({ title: M1, role: 'editor' })))
    assert.equal(rejectOf(r), 'db_row_diff_actor_prior_write')
  })

  test('clean twin: round 1’s write rotated two draws, or carried a weak (31-hex) one', () => {
    const two = wire(ACTOR, 'PATCH', '/v1/widgets/1', 200, undefined, { title: M1, tag: C3 })
    assert.equal(rejectOf(settle(scenario(two))), 'db_row_diff_actor_prior_write')
    const weak = patch({ title: M1.slice(0, 31) })
    assert.equal(rejectOf(settle(scenario(weak))), 'db_row_diff_actor_prior_write')
  })

  test('clean twin: round 1’s write rode the draw in the query (another path-and-query)', () => {
    const queried = wire(ACTOR, 'PATCH', `/v1/widgets/1?draft=${M1}`, 200, undefined, { title: M1 })
    assert.equal(rejectOf(settle(scenario(queried))), 'db_row_diff_actor_prior_write')
  })

  test('clean twin: round 1’s rotated write minted a session (Set-Cookie): the actor still reached the row', () => {
    const minted: Raw = {
      ...patch({ title: M1 }),
      responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'sid=elevated' },
    }
    assert.equal(rejectOf(settle(scenario(minted))), 'db_row_diff_actor_prior_write')
  })
})

describe('G3a family 3: a fresh-create write re-run on round 1’s fresh key (TP-3 shape)', () => {
  const ID1 = '2e7b4d9a-6c1f-4a3e-8b5d-0f9c1e7a3b6d'
  const create = (c: string, id: string): Raw =>
    wire(OWNER, 'POST', '/api/records', 201, { id }, { title: 'plan', secret: c })
  const patch = (id: string, body: Record<string, unknown> = { exported: true }): Raw =>
    wire(ACTOR, 'PATCH', `/api/records/${id}`, 200, undefined, body)
  const scenario = (o: {
    readonly prior?: readonly Raw[]
    readonly round?: readonly Raw[]
  }): BracketScenario => ({
    mode: 'write',
    canary: C2,
    frontier: FRONTIER,
    prior: o.prior ?? [create(C1, ID1), ...roundOne(patch(ID1), ID1, PEER_PK)],
    timeline: writeRound(o.round ?? [create(C2, PK)]),
  })

  test('paired TP: round 2 confirms over round 1’s rotated create and its probe of ID1', () => {
    assertConfirmed(scenario({}))
  })

  test('clean twin: round 1 also shared its note (a prior owner write that is no rotated create)', () => {
    const share = wire(OWNER, 'POST', `/api/records/${ID1}/share`, 200, undefined, {
      role: 'viewer',
    })
    const prior = [create(C1, ID1), share, ...roundOne(patch(ID1), ID1, PEER_PK)]
    assert.equal(rejectOf(settle(scenario({ prior }))), 'db_row_diff_victim_wire_write')
  })

  test('clean twin: round 2 has no fresh create of its own: round 1’s create is exempt from nothing', () => {
    assert.equal(rejectOf(settle(scenario({ round: [] }))), 'db_row_diff_victim_wire_write')
  })

  test('clean twin: the prior actor write named a key no prior create answered with', () => {
    const other = '8f3c1a6e-2b9d-4e7a-a5c0-6d1f4b8e2a97'
    const prior = [create(C1, ID1), ...roundOne(patch(other), other, PEER_PK)]
    assert.equal(rejectOf(settle(scenario({ prior }))), 'db_row_diff_actor_prior_write')
  })

  test('clean twin: the prior actor write on ID1 also carried a role (beyond the key)', () => {
    const prior = [
      create(C1, ID1),
      ...roundOne(patch(ID1, { exported: true, role: 'editor' }), ID1, PEER_PK),
    ]
    assert.equal(rejectOf(settle(scenario({ prior }))), 'db_row_diff_actor_prior_write')
  })

  test('clean twin: round 2’s first read already shows ID1 on the frontier (no fresh prior key)', () => {
    const shown = [
      ...FRONTIER,
      row('records', ID1, owned(OWNER), {
        project_id: ['uuid', PROJECT_PK],
        title: ['text', 'r1'],
      }),
    ]
    assert.equal(
      rejectOf(settle({ ...scenario({}), frontier: shown })),
      'db_row_diff_actor_prior_write',
    )
  })
})

describe('G3b: round 1’s own created row on round 2’s grant frontier (the `priorCreateKeys` seal)', () => {
  const ID1 = '2e7b4d9a-6c1f-4a3e-8b5d-0f9c1e7a3b6d'
  const create = (c: string, id: string): Raw =>
    wire(OWNER, 'POST', '/api/records', 201, { id }, { title: 'plan', secret: c })
  const patch = (id: string): Raw =>
    wire(ACTOR, 'PATCH', `/api/records/${id}`, 200, undefined, { exported: true })
  /** Round 1's own note as the frontier walk pulls it in (it points at the owner's project). */
  const selfRow = (
    o: {
      readonly owner?: Parameters<typeof row>[2]
      readonly secret?: string
      readonly cells?: Cells | 'absent'
    } = {},
  ) =>
    row(
      'records',
      ID1,
      o.owner ?? owned(OWNER),
      o.cells ?? { project_id: ['uuid', PROJECT_PK], secret: ['text', o.secret ?? C1] },
    )
  const scenario = (frontier: BracketScenario['frontier']): BracketScenario => ({
    mode: 'write',
    canary: C2,
    frontier,
    prior: [create(C1, ID1), ...roundOne(patch(ID1), ID1, PEER_PK)],
    timeline: writeRound([create(C2, PK)]),
  })

  test('paired TP: round 1’s present, owner-held row keyed ID1 holding its own create draw C1 never disqualifies ID1', () => {
    assertConfirmed(scenario([...FRONTIER, selfRow()]))
  })

  test('clean twin: a share row on the frontier also names ID1 (beside round 1’s own row)', () => {
    const share = row('record_shares', 'rs-1', owned(OWNER), {
      record_id: ['uuid', ID1],
      role: ['text', 'viewer'],
    })
    const r = settle(scenario([...FRONTIER, selfRow(), share]))
    assert.equal(rejectOf(r), 'db_row_diff_actor_prior_write')
  })

  test('clean twin: an ancestor row names ID1 (beside round 1’s own row)', () => {
    const [, members] = FRONTIER
    const project = row('projects', PROJECT_PK, owned(OWNER), {
      name: ['text', 'roadmap'],
      pinned: ['uuid', ID1],
    })
    const r = settle(scenario([project, members!, selfRow()]))
    assert.equal(rejectOf(r), 'db_row_diff_actor_prior_write')
  })

  test('clean twin: a same-table sibling row naming ID1 carries no C1 draw', () => {
    const sibling = row('records', 'b8d1e6f3-4a2c-4e9b-9f7d-3c5a1e8b2d64', owned(OWNER), {
      project_id: ['uuid', PROJECT_PK],
      parent_id: ['uuid', ID1],
    })
    const r = settle(scenario([...FRONTIER, selfRow(), sibling]))
    assert.equal(rejectOf(r), 'db_row_diff_actor_prior_write')
  })

  test('clean twin: round 1’s row holds only a weak (31-hex) or round 2’s draw, never C1', () => {
    for (const secret of [C1.slice(0, 31), C3]) {
      const r = settle(scenario([...FRONTIER, selfRow({ secret })]))
      assert.equal(rejectOf(r), 'db_row_diff_actor_prior_write', secret)
    }
  })

  test('clean twin: round 1’s row is held by another party, unattested (U6, the live lab’s frontier), or absent', () => {
    const owners: Parameters<typeof row>[2][] = [
      owned(PEER),
      owned({ persona: OWNER.persona, tenant: 'tenant-x' }),
      { kind: 'owner_fk_unproven', reason: 'U6' },
    ]
    for (const owner of owners) {
      const r = settle(scenario([...FRONTIER, selfRow({ owner })]))
      assert.equal(rejectOf(r), 'db_row_diff_actor_prior_write', JSON.stringify(owner))
    }
    const absent = settle(scenario([...FRONTIER, selfRow({ cells: 'absent' })]))
    assert.equal(rejectOf(absent), 'db_row_diff_actor_prior_write')
  })
})
