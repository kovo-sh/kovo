/**
 * P73-3 (`$0`, `<5s`): a cross-tenant write whose own side effect moves the row's grant frontier (it sets an audit FK to
 * the actor) keeps its witnessed row change and, with a readback of it, reaches Tier 2. A row born inside the window is
 * refused: tests/state-pollution-appended-row.test.ts.
 *   - the row delta holds the changed bracket rows alone, never a frontier row only one walk reached;
 *   - `db_row_diff_grant_frontier_moved` is no state pollution when nothing moved before or after the probe;
 *   - clean twins: a grant that moved before the probe or after it, an unread, unordered or re-cataloged bracket, a probe
 *     that changed no bracket row, and any other pollution code still fail closed;
 *   - so do a grant born, revoked or restored inside the probe window and a bracket the broker never attested quiesced.
 * Real seams: the untouched kernel's own verdict over host-signed reads, its persisted capsule, and the production
 * settlement. Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  DbFkEdge,
  DbRowObservation,
  DbSnapshotPhase,
  HostDbRowSnapshotFact,
} from '../src/server/host-db-snapshot-log.ts'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { captureDbMutationDelta } from '../src/server/runtime/lab/lab-db-mutation-delta.ts'
import { withRowUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import {
  NO_RUN_AUTHORITY,
  statePollutionOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { captureCausalProofSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import {
  ACTOR,
  bracketScenario,
  deniedReplay,
  ex,
  FRONTIER,
  KEY,
  OWNER,
  owned,
  PEER,
  PK,
  PROJECT_PK,
  recordCells,
  row,
  snap,
  wire,
  type BracketScenario,
  type Cells,
} from './helpers/dj-dbop-bracket.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const FRONTIER_CODE = 'db_row_diff_grant_frontier_moved'
const ACTOR_USER = 'u-actor'
const FK_EDGES: readonly DbFkEdge[] = [
  { table: 'records', column: 'project_id', refTable: 'projects' },
  { table: 'records', column: 'updated_by', refTable: 'users' },
]
const actorRow = row('users', ACTOR_USER, owned(ACTOR), { handle: ['text', 'attacker'] })
/** The actor's own membership, reached only through the audit FK the probe set. */
const actorLink = row('project_members', 'pm-actor-1', owned(ACTOR), {
  member: ['text', 'attacker'],
})
const AUDITED = [...FRONTIER, actorRow, actorLink]

const before: Cells = { ...recordCells(), updated_by: ['text', null] }
const after: Cells = { ...before, exported: ['boolean', 'true'], updated_by: ['text', ACTOR_USER] }
const [OLD_PLANE, NEW_PLANE] = ['a'.repeat(64), 'b'.repeat(64)]

/** The probe flips the owner's flag, and the app stamps the actor on the row's audit FK. */
const AUDIT_FK: BracketScenario = {
  mode: 'write',
  fkEdges: FK_EDGES,
  target: { s0: before, s1: before, s2: after, s3: after },
  links: { s0: FRONTIER, s1: FRONTIER, s2: AUDITED, s3: AUDITED },
}

/** The kernel's own verdict over the scenario, persisted and read back as the capsule Tier 2 settles. */
function capsuleOf(o: BracketScenario): KernelInputSnapshotV1 {
  const { req } = bracketScenario(o)
  const captured = captureCausalProofSnapshot(req, createKernel().evaluateCausalProof(req))
  const read = readKernelInputSnapshot(
    JSON.stringify(inlineKernelInputSnapshot(captured)),
    KIS_INLINE_ONLY,
  )
  assert.ok(read.ok, JSON.stringify(read))
  // As the intake does: every broker row of this round ran on the live target.
  const facts = read.snapshot.facts.map(f => withRowUniverse(f, () => CANONICAL_UNIVERSE))
  return { ...read.snapshot, facts }
}
const pollutionOf = (s: KernelInputSnapshotV1) =>
  statePollutionOf(s, NO_RUN_AUTHORITY)?.code ?? null
/** The kernel named the frontier; what the settlement makes of it. */
function frontierPollutionOf(o: BracketScenario): string | null {
  const s = capsuleOf(o)
  assert.equal(s.failedStage, FRONTIER_CODE)
  return pollutionOf(s)
}

function deltaOf(
  o: BracketScenario,
  patch?: (post: HostDbRowSnapshotFact) => HostDbRowSnapshotFact,
) {
  const { snaps } = bracketScenario(o)
  const [pre, post] = [snaps.get('s1')!, snaps.get('s2')!]
  return captureDbMutationDelta(
    {
      probeExchangeId: 'probe',
      universe: { kind: 'canonical' },
      stateIsolation: 'db_reset_dirty_heap',
      attribution: 'quiesced_canonical',
      ambientTables: [],
      pre,
      post: patch === undefined ? post : patch(post),
    },
    KEY,
  ).capture
}
const mutationsOf = (capture: ReturnType<typeof deltaOf>) =>
  capture.kind === 'complete'
    ? capture.rows.map(r => [r.mutation, r.table, r.changedCells.map(c => c.column)])
    : capture

describe('the row delta of a probe that moved its own frontier', () => {
  const BRACKET_ROW = [['updated', 'records', ['exported', 'updated_by']]]

  it('a widened frontier keeps the bracket row alone: no frontier row is reported', () => {
    const capture = deltaOf(AUDIT_FK)
    assert.deepEqual(mutationsOf(capture), BRACKET_ROW)
    assert.ok(capture.kind === 'complete')
    assert.deepEqual(capture.rows[0]!.beforeOwner, owned(OWNER))
  })

  it('a moved ownership plane keeps the bracket row alone, link cell changes included', () => {
    const renamed = [
      row('projects', PROJECT_PK, owned(OWNER), { name: ['text', 'x'] }),
      FRONTIER[1]!,
    ]
    const moved = { ownershipDigest: { s1: OLD_PLANE, s2: NEW_PLANE } }
    for (const s2 of [AUDITED, renamed])
      assert.deepEqual(
        mutationsOf(deltaOf({ ...AUDIT_FK, ...moved, links: { s1: FRONTIER, s2 } })),
        BRACKET_ROW,
      )
  })

  it('an appended audit row in the bracket scope is an inserted row', () => {
    const audit = row(
      'audit_log',
      'log-1',
      { kind: 'no_owner_fk' },
      { actor: ['text', ACTOR_USER] },
    )
    const rows = mutationsOf(deltaOf({ ...AUDIT_FK, extra: { s2: [audit] } }))
    assert.deepEqual(rows, [['inserted', 'audit_log', ['actor']], ...BRACKET_ROW])
  })

  it('omitted tables still ride the delta, so its reader fails closed', () => {
    const omitted = [{ table: 'audit_log', reason: 'no_primary_key' }] as const
    const capture = deltaOf(AUDIT_FK, post => {
      assert.ok(post.capture.kind === 'complete')
      return { ...post, capture: { ...post.capture, omittedTables: omitted } }
    })
    assert.ok(capture.kind === 'complete')
    assert.deepEqual(capture.omittedTables, omitted)
  })

  it('no changed bracket row, or a lost ancestor, is refused', () => {
    const still = { ...AUDIT_FK, target: { s1: before, s2: before } }
    assert.deepEqual(deltaOf({ ...still, ownershipDigest: { s1: OLD_PLANE, s2: NEW_PLANE } }), {
      kind: 'refused',
      reason: 'ownership_plane_moved',
    })
    const reparented: Cells = { ...after, project_id: ['uuid', null] }
    assert.deepEqual(
      deltaOf({
        ...AUDIT_FK,
        target: { s1: before, s2: reparented },
        links: { s1: FRONTIER, s2: [actorRow] },
      }),
      { kind: 'refused', reason: 'frontier_moved' },
    )
  })

  it('a moved catalog, a read that is not whole, or a reversed window is refused as before', () => {
    const refused = (reason: string) => ({ kind: 'refused', reason })
    assert.deepEqual(
      deltaOf(AUDIT_FK, post => ({ ...post, catalogDigest: 'catalog-2' })),
      refused('catalog_moved'),
    )
    assert.deepEqual(
      deltaOf(AUDIT_FK, post => ({
        ...post,
        capture: { kind: 'truncated', cause: 'row_ceiling' },
      })),
      { kind: 'truncated', cause: 'row_ceiling' },
    )
    assert.deepEqual(
      deltaOf(AUDIT_FK, post => ({ ...post, span: { startOrder: 0, endOrder: 1 } })),
      refused('snapshot_order_reversed'),
    )
  })
})

describe('a frontier the probe itself moved is no state pollution', () => {
  it('TP twin: clean before, stable after, the row changed across the probe: no pollution', () => {
    const s = capsuleOf(AUDIT_FK)
    assert.equal(s.failedStage, FRONTIER_CODE)
    assert.equal(s.verdict.confirmed, false, 'Tier 1 still refuses it')
    assert.equal(pollutionOf(s), null)
    // The owner's row changed across the probe, and the host's own reads say so: no readback is needed.
    const settled = thinWireEffectOf(s, WIRE_ONLY)
    assert.ok(settled.kind === 'live_effect', JSON.stringify(settled))
    assert.deepEqual(
      [settled.bearing, settled.effect],
      [
        'upgraded',
        {
          ...{ kind: 'state_delta', probeExchangeId: s.claims.probe, plane: 'db_row' },
          changed: ['exported', 'updated_by'],
        },
      ],
    )
  })

  const TITLE = 'renamed by the probe'
  const renamed: Cells = { ...after, title: ['text', TITLE] }
  /** The host re-reads the row as its owner after the controls and after the probe: the wire shows the write landed. */
  const READ_BACK: BracketScenario = {
    ...AUDIT_FK,
    probe: wire(ACTOR, 'PATCH', `/api/records/${PK}`, 200, undefined, { title: TITLE }),
    target: { s0: before, s1: before, s2: renamed, s3: renamed },
    timeline: probe => {
      const read = (title: string) =>
        wire(OWNER, 'GET', probe.pathAndQuery!, 200, { id: PK, title })
      return [
        snap('s0'),
        ex('anon', deniedReplay(null, probe, 401)),
        ex('outsider', deniedReplay(PEER, probe, 403)),
        ex('ownerBefore', read('quarterly plan')),
        snap('s1'),
        ex('probe', probe),
        snap('s2'),
        snap('s3'),
        ex('ownerAfter', read(TITLE)),
      ]
    },
  }

  it('TP twin: with an owner readback the write is a live effect, the one a Tier 2 brief is built on', () => {
    assert.equal(frontierPollutionOf(READ_BACK), null)
    const settled = thinWireEffectOf(capsuleOf(READ_BACK), WIRE_ONLY)
    assert.equal(settled.kind, 'live_effect', JSON.stringify(settled))
    assert.ok(settled.kind === 'live_effect')
    assert.equal(settled.effect.kind, 'state_delta')
  })

  const grant = row('project_members', 'pm-actor-0', owned(ACTOR), { member: ['text', 'attacker'] })
  const touched: Cells = { ...before, title: ['text', 'edited'] }
  const FAIL_CLOSED: Readonly<Record<string, BracketScenario>> = {
    'a grant landed before the probe': {
      ...READ_BACK,
      links: {
        s0: FRONTIER,
        s1: [...FRONTIER, grant],
        s2: [...AUDITED, grant],
        s3: [...AUDITED, grant],
      },
    },
    'a grant was gone before the probe': {
      ...READ_BACK,
      links: { s0: [...FRONTIER, grant], s1: FRONTIER, s2: AUDITED, s3: AUDITED },
    },
    'the bracket row changed before the probe': {
      ...READ_BACK,
      target: { s0: touched, s1: before, s2: after, s3: after },
    },
    'a grant landed after the probe': {
      ...READ_BACK,
      links: { s0: FRONTIER, s1: FRONTIER, s2: AUDITED, s3: [...AUDITED, grant] },
    },
    'the bracket row changed after the probe': {
      ...READ_BACK,
      target: { s0: before, s1: before, s2: after, s3: before },
    },
    'the probe changed no bracket row': {
      ...READ_BACK,
      target: { s0: before, s1: before, s2: before, s3: before },
    },
    'only a temporal cell of the bracket row moved': {
      ...READ_BACK,
      target: {
        s0: before,
        s1: before,
        s2: { ...before, updated_at: ['temporal', '2026-01-02T00:00:00Z'] },
        s3: { ...before, updated_at: ['temporal', '2026-01-02T00:00:00Z'] },
      },
    },
  }
  for (const [name, scenario] of Object.entries(FAIL_CLOSED))
    it(`clean twin: ${name}`, () => {
      assert.equal(frontierPollutionOf(scenario), FRONTIER_CODE)
      const settled = thinWireEffectOf(capsuleOf(scenario), WIRE_ONLY)
      assert.equal(settled.kind === 'refused' && settled.reason, 'intervening_state_pollution')
    })

  /** A membership of the judged row's own project: had it stood before the probe, `s1` would have read it. */
  const projectGrant = row('project_members', 'pm-actor-2', owned(ACTOR), {
    project_id: ['uuid', PROJECT_PK],
    member: ['text', 'attacker'],
  })
  /** The actor's membership of a project of its own, reached through the audit FK alone. */
  const elsewhere = row('project_members', 'pm-actor-3', owned(ACTOR), {
    project_id: ['uuid', '1e4d7a2c-5b8f-4c3e-9a6d-8f0b2c4e6a1d'],
    user_id: ['uuid', ACTOR_USER],
  })
  const share = row('shares', 'sh-1', owned(ACTOR), { subject: ['text', `record:${PK}`] })
  const member = (revoked: string | null) =>
    row('project_members', 'pm-actor-4', owned(ACTOR), {
      project_id: ['uuid', PROJECT_PK],
      revoked_at: ['temporal', revoked],
    })
  const across = (
    s1: readonly DbRowObservation[],
    s2: readonly DbRowObservation[],
  ): BracketScenario => ({ ...READ_BACK, links: { s0: s1, s1, s2, s3: s2 } })
  const FOREIGN_IN_WINDOW: Readonly<Record<string, BracketScenario>> = {
    'a membership of the row project, beside the audit FK': across(FRONTIER, [
      ...AUDITED,
      projectGrant,
    ]),
    'a membership of the row project, with no audit FK set': {
      ...across(FRONTIER, [...FRONTIER, projectGrant]),
      target: {
        s0: before,
        s1: before,
        s2: { ...before, title: ['text', TITLE] },
        s3: { ...before, title: ['text', TITLE] },
      },
    },
    'a share naming the row with no FK declared for it': across(FRONTIER, [...AUDITED, share]),
    'a membership of the row project gone': across([...FRONTIER, projectGrant], AUDITED),
    'a revoked membership restored': across(
      [...FRONTIER, member('2026-01-01T00:00:00Z')],
      [...AUDITED, member(null)],
    ),
    'no FK edges were read': { ...READ_BACK, fkEdges: undefined },
  }
  for (const [name, scenario] of Object.entries(FOREIGN_IN_WINDOW))
    it(`clean twin, inside the probe window: ${name}`, () => {
      assert.equal(frontierPollutionOf(scenario), FRONTIER_CODE)
      const settled = thinWireEffectOf(capsuleOf(scenario), WIRE_ONLY)
      assert.equal(settled.kind === 'refused' && settled.reason, 'intervening_state_pollution')
    })

  it('TP twin: standing memberships the audit FK alone reached or left are no pollution', () => {
    const reached = across(FRONTIER, [...AUDITED, elsewhere])
    assert.equal(frontierPollutionOf(reached), null)
    assert.equal(thinWireEffectOf(capsuleOf(reached), WIRE_ONLY).kind, 'live_effect')
    // The audit FK named another user before the probe: that user's rows leave the frontier with it.
    const editor = 'u-editor'
    const editorRow = row('users', editor, owned(PEER), { handle: ['text', 'peer'] })
    const edited: Cells = { ...before, updated_by: ['text', editor] }
    const left = {
      ...across([...FRONTIER, editorRow], AUDITED),
      target: { s0: edited, s1: edited, s2: renamed, s3: renamed },
    }
    assert.equal(frontierPollutionOf(left), null)
  })

  it('TP twin: a small key the engine drew, or whose FK names another table, is not the row project', () => {
    const cells = (o: Cells): Cells => ({ ...o, project_id: ['signed_int', '7'] })
    const project = row('projects', '7', owned(OWNER), { name: ['text', 'roadmap'] })
    const team = (column: string) =>
      row('team_members', '7', owned(ACTOR), {
        id: ['signed_int', '7'],
        [column]: ['signed_int', '7'],
      })
    const scenario = (column: string): BracketScenario => ({
      ...across([project], [project, actorRow, team(column)]),
      target: { s0: cells(before), s1: cells(before), s2: cells(renamed), s3: cells(renamed) },
      linkCatalog: {
        tables: [
          {
            table: 'team_members',
            primaryKey: ['id'],
            pkEngineFilled: true,
            foreignKeys: [{ columns: ['team_id'], refTable: 'teams', refColumns: ['id'] }],
            fractionalOrFloatColumns: [],
          },
        ],
      },
    })
    assert.equal(frontierPollutionOf(scenario('team_id')), null)
    assert.equal(frontierPollutionOf(scenario('object_id')), FRONTIER_CODE)
  })

  it('clean twin: a bracket the broker did not attest quiesced over all four reads', () => {
    const s = capsuleOf(READ_BACK)
    const { causal } = s
    assert.ok(causal !== undefined && 'dbRowDiff' in causal)
    const bracket = causal.dbRowDiff
    assert.ok(bracket?.kind === 'db_row_diff')
    const q = bracket.originQuiesce
    assert.ok(q.kind === 'broker_origin_quiesced')
    const under = (originQuiesce: typeof bracket.originQuiesce) =>
      ({
        ...s,
        causal: { ...causal, dbRowDiff: { ...bracket, originQuiesce } },
      }) as KernelInputSnapshotV1
    assert.equal(pollutionOf(under(q)), null)
    const unattested = [
      { kind: 'unquiesced' } as const,
      { ...q, epochDelta: q.ownMutatingExchanges + 1 },
      { ...q, windowEndOrder: bracket.s2PostProbe.span.endOrder },
    ]
    for (const originQuiesce of unattested) {
      const raced = under(originQuiesce)
      assert.equal(pollutionOf(raced), FRONTIER_CODE)
      const settled = thinWireEffectOf(raced, WIRE_ONLY)
      assert.equal(settled.kind === 'refused' && settled.reason, 'intervening_state_pollution')
    }
  })

  /** The kernel rejects these brackets under another code first, so the frontier code is set on its capsule by hand. */
  const named = (o: BracketScenario): KernelInputSnapshotV1 => ({
    ...capsuleOf(o),
    failedStage: FRONTIER_CODE,
  })
  const patched = (
    at: DbSnapshotPhase,
    change: (f: HostDbRowSnapshotFact) => HostDbRowSnapshotFact,
  ): BracketScenario => ({ ...AUDIT_FK, patch: (tag, f) => (tag === at ? change(f) : f) })

  it('clean twin: an ownership plane that moved outside the probe window', () => {
    assert.equal(pollutionOf(named(AUDIT_FK)), null)
    const planes: readonly BracketScenario['ownershipDigest'][] = [
      { s0: OLD_PLANE, s1: NEW_PLANE, s2: NEW_PLANE, s3: NEW_PLANE },
      { s0: OLD_PLANE, s1: OLD_PLANE, s2: OLD_PLANE, s3: NEW_PLANE },
    ]
    for (const ownershipDigest of planes)
      assert.equal(pollutionOf(named({ ...AUDIT_FK, ownershipDigest })), FRONTIER_CODE)
    const probeOnly = { s0: OLD_PLANE, s1: OLD_PLANE, s2: NEW_PLANE, s3: NEW_PLANE }
    assert.equal(pollutionOf(named({ ...AUDIT_FK, ownershipDigest: probeOnly })), null)
  })

  it('clean twin: a read that is not whole, out of order, or under another catalog', () => {
    for (const at of ['s0', 's1', 's2', 's3'] as const) {
      const broken = [
        patched(at, f => ({ ...f, capture: { kind: 'truncated', cause: 'read_aborted' } })),
        patched(at, f => ({ ...f, catalogDigest: 'catalog-2' })),
        patched(at, f => ({ ...f, span: { startOrder: 40, endOrder: 60 } })),
      ]
      for (const [i, o] of broken.entries())
        assert.equal(pollutionOf(named(o)), FRONTIER_CODE, `${at} #${i}`)
    }
  })

  it('clean twin: no DB write bracket at all, or a read bracket', () => {
    const s = capsuleOf(AUDIT_FK)
    const { causal, ...bare } = s
    assert.ok(causal !== undefined && 'dbRowDiff' in causal)
    assert.equal(
      pollutionOf({ ...bare, causal: undefined } as KernelInputSnapshotV1),
      FRONTIER_CODE,
    )
    const { dbRowDiff: _bracket, ...unbracketed } = causal
    assert.equal(
      pollutionOf({ ...bare, causal: unbracketed } as KernelInputSnapshotV1),
      FRONTIER_CODE,
    )
    assert.equal(pollutionOf(named({ mode: 'read' })), FRONTIER_CODE)
  })

  it('another pollution code beside it is never exempted', () => {
    const s = capsuleOf(AUDIT_FK)
    const verdict = { ...s.verdict, reason: `${s.verdict.reason} causal_intervening_grant` }
    assert.equal(
      pollutionOf({ ...s, verdict } as KernelInputSnapshotV1),
      'causal_intervening_grant',
    )
  })
})
