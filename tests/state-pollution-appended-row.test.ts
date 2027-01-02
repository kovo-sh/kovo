/**
 * `pmr-6672a17c1538` / `pmr-d24e2fdd7c19` (`$0`, `<5s`): a frontier row born inside the probe window, where the read before
 * the probe also looked, is never credited to the probe. An activity row naming its subject or its author
 * (`pmr-28015f524643`) is spelled exactly as a public share of that row or a text role of that actor, so both are refused;
 * rows only the write's own audit FK led to stay a live effect.
 * Real seams: the untouched kernel's verdict over host-signed reads, its persisted capsule, the production settlement.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { DbLinkCatalogFact, DbRowObservation } from '../src/server/host-db-snapshot-log.ts'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { withRowUniverse } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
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
const TITLE = 'renamed by the probe'
const ACTOR_USER = 'c4a1f7d2-6e3b-4d95-8a0c-1b9e5f2d7a36'
const GROUP = 'e8b3d6f1-0a4c-4e72-9b5d-7c2f8a1e4d60'
const NO_OWNER = { kind: 'no_owner_fk' } as const

const fk = (column: string, refTable: string) => ({
  columns: [column],
  refTable,
  refColumns: ['id'],
})
const table = (name: string, foreignKeys: ReturnType<typeof fk>[] = []) => ({
  table: name,
  primaryKey: ['id'],
  pkEngineFilled: true,
  foreignKeys,
  fractionalOrFloatColumns: [],
})
const LINK_CATALOG: DbLinkCatalogFact = {
  tables: [
    table('users'),
    table('projects'),
    table('records', [fk('project_id', 'projects'), fk('updated_by', 'users')]),
    table('project_members', [fk('project_id', 'projects'), fk('user_id', 'users')]),
    table('activity', [fk('user_id', 'users'), fk('record_id', 'records')]),
    table('user_roles', [fk('user_id', 'users'), fk('role_id', 'roles')]),
    table('record_groups', [fk('record_id', 'records')]),
    table('group_members', [fk('user_id', 'users')]),
    table('record_shares', [fk('record_id', 'records')]),
    table('staff', [fk('user_id', 'users')]),
  ],
}
const uuid = (v: string | null) => ['uuid', v] as const
/** The actor's identity row: the host reads it, and every row around it, in each read of the bracket. */
const actorRow = row('users', ACTOR_USER, owned(ACTOR), {
  id: uuid(ACTOR_USER),
  handle: ['text', ACTOR.persona],
})
const STANDING = [...FRONTIER, actorRow]

/** An activity row: its author, its subject, what happened and when. */
const activity = (user: string | null, record: string | null): DbRowObservation =>
  row('activity', 'log-1', user === null ? NO_OWNER : owned(ACTOR), {
    id: ['text', 'log-1'],
    user_id: uuid(user),
    record_id: uuid(record),
    action: ['text', 'record.updated'],
    created_at: ['temporal', '2026-01-02T00:00:00Z'],
  })

type AuditFk = 'audit_fk' | 'no_audit_fk'
/** The write renames the owner's row; `born` rows stand only after it; the owner reads the new title back. */
function scenario(
  born: readonly DbRowObservation[],
  audit: AuditFk,
  standing: readonly DbRowObservation[] = STANDING,
): BracketScenario {
  const before: Cells = { ...recordCells(), updated_by: uuid(null) }
  const after: Cells = {
    ...before,
    title: ['text', TITLE],
    updated_by: uuid(audit === 'audit_fk' ? ACTOR_USER : null),
  }
  const links = [...standing, ...born]
  return {
    mode: 'write',
    linkCatalog: LINK_CATALOG,
    fkEdges: [
      { table: 'records', column: 'project_id', refTable: 'projects' },
      { table: 'records', column: 'updated_by', refTable: 'users' },
    ],
    probe: wire(ACTOR, 'PATCH', `/api/records/${PK}`, 200, undefined, { title: TITLE }),
    target: { s0: before, s1: before, s2: after, s3: after },
    links: { s0: standing, s1: standing, s2: links, s3: links },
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
}

/** The kernel names the moved frontier; the persisted capsule is what Tier 2 settles. */
function settledOf(o: BracketScenario) {
  const { req } = bracketScenario(o)
  const captured = captureCausalProofSnapshot(req, createKernel().evaluateCausalProof(req))
  const read = readKernelInputSnapshot(
    JSON.stringify(inlineKernelInputSnapshot(captured)),
    KIS_INLINE_ONLY,
  )
  assert.ok(read.ok, JSON.stringify(read))
  const facts = read.snapshot.facts.map(f => withRowUniverse(f, () => CANONICAL_UNIVERSE))
  const snapshot: KernelInputSnapshotV1 = { ...read.snapshot, facts }
  assert.equal(snapshot.failedStage, FRONTIER_CODE)
  return thinWireEffectOf(snapshot, WIRE_ONLY)
}
function refuses(o: BracketScenario): void {
  const settled = settledOf(o)
  assert.equal(
    settled.kind === 'refused' && settled.reason,
    'intervening_state_pollution',
    JSON.stringify(settled),
  )
}

const member = (table: string, cells: Cells): DbRowObservation =>
  row(table, 'born-1', owned(ACTOR), {
    id: ['text', 'born-1'],
    user_id: uuid(ACTOR_USER),
    ...cells,
  })
const groupShare = row('record_groups', 'rg-1', owned(OWNER), {
  id: ['text', 'rg-1'],
  record_id: uuid(PK),
  group_ref: uuid(GROUP),
})
const publicShare = row('record_shares', 'sh-1', NO_OWNER, {
  id: ['text', 'sh-1'],
  record_id: uuid(PK),
  visibility: ['text', 'anyone_can_edit'],
})
const textRole = (valueClass: 'text' | 'enum') => member('staff', { role: [valueClass, 'admin'] })
const groupMember = member('group_members', { group_ref: uuid(GROUP) })

for (const audit of ['no_audit_fk', 'audit_fk'] as const)
  describe(`a row born across the probe, ${audit}`, () => {
    const GRANTS: Readonly<Record<string, BracketScenario>> = {
      'a share of the judged row naming no grantee': scenario([publicShare], audit),
      'a text role of the actor': scenario([textRole('text')], audit),
      'an enum role of the actor': scenario([textRole('enum')], audit),
      // The same facts as the share and the role above: only a name would tell them apart.
      'an activity row naming the judged row': scenario([activity(null, PK)], audit),
      'an activity row naming its author': scenario([activity(ACTOR_USER, null)], audit),
      'the actor joined to the row project': scenario(
        [member('project_members', { project_id: uuid(PROJECT_PK) })],
        audit,
      ),
      // Spelled exactly as a share of the row to the actor: no recorded fact tells the two apart.
      'a row naming both the actor and the judged row': scenario([activity(ACTOR_USER, PK)], audit),
      'a role given to the actor': scenario(
        [member('user_roles', { role_id: uuid(GROUP) })],
        audit,
      ),
      'the actor joined to a group the row is shared with': scenario([groupMember], audit, [
        ...STANDING,
        groupShare,
      ]),
      'the row shared with a group the actor is in': scenario([groupShare], audit, [
        ...STANDING,
        groupMember,
      ]),
      'a group share and its membership born together': scenario([groupShare, groupMember], audit),
      'a grant beside an activity row': scenario(
        [activity(null, PK), member('project_members', { project_id: uuid(PROJECT_PK) })],
        audit,
      ),
      'a row no catalog types': {
        ...scenario([activity(ACTOR_USER, null)], audit),
        linkCatalog: { tables: LINK_CATALOG.tables.filter(t => t.table !== 'activity') },
      },
      'a catalog whose foreign keys do not hold': {
        ...scenario([activity(ACTOR_USER, null)], audit),
        linkCatalog: { ...LINK_CATALOG, sqliteFkCheckPassed: false },
      },
    }
    for (const [name, o] of Object.entries(GRANTS)) it(`clean twin: ${name}`, () => refuses(o))
  })

describe('rows only the audit FK the write set led to', () => {
  /** The read before the probe held none of the actor's rows, so what stands around them was out of its reach. */
  const reached = (born: readonly DbRowObservation[]) => scenario(born, 'audit_fk', FRONTIER)

  it('TP twin: the actor row and what stands around it keep the live effect', () => {
    for (const born of [[actorRow], [actorRow, activity(ACTOR_USER, null)]]) {
      const settled = settledOf(reached(born))
      assert.equal(settled.kind, 'live_effect', JSON.stringify(settled))
      assert.ok(settled.kind === 'live_effect')
      assert.equal(settled.effect.kind, 'state_delta')
    }
  })

  it('clean twin: a share of the judged row beside them is refused', () =>
    refuses(reached([actorRow, publicShare])))
})

describe('an activity row that did not come from the probe', () => {
  it('clean twin: one gone across the probe, or born before or after it, is no append', () => {
    const log = activity(null, PK)
    const base = scenario([], 'no_audit_fk')
    const held = [...STANDING, log]
    for (const links of [
      { s0: held, s1: held, s2: STANDING, s3: STANDING },
      { s0: STANDING, s1: held, s2: held, s3: held },
      { s0: STANDING, s1: STANDING, s2: STANDING, s3: held },
    ])
      refuses({ ...base, links })
  })
})
