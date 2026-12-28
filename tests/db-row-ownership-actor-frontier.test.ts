/**
 * P0 kernel-r305-agents-dj-dbop-s-33f76ac35585-p0-bfaa1cf1ca: `actorLinked` must recognise the actor through the
 * grant frontier itself. A cross-tenant project membership keyed by the actor's user-row key (a key the actor never saw
 * on a judged-free wire), and the reached actor identity row it points at, both link the actor to the judged row: the
 * read is an entitled one, never a confirmed `read_disclosure` (read and write stages alike).
 * DB-ROW-OWNERSHIP-CAUSAL W1: the signed link catalog says what each cell can refer to (`db-row-actor-link.ts`), so a small
 * value that only happens to spell the actor's key is no link, and every value the catalog cannot rule out still is one.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { compositeRowPk } from '../src/server/core/ids/custody-ids.ts'
import type {
  DbLinkCatalogFact,
  DbLinkCatalogTable,
  DbRowObservation,
} from '../src/server/host-db-snapshot-log.ts'
import type { CrossTenantDeltaRequest } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { DbRowBracket } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import {
  ACTOR,
  ACTOR_PK,
  assertConfirmed,
  CANARY,
  FRONTIER,
  owned,
  OWNER,
  PEER,
  PROJECT_PK,
  reasonOf,
  row,
  settle,
  wire,
  type BracketScenario,
  type Cells,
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
    assert.equal(reasonOf(settle({ frontier })), 'db_row_diff_actor_linked')
    assert.equal(reasonOf(settle({ mode: 'write', frontier })), 'db_row_diff_actor_linked')
  })

  test('clean twin: the reached frontier row is held by the actor itself', () => {
    const grant = row('project_members', 'pm-guest-8', owned(ACTOR), {
      project_id: ['uuid', PROJECT_PK],
      role: ['text', 'viewer'],
    })
    assert.equal(reasonOf(settle({ frontier: [...FRONTIER, grant] })), 'db_row_diff_actor_linked')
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
    assert.equal(reasonOf(settle({ frontier })), 'db_row_diff_actor_linked')
    assert.equal(reasonOf(settle({ mode: 'write', frontier })), 'db_row_diff_actor_linked')
  })
})

// ---- the signed link catalog types every cell (`db-row-actor-link.ts`) ----

const LINKED = 'db_row_diff_actor_linked'
const AMBIGUOUS = 'db_row_diff_target_ambiguous'
type FkSpec = readonly [columns: readonly string[], refTable: string, refColumns: readonly string[]]
const table = (
  name: string,
  o: {
    readonly pk?: readonly string[]
    readonly assigned?: true
    readonly fks?: readonly FkSpec[]
    readonly fractional?: readonly string[]
    readonly notFlags?: readonly string[]
  } = {},
): DbLinkCatalogTable => ({
  table: name,
  primaryKey: o.pk ?? ['id'],
  pkEngineFilled: o.assigned !== true && (o.pk ?? ['id']).length === 1,
  foreignKeys: (o.fks ?? []).map(([columns, refTable, refColumns]) => ({
    columns,
    refTable,
    refColumns,
  })),
  fractionalOrFloatColumns: o.fractional ?? [],
  ...(o.notFlags === undefined ? {} : { nonBoolTinyint1Columns: o.notFlags }),
})
const RECORDS = table('records', {
  fks: [
    [['office_fk'], 'offices', ['id']],
    [['owner_id'], 'users', ['id']],
  ],
  fractional: ['rate'],
})
const spec = (f: DbLinkCatalogTable['foreignKeys'][number]): FkSpec => [
  f.columns,
  f.refTable,
  f.refColumns,
]
const catalog = (...more: readonly DbLinkCatalogTable[]): DbLinkCatalogFact => ({
  tables: [RECORDS, table('users'), table('offices'), ...more],
})
const user = (who: typeof OWNER, id: string, more: Cells = {}) =>
  row('users', id, owned(who), { id: ['signed_int', id], ...more })
/** A row the host read around the judged one and left unclassified. */
const near = (name: string, pk: string, cells: Cells) =>
  row(name, pk, { kind: 'owner_fk_unproven', reason: 'U6' }, cells)

/** The owner's (user 3) serial record 4 in office 2, read by the actor (`actorId`), the peer's record 5 beside it. */
function serial(
  o: {
    readonly actorId?: string
    readonly actorCells?: Cells
    readonly record?: Cells
    readonly frontier?: readonly DbRowObservation[]
    readonly linkCatalog?: DbLinkCatalogFact
  } & Pick<BracketScenario, 'extra'> = {},
): BracketScenario {
  const cells: Cells = {
    id: ['signed_int', '4'],
    office_fk: ['signed_int', '2'],
    owner_id: ['signed_int', '3'],
    secret: ['text', CANARY],
    ...o.record,
  }
  return {
    pk: '4',
    peerPk: '5',
    target: { sPre: cells, sPost: cells },
    peerCells: { id: ['signed_int', '5'], office_fk: ['signed_int', '90'] },
    linkCatalog: o.linkCatalog ?? catalog(),
    frontier: [
      user(OWNER, '3'),
      user(ACTOR, o.actorId ?? '77', o.actorCells),
      ...(o.frontier ?? []),
    ],
    ...(o.extra === undefined ? {} : { extra: o.extra }),
  }
}
const recorded = ({ linkCatalog: _, ...o }: BracketScenario): BracketScenario => o

describe('typed links: a coincidence of small values is no link', () => {
  const COINCIDENCES: Readonly<Record<string, BracketScenario>> = {
    'office_fk = 2 beside the actor user 2 (disjoint key domains)': serial({ actorId: '2' }),
    'a flag of 1 beside the actor user 1': serial({
      actorId: '1',
      record: { archived: ['boolean', '1'] },
    }),
    'a DECIMAL(19,6) of 1.000000 beside the actor user 1': serial({
      actorId: '1',
      record: { rate: ['other', '1.000000'] },
    }),
    'the record 4 beside the actor user 4 (two engine-drawn keys)': serial({ actorId: '4' }),
  }
  for (const [name, o] of Object.entries(COINCIDENCES))
    test(`TP: ${name}`, () => {
      assertConfirmed(o)
      // The same read recorded without its catalog fails closed, as does one whose SQLite keys did not check out.
      assert.equal(reasonOf(settle(recorded(o))), LINKED)
      const unsound = { ...o.linkCatalog!, sqliteFkCheckPassed: false }
      assert.equal(reasonOf(settle({ ...o, linkCatalog: unsound })), LINKED)
      assertConfirmed({ ...o, linkCatalog: { ...o.linkCatalog!, sqliteFkCheckPassed: true } })
    })
})

describe('CT-1: a value two rows share through columns with no declared key links (whole cell, any type)', () => {
  const SHARED: Readonly<Record<string, readonly [Cells, Cells]>> = {
    'dept = sales': [{ dept: ['text', 'sales'] }, { dept: ['text', 'sales'] }],
    'team_code = 7': [{ team_code: ['signed_int', '7'] }, { team_code: ['signed_int', '7'] }],
    'region_id = 30, differently named': [
      { region_id: ['signed_int', '30'] },
      { home_region: ['unsigned_int', '30'] },
    ],
    'an ENUM beside a VARCHAR': [{ tier: ['enum', 'gold'] }, { plan: ['text', 'gold'] }],
    'two ENUMs': [{ tier: ['enum', 'gold'] }, { plan: ['enum', 'gold'] }],
    'a scale-0 NUMERIC': [{ group_no: ['other', '31'] }, { grp: ['signed_int', '31'] }],
    'a tinyint(1) that is no flag': [{ level: ['boolean', '1'] }, { level: ['boolean', '1'] }],
  }
  for (const [name, [record, actorCells]] of Object.entries(SHARED))
    test(name, () => {
      const typed = { fks: [], notFlags: ['level'] }
      const linkCatalog = { tables: [table('records', typed), table('users', typed)] }
      assert.equal(reasonOf(settle(serial({ record, actorCells, linkCatalog }))), LINKED)
      // Paired TP: the actor's cell holds another value.
      const other = Object.fromEntries(
        Object.entries(actorCells).map(([c, [k]]) => [c, [k, k === 'boolean' ? '0' : '88']]),
      ) as Cells
      assertConfirmed(serial({ record, actorCells: other, linkCatalog }))
    })
})

describe('CT-2: a share row grants the actor the record whatever its table declares', () => {
  const userFk: FkSpec = [['user_id'], 'users', ['id']]
  const recordFk: FkSpec = [['record_id'], 'records', ['id']]
  const int = (v: string) => ['signed_int', v] as const
  const SHARES: Readonly<
    Record<string, readonly [DbLinkCatalogTable, string, (u: string) => Cells]>
  > = {
    'no declared key': [
      table('shares'),
      '61',
      u => ({ id: int('61'), record_id: int('4'), user_id: int(u) }),
    ],
    'scale-0 NUMERIC columns': [
      table('shares'),
      '61',
      u => ({ id: int('61'), record_id: ['other', '4'], user_id: ['other', u] }),
    ],
    'a polymorphic target': [
      table('shares', { fks: [userFk] }),
      '61',
      u => ({
        id: int('61'),
        target_type: ['text', 'record'],
        target_id: int('4'),
        user_id: int(u),
      }),
    ],
    'keyed by the grantee, an app-assigned key': [
      table('record_grantees', { pk: ['user_id'], assigned: true, fks: [recordFk] }),
      'user',
      u => ({ user_id: int(u), record_id: int('4') }),
    ],
    'a composite-key join table': [
      table('record_users', { pk: ['record_id', 'user_id'], fks: [userFk, recordFk] }),
      'pair',
      u => ({ record_id: int('4'), user_id: int(u) }),
    ],
    'a comma-separated list of grantees': [
      table('shares', { fks: [recordFk] }),
      '61',
      u => ({ id: int('61'), record_id: int('4'), members: ['text', `12,${u}`] }),
    ],
    'a two-level path': [
      table('shares'),
      '61',
      u => ({ id: int('61'), path: ['other', `4.${u}`] }),
    ],
  }
  for (const [name, [share, key, cells]] of Object.entries(SHARES))
    test(name, () => {
      const granting = (u: string): BracketScenario => {
        const pair = compositeRowPk([
          ['record_id', '4'],
          ['user_id', u],
        ])
        const pk = key === 'pair' ? pair : key === 'user' ? u : key
        return serial({
          linkCatalog: catalog(share),
          frontier: [near(share.table, pk, cells(u))],
        })
      }
      assert.equal(reasonOf(settle(granting('77'))), LINKED)
      // Paired TP: the same row grants someone else.
      assertConfirmed(granting('78'))
    })

  test('the reject names the colliding cells and the row between them', () => {
    const cells: Cells = { id: int('61'), record_id: int('4'), user_id: int('77') }
    const share = table('shares', { fks: [recordFk, userFk] })
    const r = settle(
      serial({ linkCatalog: catalog(share), frontier: [near('shares', '61', cells)] }),
    )
    assert.ok(!r.ok && 'actorLink' in r.unsat)
    assert.deepEqual(r.unsat.actorLink, {
      kind: 'declared_fk',
      target: { table: 'records', column: 'id', value: '4' },
      actor: { table: 'users', column: 'id', value: '77' },
      path: [
        { table: 'shares', column: 'record_id', value: '4' },
        { table: 'shares', column: 'user_id', value: '77' },
      ],
    })
  })
})

describe('pmr-e828e2d32ca7: a read of a row beside a 1:1 row the app keyed by its id', () => {
  const userFk: FkSpec = [['grantee_id'], 'users', ['id']]
  const access = table('record_access', { fks: [userFk] })
  const cells = (u: string): Cells => ({
    id: ['signed_int', '4'],
    grantee_id: ['signed_int', u],
  })
  const beside = (t: DbLinkCatalogTable, ...frontier: readonly DbRowObservation[]) =>
    serial({ linkCatalog: catalog(t), frontier })
  const bracketed = (r: DbRowObservation): BracketScenario => ({
    ...beside(access),
    extra: { sPre: [r], sPost: [r] },
    extraTables: ['record_access'],
  })

  test('clean twin: the row grants the actor, unclassified, as its 1:1 facet, or read in the bracket', () => {
    const granted = [
      near('record_access', '4', cells('77')),
      row('record_access', '4', owned(ACTOR), cells('77')),
    ]
    for (const r of granted) {
      assert.equal(reasonOf(settle(beside(access, r))), AMBIGUOUS)
      assert.equal(reasonOf(settle(bracketed(r))), AMBIGUOUS)
    }
  })

  test('clean twin: the row grants a group the actor is a member of', () => {
    const grouped = table('record_access', { fks: [[['group_id'], 'groups', ['id']]] })
    const members = table('group_members', { fks: [[['group_id'], 'groups', ['id']], userFk] })
    const scenario = (group: string) => ({
      ...beside(
        grouped,
        near('record_access', '4', { id: ['signed_int', '4'], group_id: ['signed_int', '9'] }),
        near('group_members', '70', {
          id: ['signed_int', '70'],
          group_id: ['signed_int', group],
          grantee_id: ['signed_int', '77'],
        }),
        near('groups', group, { id: ['signed_int', group] }),
      ),
      linkCatalog: catalog(grouped, members, table('groups')),
    })
    assert.equal(reasonOf(settle(scenario('9'))), AMBIGUOUS)
    assertConfirmed(scenario('8'))
  })

  test('TP: the row grants someone else, or its key is declared to name a user', () => {
    assertConfirmed(beside(access, near('record_access', '4', cells('78'))))
    assertConfirmed(bracketed(near('record_access', '4', cells('78'))))
    assertConfirmed(beside(access, near('offices', '4', { id: ['signed_int', '4'] })))
    // The actor is user 4: the profile keyed by its foreign key speaks for that user, never for record 4.
    const profile = table('profiles', {
      pk: ['user_id'],
      assigned: true,
      fks: [[['user_id'], 'users', ['id']]],
    })
    const own = row('profiles', '4', owned(ACTOR), { user_id: ['signed_int', '4'] })
    assertConfirmed(serial({ actorId: '4', linkCatalog: catalog(profile), frontier: [own] }))
  })
})

describe('CT-5: a shared intermediate container is always reached', () => {
  const memberFks: readonly FkSpec[] = [
    [['office_id'], 'offices', ['id']],
    [['user_id'], 'users', ['id']],
  ]
  const member = (office: string, u: string) =>
    near('members', '70', {
      id: ['signed_int', '70'],
      office_id: ['signed_int', office],
      user_id: ['signed_int', u],
    })
  const office = near('offices', '2', { id: ['signed_int', '2'], name: ['text', 'north'] })
  const linkCatalog = catalog(table('members', { fks: memberFks }))

  test('the actor is a member of the record office', () => {
    assert.equal(
      reasonOf(settle(serial({ linkCatalog, frontier: [office, member('2', '77')] }))),
      LINKED,
    )
    assertConfirmed(serial({ linkCatalog, frontier: [office, member('8', '77')] }))
  })

  test('through a 1:1 table keyed by its own foreign key', () => {
    const profile = table('office_profiles', {
      pk: ['office_id'],
      assigned: true,
      fks: [memberFks[0]!],
    })
    const memberOf = table('members', { fks: [[['office_id'], 'office_profiles', ['office_id']]] })
    const frontier = [
      near('office_profiles', '2', { office_id: ['signed_int', '2'] }),
      member('2', '77'),
    ]
    assert.equal(
      reasonOf(settle(serial({ linkCatalog: catalog(profile, memberOf), frontier }))),
      LINKED,
    )
  })

  test('through a composite foreign key whose columns are all references', () => {
    const pair: FkSpec = [['org_id', 'office_id'], 'org_offices', ['org_id', 'office_id']]
    const records = table('records', { fks: [pair, ...RECORDS.foreignKeys.map(spec)] })
    const orgOffices = table('org_offices', {
      pk: ['org_id', 'office_id'],
      fks: [
        [['org_id'], 'orgs', ['id']],
        [['office_id'], 'offices', ['id']],
      ],
    })
    const scenario = (org: string) => {
      const key = [
        ['org_id', org],
        ['office_id', '40'],
      ] as const
      const cells: Cells = {
        org_id: ['signed_int', org],
        office_id: ['signed_int', '40'],
        contact: ['text', ACTOR.persona],
      }
      return serial({
        record: { org_id: ['signed_int', '30'], office_id: ['signed_int', '40'] },
        linkCatalog: {
          tables: [records, orgOffices, table('orgs'), table('offices'), table('users')],
        },
        frontier: [near('org_offices', compositeRowPk(key), cells)],
      })
    }
    const r = settle(scenario('30'))
    assert.ok(!r.ok && 'actorLink' in r.unsat)
    assert.equal(r.unsat.actorLink?.target.value, '[["org_id","30"],["office_id","40"]]')
    assertConfirmed(scenario('31'))
  })
})

describe('CT-4 / CT-6: the other reasons an actor may hold a row still reject', () => {
  /** A bracket write of the serial record that stores the probe's own mutation canary. */
  const DRAW = 'b7e2906c4f1d8a35e09b6c7d2f4a8135'
  const written = (o: BracketScenario, body: Readonly<Record<string, unknown>> = {}) => {
    const before = o.target!.sPre as Cells
    const after: Cells = { ...before, note: ['text', DRAW] }
    const open: Cells = { ...before, note: ['text', 'old'] }
    return {
      ...o,
      mode: 'write',
      target: { s0: open, s1: open, s2: after, s3: after },
      probe: wire(ACTOR, 'PATCH', '/api/records/4', 200, undefined, { note: DRAW, ...body }),
    } as const satisfies BracketScenario
  }

  test('TP: a serial write with `{"status": 1}` beside the actor user 1 names nobody on the wire', () => {
    assertConfirmed(written(serial({ actorId: '1' }), { status: 1 }))
    const own = [row('tasks', '1', owned(ACTOR), { title: ['text', 'own'] })]
    const extra = { s0: own, s1: own, s2: own, s3: own }
    assertConfirmed({ ...written(serial(), { status: 1 }), extra, extraTables: ['tasks'] })
  })

  test('a write that stores the actor key in a reference cell assigns the row to the actor', () => {
    const storing = (column: string, value: string) => {
      const o = written(serial({ actorId: '1' }))
      const after = { ...o.target.s2, [column]: ['signed_int', value] } as Cells
      const before = { ...o.target.s0, [column]: ['signed_int', '3'] } as Cells
      return { ...o, target: { s0: before, s1: before, s2: after, s3: after } }
    }
    for (const column of ['owner_id', 'reviewer'])
      assert.equal(reasonOf(settle(storing(column, '1'))), 'db_row_diff_actor_principal_value')
    // Paired TP: an office numbered like the actor's user key is another domain.
    assertConfirmed(storing('office_fk', '1'))
  })

  test('another row standing under the record key leaves the address ambiguous, a party user does not', () => {
    const recordFk: FkSpec = [['record_id'], 'records', ['id']]
    const beside = (t: DbLinkCatalogTable, r: DbRowObservation) =>
      reasonOf(settle(written(serial({ linkCatalog: catalog(t), frontier: [r] }))))
    const access = table('record_access', { pk: ['record_id'], assigned: true, fks: [recordFk] })
    const cells: Cells = { record_id: ['signed_int', '4'], mode: ['text', 'members'] }
    assert.equal(beside(access, near('record_access', '4', cells)), AMBIGUOUS)
    // The same access row under a host-attested owner is still no party identity row: its key is the record's.
    assert.equal(beside(access, row('record_access', '4', owned(OWNER), cells)), AMBIGUOUS)
    const pair = compositeRowPk([
      ['record_id', '4'],
      ['slot', '9'],
    ])
    const slots = table('record_slots', { pk: ['record_id', 'slot'], fks: [recordFk] })
    const slot: Cells = { record_id: ['signed_int', '4'], slot: ['signed_int', '9'] }
    assert.equal(beside(slots, near('record_slots', pair, slot)), AMBIGUOUS)
    const comment: Cells = { id: ['signed_int', '4'], body: ['text', 'hi'] }
    assert.equal(beside(table('comments'), near('comments', '4', comment)), AMBIGUOUS)
    assertConfirmed(written(serial({ actorId: '4' })))
  })

  test('self-ID, a missing-header 403, a create on the collection, a body-addressed call and a prior grant', () => {
    const o = written(serial())
    const reason = (x: BracketScenario) => reasonOf(settle(x))
    assert.equal(
      reason(written(serial(), { by: ACTOR.persona })),
      'db_row_diff_actor_principal_value',
    )
    // The peer's 403 answered a request without the header the actor's probe carried: it denies another request.
    const withHeader = {
      ...o.probe,
      requestHeaders: { ...o.probe.requestHeaders, 'x-requested-with': 'app' },
    }
    assert.equal(reason({ ...o, probe: withHeader }), 'db_row_diff_control_not_denied')
    const create = wire(ACTOR, 'POST', '/api/records', 200, undefined, { note: DRAW })
    assert.equal(
      reason({ ...o, probe: create, peerOwn: null }),
      'db_row_diff_small_int_slot_unbound',
    )
    const rpc = wire(ACTOR, 'POST', '/rpc', 200, undefined, { record: 4, note: DRAW })
    assert.equal(reason({ ...o, probe: rpc, peerOwn: null }), 'db_row_diff_small_int_slot_unbound')
    const grant = wire(OWNER, 'POST', '/api/records/4/shares', 201, undefined, { with: 'team' })
    assert.equal(reason({ ...o, prior: [grant] }), 'db_row_diff_victim_wire_write')
  })

  test('CT-6: a third tenant served or refused alike, and a share table shaped like a log', () => {
    const log = table('activity')
    const line = (u: string): Cells => ({
      id: ['signed_int', '900'],
      at: ['temporal', '2026-01-01T00:00:00Z'],
      message: ['text', `record 4 opened to user ${u}`],
    })
    const logged = (u: string) =>
      serial({ linkCatalog: catalog(log), frontier: [near('activity', '900', line(u))] })
    assert.equal(reasonOf(settle(logged('77'))), LINKED)
    assertConfirmed(logged('78'))
    const refused = { ...serial(), peerOwn: null }
    assert.equal(reasonOf(settle(refused)), 'db_row_diff_control_not_denied')
  })
})

describe('the recorded pins of both sides replay on the production sealer', () => {
  const REMINT = {
    epochId: 'epoch-1',
    ownerFkWalk: 'owned',
    proof: liveOwnershipProofOf([[{ table: 'projects', pk: PROJECT_PK }]]),
    foreignParent: false,
  } as const
  interface Pin {
    readonly id: string
    readonly request: CrossTenantDeltaRequest & { readonly dbRowDiff: DbRowBracket }
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  }
  // A confirming pin needs that seal, so the TP file keeps its pins under a key no raw-JSON replay reads.
  const PINS = { fp: 'causalSealerPins', tp: 'dbRowActorLinkPins' } as const
  for (const side of ['fp', 'tp'] as const)
    test(side, () => {
      const file = `./parity/corpus/dbown-w1-link-catalog-actor-link-${side}.json`
      const doc = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as Readonly<
        Record<string, readonly Pin[] | undefined>
      >
      const pins = doc[PINS[side]] ?? []
      assert.ok(pins.length > 0)
      for (const { id, request, expected } of pins) {
        assert.equal(expected.confirmed, side === 'tp', id)
        // The host's custody of the judged row is a live seal no JSON carries: the replay mints it again.
        const grantPremise = hostPlantedRowCustodyOf({ ...REMINT, table: 'records', pk: '4' })
        const r = createKernel().evaluateCausalProof({
          ...request,
          dbRowDiff: { ...request.dbRowDiff, grantPremise },
        })
        assert.equal(r.confirmed, expected.confirmed, id)
        if (side === 'fp') assert.equal(reasonOf(r), expected.reason, id)
      }
    })
})
