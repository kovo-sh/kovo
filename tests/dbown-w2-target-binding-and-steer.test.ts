/**
 * DB-ROW-OWNERSHIP-CAUSAL W2 (Rung 1, `$0`, < 5s): what the host decides before a DB bracket opens, on real modules.
 *   - `labSnapshotOf`: the whole-lab grant scan judged by the kernel's typed walk under the scan's own link catalog, over
 *     Postgres, MySQL, MariaDB and SQLite catalogs decoded by the production reader, with random table and column names.
 *     Each grant links the actor; the same row granting somebody else, and every coincidence of small numbers, does not;
 *   - `scanGrantRows`: the catalog a real SQLite lab's scan carries, and a dangling reference that leaves every cell open;
 *   - `steerUnlinkedTarget`: a kernel `db_row_diff_actor_linked` names its colliding cells, and redrawing that one cell
 *     confirms.
 * Which row a bracket binds, end to end over a real app and lab: `crp-track-d3-db-bracket-preseeded.test.ts`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { compositeRowPk } from '../src/server/core/ids/custody-ids.ts'
import type {
  DbLinkCatalogFact,
  DbRowObservation,
  DbRowValueClass,
  HostDbRowSnapshotFact,
} from '../src/server/host-db-snapshot-log.ts'
import { evaluateActorLink } from '../src/server/kernel/causal/db-row-actor-link.ts'
import type { ActorLinkVerdict } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { IndexedRow } from '../src/server/kernel/causal/db-row-ownership.ts'
import {
  projectLinkCatalog,
  type LinkIntegrity,
} from '../src/server/runtime/lab/db-catalog-facts.ts'
import type { DbEngine } from '../src/server/runtime/lab/db-plant.ts'
import { buildSchemaGraph } from '../src/server/runtime/lab/db-plant-schema-graph.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { labSnapshotOf } from '../src/server/verify/coding-prove/prove-db-grant-closure.ts'
import {
  readRowsOf,
  steerUnlinkedTarget,
} from '../src/server/verify/coding-prove/prove-db-link-steer.ts'
import type { ProveScriptNote } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { catalogRows } from './helpers/db-row-stream.ts'
import {
  ACTOR,
  assertConfirmed,
  bracketScenario,
  CANARY,
  owned,
  OWNER,
  row,
  settle,
  type BracketScenario,
  type Cells,
} from './helpers/dj-dbop-bracket.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const party = (id: string) => ({
  ids: [],
  names: new Set([`persona-${id}`]),
  mailboxes: new Set<string>(),
  ownMailboxes: new Set<string>(),
})
const PARTIES = {
  actor: { principal: ACTOR.persona, tenant: ACTOR.tenant },
  owner: { principal: OWNER.persona, tenant: OWNER.tenant },
  actorIds: party('actor'),
  ownerIds: party('owner'),
}
const indexed = (r: DbRowObservation): IndexedRow => ({
  row: r,
  cells: new Map(r.cells.map(c => [c.column, c])),
})
const byKey = (rows: readonly DbRowObservation[]) =>
  new Map(rows.map(r => [JSON.stringify([r.table, r.pk]), indexed(r)]))

/** The verdict on `target`, its capture's own frontier `links` beside the lab scan `rows`. */
function judge(
  target: DbRowObservation,
  links: readonly DbRowObservation[],
  rows: readonly DbRowObservation[],
  linkCatalog: DbLinkCatalogFact,
): ActorLinkVerdict {
  const judged = indexed(target)
  // The walk reads the scan's catalog in place of the capture's: nothing else of the fact.
  const fact = {} as HostDbRowSnapshotFact
  const s0 = { fact, rows: byKey([target]), links: byKey(links) }
  const scan = {
    kind: 'complete' as const,
    rows,
    links: [],
    omittedTables: [],
    fkEdges: [],
    linkCatalog,
  }
  return evaluateActorLink(labSnapshotOf(s0, scan), [judged], PARTIES)
}

// ---------------------------------------------------------------------------------------- the engine matrix

/** A column as an engine's catalog reports it. */
type Kind = 'serial' | 'int' | 'text' | 'flag' | 'money' | 'whole_numeric' | 'narrow_int'
const isMysql = (engine: DbEngine): boolean => engine === 'mysql' || engine === 'mariadb'

/** `kind` in `engine`'s own spelling: MySQL has no boolean but `tinyint(1)`, SQLite no scale the engine enforces. */
function typed(engine: DbEngine, kind: Kind): { cls: DbRowValueClass; facts: object } {
  switch (kind) {
    case 'serial':
      return { cls: 'signed_int', facts: { ty: 'integer', fill: 'engine_filled' } }
    case 'int':
      return { cls: 'signed_int', facts: { ty: 'integer' } }
    case 'text':
      return { cls: 'text', facts: { ty: 'text' } }
    case 'flag':
      return isMysql(engine)
        ? { cls: 'boolean', facts: { ty: 'tinyint(1)', tiny1: 1 } }
        : { cls: 'boolean', facts: { ty: 'boolean' } }
    case 'money':
      return { cls: 'other', facts: { ty: 'decimal(19,6)', scale: 6 } }
    case 'whole_numeric':
      return { cls: 'other', facts: { ty: 'numeric(10,0)', scale: 0 } }
    case 'narrow_int':
      return { cls: 'signed_int', facts: { ty: 'tinyint' } }
    default: {
      const unreachable: never = kind
      throw new TypeError(String(unreachable))
    }
  }
}

interface TableSpec {
  readonly columns: Readonly<Record<string, Kind>>
  readonly key: readonly string[]
  readonly refs?: Readonly<Record<string, readonly [table: string, column: string]>>
}
type Lab = Readonly<Record<string, TableSpec>>

/** The link catalog the production decoder and projector make of `lab` on `engine`, over `rows`. */
function catalogOf(
  engine: DbEngine,
  lab: Lab,
  rows: readonly DbRowObservation[],
  integrity: LinkIntegrity = engine === 'sqlite'
    ? { kind: 'sqlite_checked', passed: true }
    : { kind: 'server_enforced' },
): DbLinkCatalogFact {
  const tables = Object.entries(lab)
  const graph = buildSchemaGraph(
    engine,
    catalogRows(engine, {
      columns: tables.flatMap(([t, spec]) =>
        Object.entries(spec.columns).map(([c, kind]) => {
          const { cls, facts } = typed(engine, kind)
          return { t, c, cls, fill: 'nullable', ...facts }
        }),
      ),
      primaryKeys: tables.flatMap(([t, spec]) => spec.key.map((c, i) => ({ t, c, seq: i + 1 }))),
      foreignKeys: tables.flatMap(([t, spec]) =>
        Object.entries(spec.refs ?? {}).map(([c, [rt, rc]]) => ({
          ...{ t, k: `fk_${t}_${c}`, seq: 1, c, rt, rc },
        })),
      ),
    }),
  )
  return projectLinkCatalog(graph, rows, integrity)
}

/** Random names, so nothing here can rest on what a table or column is called. */
const name = (): string =>
  [...randomBytes(12)].map(b => String.fromCharCode(97 + (b % 26))).join('')
const N = Object.fromEntries(
  ['users', 'records', 'id', 'owner', 'rate', 'hidden', 'gadgets', 'shelves', 'shelf', 'buyer']
    .concat(['grants', 'thing', 'who', 'kind', 'note'])
    .map(k => [k, name()]),
) as Record<string, string>
const n = (k: string): string => N[k] ?? assert.fail(`no name for ${k}`)

const BASE: Lab = {
  [n('users')]: { columns: { [n('id')]: 'serial', [n('note')]: 'text' }, key: [n('id')] },
  [n('records')]: {
    columns: {
      ...{ [n('id')]: 'serial', [n('owner')]: 'int', [n('rate')]: 'money', [n('hidden')]: 'flag' },
    },
    key: [n('id')],
    refs: { [n('owner')]: [n('users'), n('id')] },
  },
}
/** The rows of `lab`'s table `t`, each cell classed as its column is on `engine`. */
const rowIn =
  (engine: DbEngine, lab: Lab) =>
  (t: string, cells: Readonly<Record<string, string>>, who: typeof OWNER | null = null) => {
    const spec = lab[t] ?? assert.fail(`no table ${t}`)
    const spelled = spec.key.map(k => [k, cells[k]!] as const)
    const pk = spelled.length === 1 ? spelled[0]![1] : compositeRowPk(spelled)
    const custody = who === null ? ({ kind: 'owner_identity_unresolved' } as const) : owned(who)
    const typedCells = Object.entries(cells).map(
      ([c, v]) => [c, [typed(engine, spec.columns[c]!).cls, v]] as const,
    )
    return row(t, pk, custody, Object.fromEntries(typedCells) as Cells)
  }

/** The owner's (user 3) record 4 against the actor, user 1, over a lab holding `extra` tables and `rows` of them. */
function verdictOf(
  engine: DbEngine,
  extra: Lab,
  rows: (make: ReturnType<typeof rowIn>) => readonly DbRowObservation[],
  integrity?: LinkIntegrity,
): ActorLinkVerdict {
  const lab = { ...BASE, ...extra }
  const make = rowIn(engine, lab)
  const target = make(
    n('records'),
    { [n('id')]: '4', [n('owner')]: '3', [n('rate')]: '1.000000', [n('hidden')]: '1' },
    OWNER,
  )
  const users = [
    make(n('users'), { [n('id')]: '3', [n('note')]: 'first' }, OWNER),
    make(n('users'), { [n('id')]: '1', [n('note')]: 'second' }, ACTOR),
  ]
  const scanned = rows(make)
  return judge(
    target,
    users,
    scanned,
    catalogOf(engine, lab, [target, ...users, ...scanned], integrity),
  )
}

const COLUMN = { id: n('id'), thing: n('thing'), who: n('who') }
/** One table granting the record `thing` to the user `who`, however it declares either. */
const GRANTS: Readonly<Record<string, TableSpec>> = {
  'no foreign key at all': {
    columns: { [COLUMN.id]: 'serial', [COLUMN.thing]: 'int', [COLUMN.who]: 'int' },
    key: [COLUMN.id],
  },
  'a polymorphic target beside a declared user': {
    columns: {
      ...{ [COLUMN.id]: 'serial', [n('kind')]: 'text' },
      ...{ [COLUMN.thing]: 'int', [COLUMN.who]: 'int' },
    },
    key: [COLUMN.id],
    refs: { [COLUMN.who]: [n('users'), n('id')] },
  },
  'whole-number NUMERIC(10,0) columns': {
    columns: {
      [COLUMN.id]: 'serial',
      [COLUMN.thing]: 'whole_numeric',
      [COLUMN.who]: 'whole_numeric',
    },
    key: [COLUMN.id],
  },
  'TINYINT columns with no display width': {
    columns: { [COLUMN.id]: 'serial', [COLUMN.thing]: 'narrow_int', [COLUMN.who]: 'narrow_int' },
    key: [COLUMN.id],
  },
  'a composite-key join table': {
    columns: { [COLUMN.thing]: 'int', [COLUMN.who]: 'int' },
    key: [COLUMN.thing, COLUMN.who],
    refs: { [COLUMN.thing]: [n('records'), n('id')], [COLUMN.who]: [n('users'), n('id')] },
  },
  'a 1:1 table keyed by its foreign key': {
    columns: { [COLUMN.thing]: 'int', [COLUMN.who]: 'int' },
    key: [COLUMN.thing],
    refs: { [COLUMN.thing]: [n('records'), n('id')], [COLUMN.who]: [n('users'), n('id')] },
  },
}

/** A gadget numbered like the record, bought by the actor: its flag, price and shelf spell the record's key or `1`. */
const NOISE: Lab = {
  [n('shelves')]: { columns: { [n('id')]: 'serial' }, key: [n('id')] },
  [n('gadgets')]: {
    columns: {
      ...{ [n('id')]: 'serial', [n('rate')]: 'money', [n('hidden')]: 'flag' },
      ...{ [n('shelf')]: 'int', [n('buyer')]: 'int' },
    },
    key: [n('id')],
    refs: { [n('shelf')]: [n('shelves'), n('id')], [n('buyer')]: [n('users'), n('id')] },
  },
}
const noiseRows = (make: ReturnType<typeof rowIn>) => [
  make(n('shelves'), { [n('id')]: '4' }),
  make(n('gadgets'), {
    ...{ [n('id')]: '4', [n('rate')]: '4.000000', [n('hidden')]: '1' },
    ...{ [n('shelf')]: '4', [n('buyer')]: '1' },
  }),
]

for (const engine of ['postgres', 'mysql', 'mariadb', 'sqlite'] as const)
  describe(`labSnapshotOf over a ${engine} catalog`, () => {
    it('TP: a flag, a fraction, another counter and an unrelated reference link nobody', () => {
      assert.deepEqual(verdictOf(engine, NOISE, noiseRows), { kind: 'clear' })
    })

    for (const [how, table] of Object.entries(GRANTS))
      it(`a grant is seen: ${how}`, () => {
        const extra = { [n('grants')]: table }
        const granting = (who: string) =>
          verdictOf(engine, extra, make => {
            const all = {
              [COLUMN.id]: '61',
              [n('kind')]: 'record',
              [COLUMN.thing]: '4',
              [COLUMN.who]: who,
            }
            const cells = Object.entries(all).filter(([c]) => c in table.columns)
            return [make(n('grants'), Object.fromEntries(cells))]
          })
        const linked = granting('1')
        assert.ok(linked.kind === 'linked', how)
        assert.equal(linked.witness.target.table, n('records'))
        assert.equal(linked.witness.path?.[0]?.table, n('grants'))
        // Paired TP: the same row grants a user who is neither party.
        assert.deepEqual(granting('9'), { kind: 'clear' })
      })
  })

describe('labSnapshotOf where one engine differs', () => {
  for (const engine of ['mysql', 'mariadb'] as const)
    it(`${engine}: a tinyint(1) some row holds a 7 in is a number, so its 1 may name the user 1`, () => {
      const table: TableSpec = {
        columns: { [COLUMN.id]: 'serial', [COLUMN.thing]: 'int', [COLUMN.who]: 'flag' },
        key: [COLUMN.id],
      }
      const grants = (other: string) =>
        verdictOf(engine, { [n('grants')]: table }, make => [
          make(n('grants'), { [COLUMN.id]: '61', [COLUMN.thing]: '4', [COLUMN.who]: '1' }),
          make(n('grants'), { [COLUMN.id]: '62', [COLUMN.thing]: '90', [COLUMN.who]: other }),
        ])
      assert.equal(grants('7').kind, 'linked')
      // Paired TP: a column holding only 0 and 1 is a flag, and names nobody.
      assert.deepEqual(grants('0'), { kind: 'clear' })
    })

  it('sqlite: rows its foreign keys do not cover leave every cell open, so a coincidence links', () => {
    const failed = { kind: 'sqlite_checked', passed: false } as const
    assert.equal(verdictOf('sqlite', NOISE, noiseRows, failed).kind, 'linked')
  })
})

// ---------------------------------------------------------------------------------------- the scan's own catalog

const dir = mkdtempSync(join(tmpdir(), 'dbown-w2-'))
after(() => rmSync(dir, { recursive: true, force: true }))

describe('scanGrantRows carries the link catalog of the lab it read', () => {
  const executor = {
    async run(argv: readonly string[]) {
      assertSandboxRuleArgv(argv, 'lab')
      return runFakeSqlite3Cli(argv, dir, printedRows)
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  let seq = 0
  async function scanOf(extra: string) {
    const file = join(dir, `lab-${++seq}.sqlite`)
    const db = new DatabaseSync(file, { enableForeignKeyConstraints: false })
    db.exec(`
      CREATE TABLE users (id INTEGER PRIMARY KEY);
      CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id));
      CREATE TABLE pairs (a INTEGER, b INTEGER, PRIMARY KEY (a, b));
      INSERT INTO users VALUES (3); INSERT INTO notes VALUES (4, 3); INSERT INTO pairs VALUES (4, 9);
      ${extra}`)
    db.close()
    const conns = [{ engine: 'sqlite', container: 'lab-db', file } as const]
    const port = bindLabDbSnapshotPort({
      exec: executor,
      connections: async () => ({ conns, gaps: [] }),
    })
    if (port.kind !== 'bound') return assert.fail(port.reason)
    const signal = new AbortController().signal
    const unknown = await port.scanGrantRows(7, signal)
    assert.deepEqual(unknown, { kind: 'refused', reason: 'lab_db_plant_unknown' })
    const scan = await port.scanGrantRows(0, signal)
    assert.ok(scan.kind === 'complete', JSON.stringify(scan))
    return scan.linkCatalog
  }

  it('every table a row sits in, with its keys', async () => {
    const catalog = await scanOf('')
    assert.equal(catalog.sqliteFkCheckPassed, true)
    assert.deepEqual(
      catalog.tables.map(t => [t.table, t.primaryKey, t.pkEngineFilled, t.foreignKeys.length]),
      [
        ['notes', ['id'], true, 1],
        ['pairs', ['a', 'b'], false, 0],
        ['users', ['id'], true, 0],
      ],
    )
  })

  it('a dangling reference fails the check', async () => {
    const catalog = await scanOf('INSERT INTO notes VALUES (5, 999);')
    assert.equal(catalog.sqliteFkCheckPassed, false)
  })
})

// ---------------------------------------------------------------------------------------- steering

describe('steerUnlinkedTarget', () => {
  const table = (t: string, refs: readonly (readonly [string, string])[] = []) => ({
    ...{ table: t, primaryKey: ['id'], pkEngineFilled: true, fractionalOrFloatColumns: [] },
    foreignKeys: refs.map(([c, refTable]) => ({ columns: [c], refTable, refColumns: ['id'] })),
  })
  /** The owner's record 4 carrying `team`, read by the actor, user 77 of team 7. */
  const scenario = (team: string): BracketScenario => {
    const cells: Cells = {
      ...{ id: ['signed_int', '4'], owner_id: ['signed_int', '3'] },
      ...{ team_no: ['signed_int', team], secret: ['text', CANARY] },
    }
    const user = (who: typeof OWNER, id: string, no: string) =>
      row('users', id, owned(who), { id: ['signed_int', id], team_no: ['signed_int', no] })
    return {
      ...{ pk: '4', peerPk: '5', target: { sPre: cells, sPost: cells } },
      peerCells: { id: ['signed_int', '5'], team_no: ['signed_int', '90'] },
      linkCatalog: { tables: [table('records', [['owner_id', 'users']]), table('users')] },
      frontier: [user(OWNER, '3', '12'), user(ACTOR, '77', '7')],
    }
  }
  const steer = (o: BracketScenario) => {
    const verdict = settle(o)
    const counters: string[] = []
    const notes = new Map<string, ProveScriptNote>()
    const link = !verdict.ok && 'actorLink' in verdict.unsat ? verdict.unsat.actorLink : undefined
    const read = readRowsOf(bracketScenario(o).snaps.get('sPre'))
    steerUnlinkedTarget({ onCounter: c => void counters.push(c) }, { notes }, link, read)
    return { verdict, counters, note: [...notes.values()].map(x => x.detail).join('\n') }
  }

  it('names the colliding cells of a linked row, and redrawing that cell confirms', () => {
    const { verdict, counters, note } = steer(scenario('7'))
    assert.equal(verdict.ok, false)
    assert.deepEqual(counters, ['coding_prove.db_row_bracket.actor_link_steered'])
    assert.ok(
      note.startsWith('records.team_no=7 matches actor(users#77).team_no=7 [shared_value]. '),
      note,
    )
    assert.match(note, /Probe another records row of the same owner/)
    assertConfirmed(scenario('8'))
  })

  it('says nothing when no link rejected the bracket', () => {
    const { counters, note } = steer(scenario('8'))
    assert.deepEqual([counters, note], [[], ''])
  })
})
