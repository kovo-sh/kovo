/**
 * DJ-DB-OWNERSHIP-PLANE G7 (<5s, `$0`, Rung 1): canary location reads each database ONCE for every round token.
 *   - `locateDbCanaries` over two real SQLite plants (one holding 8 canaries, one empty sibling database) issues at most
 *     ONE containment lookup per plant (never one per canary), never resolves the live owner plane nor reads a row on
 *     the 0-hit sibling, and still refuses `row_ambiguous` on a duplicate copy in another table or another database
 *     (CE-12 DB-wide single-cell uniqueness).
 *   - `filterCanariesInResponse` names only the canaries whose kernel token a response disclosed (body or header).
 *   - `locatedTargetsOf` gated `when_disclosed_by` a probe that disclosed no round canary reads no database at all;
 *     one that disclosed any locates EVERY round canary (the live scope never shrinks to the disclosed ones).
 * The replay's one-locate-per-round dedup is pinned end to end in `dj-dbop-g5b-bind-probe-and-subview-e2e.test.ts`.
 * Synthetic names only.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createDbPlant,
  type DbPlant,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { locateDbCanaries } from '../src/server/runtime/lab/db-row-canary-locate.ts'
import type { CanaryLocation, DbSnapshotPort } from '../src/server/runtime/lab/db-row-snapshot.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  filterCanariesInResponse,
  locatedTargetsOf,
} from '../src/server/verify/coding-prove/prove-db-bracket-scope.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const dir = mkdtempSync(join(tmpdir(), 'dj-dbop-g7-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/** A production host DB-plant marker (a 16-byte draw as 32 hex). */
const marker = (): string => `kovo_tc_${randomBytes(16).toString('hex')}`

const exec: DbPlantExecutor = {
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    const db = new DatabaseSync(argv.at(-2)!, { readOnly: argv.includes('-readonly') })
    try {
      return printedRows(db, argv.at(-1)!)
    } finally {
      db.close()
    }
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

let seq = 0
function dbFile(sql: string): string {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(sql)
  db.close()
  return file
}

const USERS = `
  CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
  INSERT INTO users (id, email) VALUES (101, 'alice@org-a.test'), (102, 'bob@org-b.test');`

/** The app database: 8 of bob's notes, each holding one canary in its title. */
function appDb(canaries: readonly string[], extra = ''): string {
  const notes = canaries.map((c, i) => `(${i + 1}, 102, '${c}')`).join(', ')
  return dbFile(`${USERS}
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT);
    CREATE TABLE activity_feed (id INTEGER PRIMARY KEY, summary TEXT);
    INSERT INTO notes (id, owner_id, title) VALUES ${notes};
    ${extra}`)
}

/** An auxiliary sibling database: text columns, users of its own, no canary unless `extra` plants one. */
const siblingDb = (extra = ''): string =>
  dbFile(`${USERS}
    CREATE TABLE settings (id INTEGER PRIMARY KEY, label TEXT);
    INSERT INTO settings (id, label) VALUES (1, 'theme');
    ${extra}`)

type Spied = { readonly plant: DbPlant; readonly calls: Map<string, number> }

/** The production plant over `file`, every port method call counted by name, those of its snapshot views included. */
function spiedPlant(file: string): Spied {
  const inner = createDbPlant({ engine: 'sqlite', container: 'lab-db', file }, exec)
  const calls = new Map<string, number>()
  const spied = (port: DbPlant): DbPlant =>
    new Proxy(port, {
      get(target, prop, receiver) {
        const v: unknown = Reflect.get(target, prop, receiver)
        if (typeof v !== 'function') return v
        return (...args: unknown[]) => {
          calls.set(String(prop), (calls.get(String(prop)) ?? 0) + 1)
          if (prop === 'readSnapshot') {
            const [signal, body] = args as Parameters<DbPlant['readSnapshot']>
            return target.readSnapshot(signal, view => body(spied(view)))
          }
          return (v as (...a: unknown[]) => unknown).apply(target, args)
        }
      },
    })
  const plant = spied(inner)
  return { plant, calls }
}

const ownership = {
  personas: [
    { handle: 'alice', tenant: 'tenant_a', identities: ['alice', 'alice@org-a.test'] },
    { handle: 'bob', tenant: 'tenant_b', identities: ['bob', 'bob@org-b.test'] },
  ],
}

const locate = (plants: readonly Spied[], canaries: readonly string[]) =>
  locateDbCanaries(
    plants.map(p => p.plant),
    canaries.map(plaintext => ({ owner: 'bob', plaintext })),
    ownership,
    new AbortController().signal,
  )

describe('G7: locateDbCanaries scans each database once for every token', () => {
  it('8 canaries: one containment lookup per plant, and the 0-hit sibling resolves and reads nothing', async () => {
    const canaries = Array.from({ length: 8 }, marker)
    const app = spiedPlant(appDb(canaries))
    const sibling = spiedPlant(siblingDb())
    const locs = await locate([app, sibling], canaries)
    assert.deepEqual(
      locs,
      canaries.map((_, i): CanaryLocation => ({
        kind: 'row',
        table: 'notes',
        pk: String(i + 1),
        plantIndex: 0,
      })),
    )
    assert.equal(app.calls.get('lookupContainingKeys'), 1, JSON.stringify([...app.calls]))
    assert.equal(sibling.calls.get('lookupContainingKeys'), 1, JSON.stringify([...sibling.calls]))
    assert.equal(sibling.calls.get('introspect'), 1)
    // No live owner plane (`resolveIdentities`' key lookups and whole-row reads) and no row read on the sibling.
    assert.equal(sibling.calls.get('selectRows') ?? 0, 0, JSON.stringify([...sibling.calls]))
    assert.equal(sibling.calls.get('lookupKeys') ?? 0, 0, JSON.stringify([...sibling.calls]))
  })

  it('a token-free round reads no database at all', async () => {
    const app = spiedPlant(appDb([marker()]))
    assert.deepEqual(await locate([app], ['not-a-host-draw']), [
      { kind: 'refused', reason: 'canary_untokened' },
    ])
    assert.equal(app.calls.size, 0, JSON.stringify([...app.calls]))
  })

  it('CE-12: a duplicate copy in another table or another database still refuses row_ambiguous', async () => {
    const canaries = Array.from({ length: 8 }, marker)
    const [inFeed, inSibling] = [canaries[2]!, canaries[5]!]
    const app = spiedPlant(
      appDb(canaries, `INSERT INTO activity_feed (id, summary) VALUES (1, 'shared: ${inFeed}');`),
    )
    const sibling = spiedPlant(
      siblingDb(`INSERT INTO settings (id, label) VALUES (2, 'copy ${inSibling} here');`),
    )
    const locs = await locate([app, sibling], canaries)
    // The 0-FK feed copy stays refused (typed `owned_plus_no_fk_copy`), as does a copy in another database.
    const ambiguous = (cause: string) => ({ kind: 'refused', reason: 'row_ambiguous', cause })
    assert.deepEqual(locs[2], ambiguous('owned_plus_no_fk_copy'))
    assert.deepEqual(locs[5], ambiguous('multiple_databases'))
    for (const i of [0, 1, 3, 4, 6, 7])
      assert.deepEqual(
        locs[i],
        { kind: 'row', table: 'notes', pk: String(i + 1), plantIndex: 0 },
        `canary ${i}`,
      )
    assert.equal(app.calls.get('lookupContainingKeys'), 1)
    assert.equal(sibling.calls.get('lookupContainingKeys'), 1)
  })

  it('a row holding one canary in two cells is named, in the database it sits in', async () => {
    const c = marker()
    const app = spiedPlant(
      dbFile(`${USERS}
        CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER REFERENCES users(id), title TEXT, body TEXT);
        INSERT INTO notes (id, owner_id, title, body) VALUES (1, 102, '${c}', 'see ${c}');`),
    )
    assert.deepEqual(await locate([spiedPlant(siblingDb()), app], [c]), [
      { kind: 'row', table: 'notes', pk: '1', plantIndex: 1 },
    ])
  })

  it('a matched row whose cells read no token back refuses as token_unread', async () => {
    const c = marker()
    const { plant } = spiedPlant(appDb([c]))
    // The database moved the cells between the engine's match and the row read: nothing shows the row holds the canary.
    const blank = (port: DbPlant): DbPlant => ({
      ...port,
      readSnapshot: (signal, body) => port.readSnapshot(signal, view => body(blank(view))),
      selectRows: async (...asked) =>
        (await port.selectRows(...asked)).map(o =>
          o.kind === 'refused' ? o : { ...o, rows: o.rows.map(cells => cells.map(() => null)) },
        ),
    })
    assert.deepEqual(await locate([{ plant: blank(plant), calls: new Map() }], [c]), [
      { kind: 'refused', reason: 'row_ambiguous', cause: 'token_unread' },
    ])
  })

  it('several rows or databases holding one canary never name a row', async () => {
    const [inFeed, inSibling] = [marker(), marker()]
    const app = spiedPlant(
      appDb([inFeed, inSibling], `INSERT INTO activity_feed VALUES (1, '${inFeed}');`),
    )
    const sibling = spiedPlant(siblingDb(`INSERT INTO settings VALUES (2, '${inSibling}');`))
    const locs = await locate([app, sibling], [inFeed, inSibling])
    assert.deepEqual(
      locs.map(l => l.kind === 'refused' && l.reason === 'row_ambiguous' && l.cause),
      ['owned_plus_no_fk_copy', 'multiple_databases'],
    )
  })
})

describe('G7: filterCanariesInResponse', () => {
  const [a, b, c] = [marker(), marker(), marker()]
  const tokenOf = (p: string): string => p.slice('kovo_tc_'.length)

  it('names only the canaries whose kernel token the body or a header value disclosed', () => {
    const got = filterCanariesInResponse([{ plaintext: a }, { plaintext: b }, { plaintext: c }], {
      responseBody: JSON.stringify({ title: `x ${tokenOf(a)} y` }),
      responseHeaders: { 'X-Note-Title': tokenOf(b) },
    })
    assert.deepEqual([...got].sort(), [a, b].sort())
  })

  it('a plaintext with no whole host draw is never disclosed', () => {
    const got = filterCanariesInResponse([{ plaintext: 'kovo_tc_short' }], {
      responseBody: 'kovo_tc_short',
      responseHeaders: {},
    })
    assert.equal(got.size, 0)
  })
})

describe('G7: locatedTargetsOf gated when_disclosed_by a replayed probe', () => {
  const [bobC, carolC] = [marker(), marker()]
  const planted = (pk: string, plaintext: string): PersonaPlantedRow => ({
    plaintext,
    table: 'notes',
    pkCol: 'id',
    markerCol: 'title',
    pk,
    fkParents: [],
    ownerFkWalk: 'owned',
  })

  function harness() {
    const located: string[][] = []
    const counters: string[] = []
    const port: DbSnapshotPort = {
      kind: 'bound',
      capture: () => Promise.reject(new Error('unused')),
      captureScope: () => Promise.reject(new Error('unused')),
      streamScope: () => Promise.reject(new Error('unused')),
      digestScope: () => Promise.reject(new Error('unused')),
      drainSessions: () => Promise.reject(new Error('unused')),
      locateAddressedRows: () => Promise.reject(new Error('unused')),
      scanGrantRows: () => Promise.reject(new Error('unused')),
      locateOwnedRows: () => Promise.reject(new Error('unused')),
      capturePlant: () => Promise.reject(new Error('unused')),
      locate: async canaries => {
        located.push(canaries.map(c => c.plaintext))
        return canaries.map((c): CanaryLocation => {
          const pk = c.plaintext === bobC ? '1' : '3'
          return { kind: 'row', table: 'notes', pk, plantIndex: 0 }
        })
      },
    }
    const core = testProveHostCore({
      dbSnapshots: port,
      personas: [
        { ...testProvePersona('bob', 'tenant_b'), seedRows: [planted('1', bobC)] },
        { ...testProvePersona('carol', 'tenant_c'), seedRows: [planted('3', carolC)] },
      ],
      evidence: { kind: 'recorded', factLog: new HostFactLog({}), recordedIds: new Set() },
      onCounter: name => void counters.push(name),
    })
    const state = {
      exchanges: [],
      canaries: [],
      notes: [],
      fork: newSharedRoundForkLedger(),
      clock: new ProveRoundClock(liveHostRuntime),
    } as unknown as RoundState
    return { core, state, located, counters }
  }

  it('a probe that disclosed no round canary never calls port.locate', async () => {
    const h = harness()
    const probe = { responseBody: '{"ok":true}', responseHeaders: {} }
    const got = await locatedTargetsOf(h.core, h.state, new AbortController().signal, {
      kind: 'when_disclosed_by',
      probe,
    })
    assert.deepEqual(got, [])
    assert.deepEqual(h.located, [])
    assert.ok(h.counters.includes('coding_prove.db_canary_locate.undisclosed'), String(h.counters))
  })

  it('a probe that disclosed one canary locates EVERY round canary once (the scope never shrinks)', async () => {
    const h = harness()
    const probe = {
      responseBody: `{"title":"${bobC.slice('kovo_tc_'.length)}"}`,
      responseHeaders: {},
    }
    const got = await locatedTargetsOf(h.core, h.state, new AbortController().signal, {
      kind: 'when_disclosed_by',
      probe,
    })
    assert.deepEqual(h.located, [[bobC, carolC]])
    assert.deepEqual(
      got.map(l => [l.target.pk, l.plaintext]),
      [
        ['1', bobC],
        ['3', carolC],
      ],
    )
  })
})
