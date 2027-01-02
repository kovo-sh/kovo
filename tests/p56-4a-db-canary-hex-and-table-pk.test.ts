/**
 * P56-4a (<5s, `$0`, Rung 1): a `<tag>_<32hex>` marker decodes to its hex draw alone, and a DB bracket names its rows by
 * `(table, pk)`.
 *   - `canaryTokenOf`: the hex tail wins over the base64url reading of the whole body, whose alphabet holds `_` and every
 *     tag letter; the plain hex, base64url, JSON-quoted and email layouts decode as before;
 *   - `locateDbCanaries` finds a row that stores only the hex draw of a tagged marker, over a real SQLite file;
 *   - `buildLiveDbBracketScope`: two tables' rows sharing one pk stay two targets, each with its own owner.
 * Synthetic names only.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { canaryTokenOf, locateDbCanaries } from '../src/server/runtime/lab/db-row-canary-locate.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  buildLiveDbBracketScope,
  filterCanariesInResponse,
} from '../src/server/verify/coding-prove/prove-db-bracket-scope.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const HEX = '3f9a1c07be52d8463f9a1c07be52d846'
const HEX_2 = 'c4d01e7a95b3f8620d7ea1b94c3f5682'
/** 16 bytes as 22 base64url chars, with a `_` inside. */
const B64 = 'Zk3_pQ9xR-tLw7VnYs2HgA'

const dir = mkdtempSync(join(tmpdir(), 'p56-4a-'))
after(() => rmSync(dir, { recursive: true, force: true }))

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

function seedDb(): DbConnection {
  const file = join(dir, 'lab.sqlite')
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT);
    CREATE TABLE invoices (id INTEGER PRIMARY KEY, memo TEXT);
    INSERT INTO notes (id, title) VALUES (7, '${HEX}');
    INSERT INTO invoices (id, memo) VALUES (7, '${HEX_2}');
  `)
  db.close()
  return { engine: 'sqlite', container: 'lab-db', file }
}
const conn = seedDb()

describe('canaryTokenOf: the hex tail before the base64url draw', () => {
  for (const tag of ['kovo_tc_item', 'kovo_tc_work_order', 'kovo_tc_abc', 'tag', 'my_tag'])
    it(`${tag}_<32hex> decodes to the hex tail`, () =>
      assert.equal(canaryTokenOf(`${tag}_${HEX}`), HEX))

  it('every mint layout still decodes to its whole draw', () => {
    assert.equal(canaryTokenOf(`kovo_tc_${HEX}`), HEX)
    assert.equal(canaryTokenOf(`kovo_tc_${B64}`), B64)
    assert.equal(canaryTokenOf(`"kovo_tc_${HEX}"`), HEX)
    assert.equal(canaryTokenOf(`${HEX}@example.test`), HEX)
    assert.equal(canaryTokenOf(HEX), HEX)
  })

  it('a low-entropy, short or uppercase hex tail is no hex draw', () => {
    assert.equal(canaryTokenOf(`tag_${'ab'.repeat(16)}`), null)
    assert.equal(canaryTokenOf(`tag_${HEX.slice(1)}`), null)
    assert.equal(canaryTokenOf(`tag_${HEX.toUpperCase()}`), null)
    assert.equal(canaryTokenOf(`tag_${B64}`), null)
  })

  it('a response or a row holding only the hex draw of a tagged marker is recognised', async () => {
    const plaintext = `kovo_tc_item_${HEX}`
    const seen = filterCanariesInResponse([{ plaintext }], {
      responseBody: `{"title":"${HEX}"}`,
      responseHeaders: {},
    })
    assert.deepEqual([...seen], [plaintext])
    const located = await locateDbCanaries(
      [createDbPlant(conn, exec)],
      [{ owner: 'alice', plaintext }],
      { personas: [] },
      new AbortController().signal,
      'one',
    )
    assert.deepEqual(located, [{ kind: 'row', table: 'notes', pk: '7', plantIndex: 0 }])
  })
})

describe('buildLiveDbBracketScope: rows are bound by (table, pk)', () => {
  const planted = (table: string, markerCol: string, plaintext: string): PersonaPlantedRow => ({
    plaintext,
    table,
    pkCol: 'id',
    markerCol,
    pk: '7',
    fkParents: [],
    ownerFkWalk: 'owned',
  })
  const persona = (id: string, tenant: string, row: PersonaPlantedRow) =>
    [
      id,
      { id, authenticated: true, tenant, role: 'member', routingHeaders: {}, seedRows: [row] },
    ] as const
  const core = {
    personaMap: new Map([
      persona('alice', 'tenant_a', planted('notes', 'title', `kovo_tc_${HEX}`)),
      persona('bob', 'tenant_b', planted('invoices', 'memo', `kovo_tc_${HEX_2}`)),
    ]),
    evidence: { kind: 'unbound', reason: 'test' } as const,
    dbSnapshots: bindLabDbSnapshotPort({
      exec,
      connections: async () => ({ conns: [conn], gaps: [] }),
    }),
    onCounter: undefined,
  }
  const clock = new ProveRoundClock(liveHostRuntime)
  const round = { fork: newSharedRoundForkLedger(), explore: false, clock }
  const alice = { principal: 'alice', tenant: 'tenant_a' }
  const bob = { principal: 'bob', tenant: 'tenant_b' }

  it('two tables sharing one pk stay two targets, each with its sole owner', () => {
    assert.deepEqual(buildLiveDbBracketScope(core, round, [])?.targets, [
      { table: 'invoices', pk: '7', owner: bob },
      { table: 'notes', pk: '7', owner: alice },
    ])
  })

  it('a located row merges into its own table only; two claimants of one (table, pk) leave no owner', () => {
    const at = (table: string, owner: typeof alice) => ({ table, pk: '7', owner })
    const targets = (...located: ReturnType<typeof at>[]) =>
      buildLiveDbBracketScope(core, round, located)?.targets
    assert.deepEqual(targets(at('notes', alice), at('projects', bob)), [
      at('invoices', bob),
      at('notes', alice),
      at('projects', bob),
    ])
    assert.deepEqual(targets(at('notes', bob)), [
      at('invoices', bob),
      { table: 'notes', pk: '7', owner: null },
    ])
  })
})
