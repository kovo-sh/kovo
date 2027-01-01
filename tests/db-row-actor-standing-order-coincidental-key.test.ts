/**
 * `recall-e4e58d605c`: an unrelated row of the actor's (an order) whose small key is also a digit group of a date and time
 * kept as text in the judged row was read as named by it, and a true cross-tenant finding was rejected (Rung 1, `$0`,
 * < 5s). Every DB read is the production one over a real SQLite file (`bindLabDbSnapshotPort` -> `signRoundDbFact`) and
 * the kernel is untouched; the wire timeline is synthetic.
 *   - TP twins: the read and the write confirm whatever the order's key, either side holding the date;
 *   - clean twins: a standing row that may be a grant still links the actor, colliding dates or not, and a row left out
 *     refuses the bracket once it moves.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { DbSnapshotPhase } from '../src/server/host-db-snapshot-log.ts'
import type {
  DbRowTarget,
  DbSnapshotReadOutcome,
} from '../src/server/runtime/lab/db-row-snapshot.ts'
import type { BracketOpening } from '../src/server/runtime/lab/lab-db-row-frontier-batch.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { signRoundDbFact } from '../src/server/verify/coding-prove/prove-db-bracket-seal.ts'
import {
  ACTOR,
  assertConfirmed,
  CANARY,
  KEY,
  OWNER,
  PEER,
  PEER_PK,
  PK,
  reasonOf,
  settle,
  type BracketScenario,
  type Who,
} from './helpers/dj-dbop-bracket.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-standing-order-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const executor = {
  async run(argv: readonly string[]) {
    assertSandboxRuleArgv(argv, 'lab')
    return runFakeSqlite3Cli(argv, dir, printedRows)
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

const custody = (w: Who) => ({ principal: w.persona, tenant: w.tenant })
const TARGETS: readonly DbRowTarget[] = [
  { table: 'records', pk: PK, owner: custody(OWNER) },
  { table: 'records', pk: PEER_PK, owner: custody(PEER) },
]
/** The actor is the user 7077, the judged row's owner the user `owner`; the record was written at 10:12:30 on the 24th. */
const schema = (owner = 7003): string => `
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
  CREATE TABLE records (id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT, secret TEXT,
    exported BOOLEAN, created_at TEXT);
  CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), note TEXT, ref INTEGER);
  INSERT INTO users VALUES (${owner}, 'owner'), (7077, 'attacker'), (7005, 'peer');
  INSERT INTO records VALUES
    ('${PK}', ${owner}, 'quarterly plan', '${CANARY}', 'false', '2026-11-24 10:12:30.000Z'),
    ('${PEER_PK}', 7005, 'peer notes', 'peer-value', 'false', '2026-11-25T09:08:07.000Z');`
const order = (id: number, note = `'paid'`, ref = 'NULL'): string =>
  `INSERT INTO orders VALUES (${id}, 7077, ${note}, ${ref});`

let seq = 0
/** Every read of one bracket over a fresh database holding `seed`, `during` applied as the probe. */
async function reads(seed: string, during: string, targets = TARGETS) {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const exec = (sql: string): void => {
    const db = new DatabaseSync(file)
    db.exec(sql)
    db.close()
  }
  exec(seed)
  const conn = { engine: 'sqlite', container: 'lab-db', file } as const
  const port = bindLabDbSnapshotPort({
    exec: executor,
    connections: async () => ({ conns: [conn], gaps: [] }),
  })
  if (port.kind !== 'bound') return assert.fail(port.reason)
  const personas = [OWNER, ACTOR, PEER].map(w => ({
    ...{ handle: w.persona, tenant: w.tenant, identities: [w.persona] },
  }))
  const read = (opening: BracketOpening | null) => {
    const target = targets[0]!
    const judged = { kind: 'judged_row', target, actor: ACTOR.persona, opening } as const
    return port.capture(targets, { personas, judged, lastPresent: [] }, signal)
  }
  const first = await read(null)
  if (first.capture.kind !== 'complete') return assert.fail(JSON.stringify(first.capture))
  const opening = { links: first.capture.links, upkeep: first.upkeep }
  const second = await read(opening)
  exec(during)
  return { first, second, last: await read(opening) }
}
type Reads = Awaited<ReturnType<typeof reads>>

const scenarioOf = (mode: 'read' | 'write', r: Reads): BracketScenario => {
  const at = (tag: DbSnapshotPhase): DbSnapshotReadOutcome =>
    tag === 's0' || tag === 'sPre' ? r.first : tag === 's1' ? r.second : r.last
  return {
    mode,
    patch: (tag, fact) =>
      signRoundDbFact(
        { onCounter: () => undefined },
        { dbRowSnapshots: { epochId: 'epoch-1', signingKey: KEY } },
        { kind: 'phase', phase: tag },
        fact.span,
        at(tag),
      ),
  }
}
const QUIET = 'SELECT 1;'
const EXPORTED = `UPDATE records SET exported = 'true' WHERE id = '${PK}';`
const ordersLeftOut = ({ first }: Reads) =>
  first.upkeep.filter(u => u.row.table === 'orders').map(u => u.row.pk)

describe("an unrelated order of the actor's whose key a text date spells", () => {
  for (const [name, seed, left] of [
    ['an order key no date spells (control)', schema() + order(4711), []],
    ['the order key is the hour of the record', schema() + order(10), ['10']],
    [
      'the order key is the minute of a date in the ISO spelling',
      schema().replace('24 10', '24T10') + order(12),
      ['12'],
    ],
    [
      'several orders, each keyed by a part of it',
      schema() + order(10) + order(12) + order(24),
      ['10', '12', '24'],
    ],
    [
      "the order's own date spells the owner's key",
      schema(18) + order(4711, `'2026-11-18 08:09:07'`),
      ['4711'],
    ],
  ] as const)
    it(`TP: ${name}: read and write confirm`, async () => {
      const read = await reads(seed, QUIET)
      assert.deepEqual(ordersLeftOut(read), left)
      assertConfirmed(scenarioOf('read', read))
      assertConfirmed(scenarioOf('write', await reads(seed, EXPORTED)))
    })

  it('TP: one more row born inside the probe that only repeats the one left out: confirms', async () => {
    // Born as 13: a key no date spells, or the born row itself would read as named by the record.
    const born = `INSERT INTO orders (user_id, note) VALUES (7077, 'paid');`
    assertConfirmed(scenarioOf('read', await reads(schema() + order(12), born)))
  })

  it('TP: the probe stamping the judged row with another date leaves the order out', async () => {
    const stamped = `${EXPORTED} UPDATE records SET created_at = '2026-12-31T23:59:58.000Z' WHERE id = '${PK}';`
    const { last } = await reads(schema() + order(10), stamped)
    assert.ok(last.capture.kind === 'complete')
    assert.ok(!last.capture.links.some(l => l.table === 'orders'))
  })
})

const TEAM = `CREATE TABLE members (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), team INTEGER);
  CREATE TABLE team_shares (id INTEGER PRIMARY KEY, target_id TEXT, team INTEGER);`
const LINKED: Readonly<Record<string, string>> = {
  'a share naming the record': order(10, `'${PK}'`),
  "a delegation naming the owner's key": order(10, `'paid'`, '7003'),
  'a list of keys naming the owner': order(10, `'[7003,7009]'`),
  'a membership a share names by its key': `${TEAM}
    INSERT INTO members VALUES (10, 7077, 900); INSERT INTO team_shares VALUES (6001, '${PK}', 10);`,
  'a membership keyed by the group a share names': `
    CREATE TABLE members (team INTEGER, user_id INTEGER REFERENCES users(id), PRIMARY KEY (team, user_id));
    CREATE TABLE team_shares (id INTEGER PRIMARY KEY, target_id TEXT, team INTEGER);
    INSERT INTO members VALUES (10, 7077); INSERT INTO team_shares VALUES (6001, '${PK}', 10);`,
}

describe('a standing row of the actor that may be a grant, its key also spelled by a date', () => {
  for (const [name, seed] of Object.entries(LINKED))
    it(`never confirms: ${name}`, async () => {
      for (const [mode, during] of [
        ['read', QUIET],
        ['write', EXPORTED],
      ] as const) {
        const r = await reads(schema() + seed, during)
        assert.equal(reasonOf(settle(scenarioOf(mode, r))), 'db_row_diff_actor_linked', mode)
      }
    })

  it('a copy of the record stays in the frontier', async () => {
    const copy = await reads(schema() + order(10, `'got ${CANARY}'`), QUIET)
    assert.deepEqual(ordersLeftOut(copy), [])
    assert.equal(settle(scenarioOf('read', copy)).confirmed, false)
  })

  it("a row standing under the record's own small key stays in the frontier", async () => {
    const small = `
      CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
      CREATE TABLE records (id INTEGER PRIMARY KEY, owner_id INTEGER REFERENCES users(id), created_at TEXT);
      CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id));
      INSERT INTO users VALUES (7003, 'owner'), (7077, 'attacker'), (7005, 'peer');
      INSERT INTO records VALUES (10, 7003, '2026-11-24 10:12:30'), (9, 7005, NULL);
      INSERT INTO orders VALUES (10, 7077), (12, 7077);`
    const targets = TARGETS.map((t, i) => ({ ...t, pk: ['10', '9'][i]! }))
    const r = await reads(small, QUIET, targets)
    assert.deepEqual(ordersLeftOut(r), ['12'])
  })

  for (const [name, during] of [
    ['gone', 'DELETE FROM orders;'],
    ['changed', `UPDATE orders SET note = 'refunded';`],
    ['given to another user', 'UPDATE orders SET user_id = 7005;'],
  ] as const)
    it(`a row left out and then ${name} refuses the read`, async () => {
      const { first, last } = await reads(schema() + order(10), during)
      assert.equal(first.upkeep.length, 1)
      assert.deepEqual(last.capture, { kind: 'refused', reason: 'undeclared_grant_moved:orders' })
    })

  it('a row left out that the record comes to name moves the frontier', async () => {
    const named = `UPDATE records SET title = 'order 10' WHERE id = '${PK}';`
    const r = await reads(schema() + order(10), named)
    assert.equal(reasonOf(settle(scenarioOf('read', r))), 'db_row_diff_grant_frontier_moved')
  })
})
