/**
 * DBOP-READ-CORE W0 `w0-lab-lineage-and-cause` (Rung 1, hermetic SQLite, `$0`, < 5s):
 *   - E1: a `>= 2`-hop owned row (`reviews -> articles -> tenants`) is `owned` with a `multihop_fk_walk` proof carrying
 *     the whole walked chain (`[articles, tenants]`), through `classifyRowWithFrontier` and the signed capture's
 *     `ownerProofs`; a shared intermediate container (a foreign FK parent, or a pure share link to another tenant, on
 *     the intermediate article) is `owner_fk_foreign` (0 FP); an owner's identity row is an `identity_row` proof;
 *   - E2: `locateDbCanaries` judges contested rows by the full live walk and refuses every multi-row set with a typed
 *     `AmbiguousCause`: a 0-FK audit copy beside the owned row stays refused (`owned_plus_no_fk_copy`, CE-12), as do
 *     `multiple_owned_rows` and `multiple_databases` (several cells of ONE row name it); an FK-dominant walked pair still narrows;
 *     `requestVerdict` covers `unkeyed_companion` / `unowned_copy` and `standingOf` every `RowOwnerCustody`;
 *     a copy in a composite-key or key-less table refuses too, whatever text surrounds the draw in its cell;
 *   - P38 `created_wire_key`: `requestVerdict` narrows an all-owned, non-FK-dominated pair to the ONE row the create's
 *     wire keys name; a key naming both rows, or none, stays `multiple_owned_rows`, and a no-FK or foreign copy refuses
 *     before any key narrowing.
 * Synthetic names only (`articles`, `reviews`, `alice` / `bob` / `carol`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { RowOwnerCustody } from '../src/server/host-db-snapshot-log.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { locateDbCanaries } from '../src/server/runtime/lab/db-row-canary-locate.ts'
import { captureDbRowSnapshot } from '../src/server/runtime/lab/db-row-snapshot.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { classifyRowWithFrontier } from '../src/server/runtime/lab/lab-db-row-frontier.ts'
import {
  requestVerdict,
  resolveLiveRowOwnership,
  standingOf,
  type Hit,
  type HitStanding,
} from '../src/server/runtime/lab/lab-db-row-ownership.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const marker = (): string => `kovo_tc_${randomBytes(16).toString('hex')}`
const PERSONAS: readonly LabPlantPersona[] = [
  { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
  { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
  { handle: 'carol', tenant: 'tenant_c', identities: ['carol'] },
]
const BOB = { principal: 'bob', tenant: 'tenant_b' }
const CTX = { personas: PERSONAS }

const dir = mkdtempSync(join(tmpdir(), 'dj-dbop-multihop-'))
after(() => rmSync(dir, { recursive: true, force: true }))

let seq = 0
/** `reviews -> articles -> tenants` (bob's tenant is `tenants:2`); `audit_log` declares no FK in or out. */
function seedDb(extraSql = ''): string {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  // A throwaway fixture: no fsync per statement (the seed, not the reads, dominated the wall time).
  db.exec('PRAGMA journal_mode = MEMORY; PRAGMA synchronous = OFF;')
  db.exec(`BEGIN;
    CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL,
      tenant_id INTEGER NOT NULL REFERENCES tenants(id));
    CREATE TABLE sessions (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id));
    CREATE TABLE articles (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id),
      partner_tenant_id INTEGER REFERENCES tenants(id), title TEXT);
    CREATE TABLE article_shares (article_id INTEGER NOT NULL REFERENCES articles(id),
      tenant_id INTEGER NOT NULL REFERENCES tenants(id), PRIMARY KEY (article_id, tenant_id));
    CREATE TABLE reviews (id INTEGER PRIMARY KEY, article_id INTEGER NOT NULL REFERENCES articles(id),
      title TEXT, body TEXT);
    CREATE TABLE review_notes (id INTEGER PRIMARY KEY, review_id INTEGER NOT NULL REFERENCES reviews(id), body TEXT);
    CREATE TABLE audit_log (id INTEGER PRIMARY KEY, ref_type TEXT, ref_id INTEGER, diff TEXT);
    INSERT INTO tenants (id, name) VALUES (1, 'ta'), (2, 'tb'), (3, 'tc');
    INSERT INTO users (id, username, tenant_id) VALUES (101, 'alice', 1), (102, 'bob', 2), (103, 'carol', 3);
    INSERT INTO articles (id, tenant_id, partner_tenant_id, title) VALUES (10, 2, NULL, 'a10'), (11, 2, 1, 'a11');
    ${extraSql}
    COMMIT;`)
  db.close()
  return file
}

function sqliteExecutor(): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      return runFakeSqlite3Cli(argv, dir, (db, sql) => {
        return printedRows(db, sql)
      })
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

const conn = (file: string): DbConnection => ({ engine: 'sqlite', container: 'lab-db', file })
const plantOf = (file: string) => createDbPlant(conn(file), sqliteExecutor())
const signal = (): AbortSignal => new AbortController().signal

async function classify(file: string, table: string, pk: string) {
  const plant = plantOf(file)
  const res = await resolveLiveRowOwnership(plant, PERSONAS, signal())
  const c = await classifyRowWithFrontier(plant, { table, pk, owner: BOB }, res, signal())
  assert.equal(c.kind, 'classified')
  if (c.kind !== 'classified') throw new Error('unreachable')
  return c.custody
}

describe('E1: multi-hop walked LiveOwnershipProof', () => {
  it('a 2-hop review -> article -> tenant row is owned with its full walked chain', async () => {
    const file = seedDb(`INSERT INTO reviews (id, article_id, title) VALUES (5, 10, 'r5');`)
    const custody = await classify(file, 'reviews', '5')
    assert.equal(custody.kind, 'owned')
    if (custody.kind !== 'owned') return
    assert.deepEqual(custody.owner, { kind: 'owned', ...BOB })
    assert.deepEqual(custody.proof, {
      kind: 'multihop_fk_walk',
      lineage: [
        { table: 'articles', pk: '10' },
        { table: 'tenants', pk: '2' },
      ],
    })
    const plant = plantOf(file)
    const out = await captureDbRowSnapshot(
      plant,
      [{ table: 'reviews', pk: '5', owner: BOB }],
      CTX,
      signal(),
      await plant.introspect(signal()),
    )
    assert.equal(out.capture.kind, 'complete')
    assert.deepEqual(out.ownerProofs.get(JSON.stringify(['reviews', '5'])), custody.proof)
  })

  it('a shared intermediate container is rejected: a foreign FK parent on the article', async () => {
    const file = seedDb(`INSERT INTO reviews (id, article_id, title) VALUES (6, 11, 'r6');`)
    assert.deepEqual(await classify(file, 'reviews', '6'), {
      kind: 'unowned',
      owner: { kind: 'owner_fk_foreign' },
    })
  })

  it('a shared intermediate container is rejected: a pure share link to another tenant', async () => {
    const file = seedDb(`INSERT INTO reviews (id, article_id, title) VALUES (5, 10, 'r5');
      INSERT INTO article_shares (article_id, tenant_id) VALUES (10, 1);`)
    assert.deepEqual(await classify(file, 'reviews', '5'), {
      kind: 'unowned',
      owner: { kind: 'owner_fk_foreign' },
    })
  })

  it("the owner's own identity row is an identity_row proof (no fresh-tenant attestation)", async () => {
    const custody = await classify(seedDb(), 'users', '102')
    assert.equal(custody.kind, 'owned')
    if (custody.kind === 'owned') assert.deepEqual(custody.proof, { kind: 'identity_row' })
  })
})

describe('E2: typed AmbiguousCause on locateDbCanaries (strictly fail-closed)', () => {
  const locate = (files: readonly string[], plaintext: string) =>
    locateDbCanaries(files.map(plantOf), [{ owner: 'bob', plaintext }], CTX, signal())
  const ambiguous = (cause: string) => [{ kind: 'refused', reason: 'row_ambiguous', cause }]

  it('CE-12: a 0-FK audit copy beside the walked-owned row stays refused as owned_plus_no_fk_copy', async () => {
    const c = marker()
    const file = seedDb(`INSERT INTO reviews (id, article_id, title) VALUES (5, 10, '${c}');
      INSERT INTO audit_log (id, ref_type, ref_id, diff) VALUES (68, 'Review', 5, 'title: ${c}');`)
    assert.deepEqual(await locate([file], c), ambiguous('owned_plus_no_fk_copy'))
  })

  it('two walked-owned rows with no FK dominance refuse as multiple_owned_rows', async () => {
    const c = marker()
    const file = seedDb(
      `INSERT INTO reviews (id, article_id, title) VALUES (5, 10, '${c}'), (7, 10, 'x ${c}');`,
    )
    assert.deepEqual(await locate([file], c), ambiguous('multiple_owned_rows'))
  })

  it('an FK-dominant pair of walked-owned rows narrows to the root row', async () => {
    const c = marker()
    const file = seedDb(`INSERT INTO reviews (id, article_id, title) VALUES (5, 10, '${c}');
      INSERT INTO review_notes (id, review_id, body) VALUES (1, 5, 'rev ${c}');`)
    assert.deepEqual(await locate([file], c), [
      { kind: 'row', table: 'reviews', pk: '5', plantIndex: 0 },
    ])
  })

  it('one row holding the canary in two cells is located', async () => {
    const c = marker()
    const file = seedDb(
      `INSERT INTO reviews (id, article_id, title, body) VALUES (5, 10, '${c}', 'see ${c}');`,
    )
    assert.deepEqual(await locate([file], c), [
      { kind: 'row', table: 'reviews', pk: '5', plantIndex: 0 },
    ])
  })

  it('rows in two databases refuse as multiple_databases', async () => {
    const c = marker()
    const sql = `INSERT INTO reviews (id, article_id, title) VALUES (5, 10, '${c}');`
    assert.deepEqual(await locate([seedDb(sql), seedDb(sql)], c), ambiguous('multiple_databases'))
  })
})

describe('E2: a canary in a table with no single-column key counts as a located row', () => {
  const hex = (): string => randomBytes(16).toString('hex')
  const PINS = `CREATE TABLE pins (user_id INTEGER NOT NULL REFERENCES users(id),
      article_id INTEGER NOT NULL REFERENCES articles(id), label TEXT, extra TEXT,
      PRIMARY KEY (user_id, article_id));
    CREATE TABLE scraps (label TEXT);`
  const locate = (sql: string, ...plaintexts: string[]) =>
    locateDbCanaries(
      [plantOf(seedDb(`${PINS} ${sql}`))],
      plaintexts.map(plaintext => ({ owner: 'bob', plaintext })),
      CTX,
      signal(),
    )
  const review = (id: number, title: string): string =>
    `INSERT INTO reviews (id, article_id, title) VALUES (${id}, 10, '${title}');`
  const pin = (user: number, label: string, extra = ''): string =>
    `INSERT INTO pins VALUES (${user}, 10, '${label}', '${extra}');`
  const companion = { kind: 'refused', reason: 'row_ambiguous', cause: 'unkeyed_companion' }

  const layouts: readonly (readonly [string, string])[] = [
    ['prefixed hex', `kovo_tc_${hex()}`],
    ['prefixed base64url', 'kovo_tc_Zk3_pQ9xR-tLw7VnYs2HgA'],
    ['tagged', `kovo_tc_item_${hex()}`],
    ['email', `${hex()}@kovo-mint.invalid`],
    ['bare hex', hex()],
  ]
  for (const [name, c] of layouts)
    it(`${name}: a foreign composite-key or key-less copy refuses the keyed row`, async () => {
      assert.deepEqual(await locate(review(5, c) + pin(101, c), c), [companion])
      assert.deepEqual(await locate(review(5, c) + pin(101, '', `see ${c}!`), c), [companion])
      const scrap = `INSERT INTO scraps VALUES ('${c}');`
      assert.deepEqual(await locate(review(5, c) + scrap, c), [companion])
    })

  it('a canary only such a row holds is row_unkeyed, and two such rows are ambiguous', async () => {
    const c = marker()
    assert.deepEqual(await locate(pin(101, c), c), [{ kind: 'refused', reason: 'row_unkeyed' }])
    assert.deepEqual(await locate(pin(101, c) + pin(102, c), c), [companion])
  })

  it("another canary's copy, or an unrelated pin, never refuses a canary's one row", async () => {
    const [a, b] = [marker(), marker()]
    const sql = review(5, a) + review(6, b) + pin(101, b) + pin(102, marker())
    assert.deepEqual(await locate(sql, a, b), [
      { kind: 'row', table: 'reviews', pk: '5', plantIndex: 0 },
      companion,
    ])
  })
})

describe('requestVerdict / standingOf: exhaustive cause coverage', () => {
  const hit = (pk: string, verdict: HitStanding): Hit<HitStanding> => ({
    ref: { table: 't', pk },
    edges: [],
    verdict,
  })
  const pick = (hits: readonly Hit<HitStanding>[], unkeyed: readonly string[] = []) =>
    requestVerdict(hits, unkeyed, v => v, { kind: 'fk_dominance_only' })
  const causeOf = async (p: ReturnType<typeof pick>) => {
    const r = await p
    return r.kind === 'ambiguous' ? r.cause : r.kind
  }

  it('settles every multi-row set to its typed cause', async () => {
    assert.equal(await causeOf(pick([hit('1', 'owned')], ['u'])), 'unkeyed_companion')
    assert.equal(
      await causeOf(pick([hit('1', 'owned'), hit('2', 'no_owner_fk')])),
      'owned_plus_no_fk_copy',
    )
    assert.equal(await causeOf(pick([hit('1', 'owned'), hit('2', 'unowned')])), 'unowned_copy')
    assert.equal(
      await causeOf(pick([hit('1', 'owned'), hit('2', 'no_owner_fk'), hit('3', 'unowned')])),
      'unowned_copy',
    )
    assert.equal(
      await causeOf(pick([hit('1', 'no_owner_fk'), hit('2', 'no_owner_fk')])),
      'unowned_copy',
    )
    assert.equal(await causeOf(pick([hit('1', 'owned'), hit('2', 'owned')])), 'multiple_owned_rows')
    assert.equal(await causeOf(pick([hit('1', 'unowned')])), 'hit')
  })

  it('an owner readback narrows only an all-owned set', async () => {
    let asked = 0
    const readback = async (owned: readonly Hit<HitStanding>[]) => (asked++, owned[1] ?? null)
    const narrowing = { kind: 'owner_readback', readback } as const
    const owned = await requestVerdict(
      [hit('1', 'owned'), hit('2', 'owned')],
      [],
      v => v,
      narrowing,
    )
    assert.equal(owned.kind === 'hit' ? owned.hit.ref.pk : owned.kind, '2')
    const copy = await requestVerdict(
      [hit('1', 'owned'), hit('2', 'no_owner_fk')],
      [],
      v => v,
      narrowing,
    )
    assert.equal(copy.kind === 'ambiguous' ? copy.cause : copy.kind, 'owned_plus_no_fk_copy')
    assert.equal(asked, 1)
  })

  it('a created wire key narrows only an all-owned set, and only to exactly one hit', async () => {
    const narrow = (keys: readonly string[]) =>
      ({ kind: 'created_wire_key', keys: new Set(keys) }) as const
    const owned = [hit('1', 'owned'), hit('2', 'owned')]
    const one = await requestVerdict(owned, [], v => v, narrow(['2', 'x']))
    assert.equal(one.kind === 'hit' ? one.hit.ref.pk : one.kind, '2')
    for (const keys of [['1', '2'], ['3'], []])
      assert.equal(
        await causeOf(requestVerdict(owned, [], v => v, narrow(keys))),
        'multiple_owned_rows',
      )
    const copy = requestVerdict(
      [hit('1', 'owned'), hit('2', 'no_owner_fk')],
      [],
      v => v,
      narrow(['1']),
    )
    assert.equal(await causeOf(copy), 'owned_plus_no_fk_copy')
    const foreign = requestVerdict(
      [hit('1', 'owned'), hit('2', 'unowned')],
      [],
      v => v,
      narrow(['1']),
    )
    assert.equal(await causeOf(foreign), 'unowned_copy')
    const unkeyed = requestVerdict([hit('1', 'owned')], ['u'], v => v, narrow(['1']))
    assert.equal(await causeOf(unkeyed), 'unkeyed_companion')
  })

  it('standingOf reads every RowOwnerCustody kind', () => {
    const cases: readonly [RowOwnerCustody, HitStanding][] = [
      [{ kind: 'owned', ...BOB }, 'owned'],
      [{ kind: 'no_owner_fk' }, 'no_owner_fk'],
      [{ kind: 'owner_fk_foreign' }, 'unowned'],
      [{ kind: 'owner_fk_unproven', reason: 'U6' }, 'unowned'],
      [{ kind: 'owner_identity_unresolved' }, 'unowned'],
    ]
    for (const [custody, standing] of cases) assert.equal(standingOf(custody), standing)
  })
})
