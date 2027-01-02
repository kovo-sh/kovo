/**
 * DJ-DB-OWNERSHIP-PLANE S2 unit seams (<5s, `$0`, Rung 1) over a real SQLite file through the production
 * `createDbPlant` / `bindLabDbSnapshotPort` (a `node:sqlite` engine executor stands in for `docker exec <db> sqlite3`):
 *   - `resolveLiveRowOwnership`: live identities over ALL personas, a digest stable across reads that moves when a party
 *     identity row moves, and a persona with no identity row named in `unresolvedParties`;
 *   - `classifyRowWithFrontier`: owner custody through the live FK walk, the grant frontier (a share row to an
 *     outsider, the owner FK ancestor), a site-wide row with no owner FK, an absent row, and a frontier wider than
 *     600 rows (read whole: a row count never truncates a keyed capture);
 *   - `classifyFrontierSiblings` (G4): same-table frontier siblings carry live `custodyOf` custody (owned / foreign /
 *     unproven, never assumed), and a multi-target capture never erases it with another target's unclassified copy;
 *   - the bound port: an unreadable sibling database refuses a capture no verified database answers as
 *     `database_unverified` (CE-5, per-database since PULSE13 S3), while a locate keeps the verified databases'
 *     `row_absent` (WAVE1 F4); a duplicate canary copy refuses the locate as
 *     `row_ambiguous` (CE-12); one copy names the row.
 * Synthetic names only (`notes`, `alice` / `bob` / `carol`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import {
  type ColumnCanaryFormat,
  mintFormattedCanary,
} from '../src/server/runtime/lab/db-plant-insert.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import {
  classifyFrontierSiblings,
  classifyRowWithFrontier,
} from '../src/server/runtime/lab/lab-db-row-frontier.ts'
import { resolveLiveRowOwnership } from '../src/server/runtime/lab/lab-db-row-ownership.ts'
import { hostDraw } from '../src/server/kernel/causal/db-row-create-binding.ts'
import { canaryTokenOf } from '../src/server/runtime/lab/db-row-canary-locate.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

/** A production host DB-plant marker (`raw_token`: a 16-byte draw as 32 lowercase hex). */
const marker = (): string => `kovo_tc_${randomBytes(16).toString('hex')}`
const M = { bob: marker(), alice: marker() }
const PERSONAS: readonly LabPlantPersona[] = [
  { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
  { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
  { handle: 'carol', tenant: 'tenant_c', identities: ['carol'] },
]
const BOB = { principal: 'bob', tenant: 'tenant_b' }

const dir = mkdtempSync(join(tmpdir(), 'dj-dbop-s2-unit-'))
after(() => rmSync(dir, { recursive: true, force: true }))

let seq = 0
function seedDb(extraSql = ''): string {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
    CREATE TABLE projects (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id));
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id),
      project_id INTEGER REFERENCES projects(id), title TEXT NOT NULL);
    CREATE TABLE share_links (id INTEGER PRIMARY KEY, note_id INTEGER NOT NULL REFERENCES notes(id),
      grantee_id INTEGER NOT NULL REFERENCES users(id));
    CREATE TABLE activity_feed (id INTEGER PRIMARY KEY, actor_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
    CREATE TABLE widgets (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
    INSERT INTO users (id, username) VALUES (101, 'alice'), (102, 'bob'), (103, 'carol');
    INSERT INTO projects (id, owner_id) VALUES (7, 102);
    INSERT INTO notes (id, owner_id, project_id, title) VALUES (1, 102, 7, '${M.bob}'), (5, 101, NULL, '${M.alice}');
    INSERT INTO widgets (id, label) VALUES (1, 'site-wide');
    ${extraSql}
  `)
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

const conn = (file: string, container = 'lab-db'): DbConnection => ({
  engine: 'sqlite',
  container,
  file,
})
const plantOf = (file: string) => createDbPlant(conn(file), sqliteExecutor())
const signal = (): AbortSignal => new AbortController().signal

function boundPort(conns: readonly DbConnection[]) {
  const port = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => ({ conns: conns, gaps: [] }),
  })
  assert.equal(port.kind, 'bound')
  return port
}

describe('resolveLiveRowOwnership', () => {
  it('resolves every persona live, pins a stable digest, and moves it when an identity row moves', async () => {
    const file = seedDb()
    const a = await resolveLiveRowOwnership(plantOf(file), PERSONAS, signal())
    const b = await resolveLiveRowOwnership(plantOf(file), PERSONAS, signal())
    assert.match(a.ownershipDigest, /^[0-9a-f]{64}$/)
    assert.equal(a.ownershipDigest, b.ownershipDigest)
    assert.deepEqual(a.unresolvedParties, [])
    assert.deepEqual(
      a.partyIdentityRows.map(r => `${r.table}:${r.pk}`),
      ['users:101', 'users:102', 'users:103'],
    )
    const db = new DatabaseSync(file)
    db.exec(`UPDATE users SET username = 'bob' WHERE id = 102`)
    db.exec(`INSERT INTO users (id, username) VALUES (104, 'dave')`)
    db.close()
    const same = await resolveLiveRowOwnership(plantOf(file), PERSONAS, signal())
    assert.equal(same.ownershipDigest, a.ownershipDigest, 'a non-party row never moves the plane')
    const db2 = new DatabaseSync(file)
    db2.exec(
      `UPDATE users SET username = 'carol' WHERE id = 104; UPDATE users SET username = 'carol-old' WHERE id = 103`,
    )
    db2.close()
    const moved = await resolveLiveRowOwnership(plantOf(file), PERSONAS, signal())
    assert.notEqual(
      moved.ownershipDigest,
      a.ownershipDigest,
      'a party identity moving rows moves the digest',
    )
  })

  it('names a persona with no live identity row in unresolvedParties', async () => {
    const file = seedDb()
    const ghost: LabPlantPersona = {
      handle: 'mallory',
      tenant: 'tenant_m',
      identities: ['mallory'],
    }
    const r = await resolveLiveRowOwnership(plantOf(file), [...PERSONAS, ghost], signal())
    assert.deepEqual(r.unresolvedParties, ['mallory'])
  })
})

describe('classifyRowWithFrontier', () => {
  it('proves owner custody through the live FK and carries the owner ancestor into the frontier', async () => {
    const plant = plantOf(seedDb())
    const res = await resolveLiveRowOwnership(plant, PERSONAS, signal())
    const c = await classifyRowWithFrontier(
      plant,
      { table: 'notes', pk: '1', owner: BOB },
      res,
      signal(),
    )
    assert.equal(c.kind, 'classified')
    if (c.kind !== 'classified') return
    assert.equal(c.custody.kind, 'owned')
    if (c.custody.kind !== 'owned') return
    assert.equal(c.custody.proof.kind, 'direct_owner_fk')
    const parents = c.custody.proof.kind === 'direct_owner_fk' ? c.custody.proof.parents : []
    assert.ok(parents.some(p => p.table === 'users' && p.pk === '102'))
    assert.ok(
      c.links.some(l => l.table === 'projects' && l.pk === '7'),
      'the FK ancestor rides the frontier',
    )
  })

  it('surfaces a pre-run share row to an outsider in the grant frontier', async () => {
    const plant = plantOf(
      seedDb(`INSERT INTO share_links (id, note_id, grantee_id) VALUES (9, 1, 101);`),
    )
    const res = await resolveLiveRowOwnership(plant, PERSONAS, signal())
    const c = await classifyRowWithFrontier(
      plant,
      { table: 'notes', pk: '1', owner: BOB },
      res,
      signal(),
    )
    assert.equal(c.kind, 'classified')
    if (c.kind !== 'classified') return
    assert.ok(c.links.some(l => l.table === 'share_links' && l.pk === '9'))
  })

  it('classifies a site-wide row as no_owner_fk and an absent row as absent, never an owner verdict', async () => {
    const plant = plantOf(seedDb())
    const res = await resolveLiveRowOwnership(plant, PERSONAS, signal())
    const w = await classifyRowWithFrontier(
      plant,
      { table: 'widgets', pk: '1', owner: null },
      res,
      signal(),
    )
    assert.deepEqual(w.kind === 'classified' ? w.custody.owner : w, { kind: 'no_owner_fk' })
    const gone = await classifyRowWithFrontier(
      plant,
      { table: 'notes', pk: '999', owner: BOB },
      res,
      signal(),
    )
    assert.deepEqual(gone, { kind: 'absent' })
  })

  it('G4: attests live custody on same-table frontier siblings, never assuming owned', async () => {
    // notes 2: bob's own sibling; notes 3: alice's sibling under bob's project (a foreign owner FK).
    const plant = plantOf(
      seedDb(`INSERT INTO notes (id, owner_id, project_id, title) VALUES (2, 102, 7, 'b2'), (3, 101, 7, 'a3');
        INSERT INTO share_links (id, note_id, grantee_id) VALUES (9, 1, 101);`),
    )
    const res = await resolveLiveRowOwnership(plant, PERSONAS, signal())
    const c = await classifyRowWithFrontier(
      plant,
      { table: 'notes', pk: '1', owner: BOB },
      res,
      signal(),
    )
    assert.equal(c.kind, 'classified')
    if (c.kind !== 'classified') return
    const linked = (table: string, pk: string) =>
      c.links.find(l => l.table === table && l.pk === pk)
    assert.deepEqual(linked('notes', '2')?.owner, { kind: 'owned', ...BOB })
    assert.equal(linked('notes', '3')?.owner.kind, 'owner_fk_foreign')
    assert.deepEqual(linked('share_links', '9')?.owner, { kind: 'owner_fk_unproven', reason: 'U6' })
    // Direct: the same frontier judged for alice flips bob's sibling to foreign; a null owner proves nothing.
    const frontier = c.links.map(row => ({ key: `${row.table}:${row.pk}`, row }))
    const target = { table: 'notes', pk: '1', owner: { principal: 'alice', tenant: 'tenant_a' } }
    const asAlice = await classifyFrontierSiblings(plant, res, target, frontier, signal())
    const of = (rows: typeof asAlice, pk: string) =>
      rows.find(f => f.row.pk === pk && f.row.table === 'notes')
    assert.equal(of(asAlice, '2')?.row.owner.kind, 'owner_fk_foreign')
    assert.deepEqual(of(asAlice, '3')?.row.owner, {
      kind: 'owned',
      principal: 'alice',
      tenant: 'tenant_a',
    })
    const ownerless = await classifyFrontierSiblings(
      plant,
      res,
      { ...target, owner: null },
      frontier,
      signal(),
    )
    for (const pk of ['2', '3'])
      assert.deepEqual(of(ownerless, pk)?.row.owner, { kind: 'owner_fk_unproven', reason: 'U6' })
  })

  it('reads a frontier hundreds of rows wide complete, every share row in it', async () => {
    const rows = Array.from({ length: 600 }, (_, i) => `(${1000 + i}, 1, 103)`)
    const plant = plantOf(
      seedDb(`INSERT INTO share_links (id, note_id, grantee_id) VALUES ${rows.join(', ')};`),
    )
    const res = await resolveLiveRowOwnership(plant, PERSONAS, signal())
    const c = await classifyRowWithFrontier(
      plant,
      { table: 'notes', pk: '1', owner: BOB },
      res,
      signal(),
    )
    assert.equal(c.kind, 'classified')
    if (c.kind !== 'classified') return
    assert.equal(c.custody.kind, 'owned')
    const shares = new Set(c.links.filter(r => r.table === 'share_links').map(r => r.pk))
    for (let i = 0; i < 600; i++) assert.ok(shares.has(String(1000 + i)))
  })
})

describe('bound lab DB snapshot port', () => {
  it('CE-5: an unreadable sibling database refuses captures no verified database answers as database_unverified', async () => {
    const junk = join(dir, `sidecar-${++seq}.sqlite`)
    writeFileSync(junk, 'not a database')
    const port = boundPort([conn(seedDb()), conn(junk, 'lab-sidecar')])
    const ctx = { personas: PERSONAS }
    const cap = await port.capture([{ table: 'invoices', pk: '1', owner: BOB }], ctx, signal())
    assert.equal(cap.capture.kind, 'refused')
    assert.match(JSON.stringify(cap.capture), /database_unverified/)
    // A refused location arms nothing either way: the verified database's own answer is kept (`row_absent`).
    const loc = await port.locate([{ owner: 'bob', plaintext: marker() }], ctx, signal(), 'one')
    assert.deepEqual(loc, [{ kind: 'refused', reason: 'row_absent' }])
    assert.deepEqual(
      await port.locate([{ owner: 'bob', plaintext: M.bob }], ctx, signal(), 'one'),
      [{ kind: 'row', table: 'notes', pk: '1', plantIndex: 0 }],
    )
  })

  it('locates a single canary copy, and refuses a duplicate copy as row_ambiguous (CE-12)', async () => {
    const ctx = { personas: PERSONAS }
    const clean = boundPort([conn(seedDb())])
    assert.deepEqual(
      await clean.locate([{ owner: 'bob', plaintext: M.bob }], ctx, signal(), 'one'),
      [{ kind: 'row', table: 'notes', pk: '1', plantIndex: 0 }],
    )
    const dup = boundPort([
      conn(seedDb(`INSERT INTO activity_feed (actor_id, body) VALUES (102, '${M.bob}');`)),
    ])
    assert.deepEqual(await dup.locate([{ owner: 'bob', plaintext: M.bob }], ctx, signal(), 'one'), [
      { kind: 'refused', reason: 'row_ambiguous', cause: 'multiple_owned_rows' },
    ])
  })

  it('captures a complete read with the live ownership digest and the owner frontier', async () => {
    const file = seedDb()
    const port = boundPort([conn(file)])
    const ctx = { personas: PERSONAS }
    const cap = await port.capture([{ table: 'notes', pk: '1', owner: BOB }], ctx, signal())
    assert.equal(cap.capture.kind, 'complete')
    const live = await resolveLiveRowOwnership(plantOf(file), PERSONAS, signal())
    assert.equal(cap.ownershipDigest, live.ownershipDigest)
    assert.deepEqual(cap.unresolvedParties, [])
    if (cap.capture.kind !== 'complete') return
    assert.equal(cap.capture.rows.length, 1)
    assert.equal(cap.capture.rows[0]!.owner.kind, 'owned')
    assert.ok(cap.capture.links.some(l => l.table === 'projects'))
  })
})

describe('bound port: multi-target frontier merge (G4)', () => {
  it('keeps a sibling’s live `owned` custody when another target’s frontier reads it unclassified', async () => {
    // projects:7 (sorted after notes) reads notes:2 as an inbound non-sibling row (`U6`): it never erases the owner.
    const file = seedDb(
      `INSERT INTO notes (id, owner_id, project_id, title) VALUES (2, 102, 7, 'b2');`,
    )
    const port = boundPort([conn(file)])
    const targets = [
      { table: 'notes', pk: '1', owner: BOB },
      { table: 'projects', pk: '7', owner: BOB },
    ]
    const cap = await port.capture(targets, { personas: PERSONAS }, signal())
    assert.equal(cap.capture.kind, 'complete')
    if (cap.capture.kind !== 'complete') return
    const sibling = cap.capture.links.find(l => l.table === 'notes' && l.pk === '2')
    assert.deepEqual(sibling?.owner, { kind: 'owned', ...BOB })
  })
})

describe('canaryTokenOf (G2: every production DB-plant canary layout)', () => {
  it('extracts the 16-byte draw of raw_token, bounded_text, email and slug plaintexts', () => {
    const hex = randomBytes(16).toString('hex')
    // A base64url draw spelled with `_` / `-` (the alphabet's own symbols): the `kovo_tc_` prefix alone is stripped.
    const b64 = 'Zq_-9xY3kLmN0pQrStUvWx'
    assert.equal(canaryTokenOf(`kovo_tc_${hex}`), hex)
    assert.equal(canaryTokenOf(`kovo_tc_${b64}`), b64)
    assert.equal(canaryTokenOf(`${hex}@kovo-mint.invalid`), hex)
    assert.equal(canaryTokenOf(hex), hex)
  })

  it('reads every minted layout but uuid_v4, and each hex layout exactly as the kernel does', () => {
    // Exhaustive by type: a new layout does not compile until its draw is stated here.
    const layouts: Readonly<Record<ColumnCanaryFormat, 'hex' | 'base64url' | 'no_token'>> = {
      raw_token: 'hex',
      bounded_text: 'base64url',
      slug: 'hex',
      email: 'hex',
      uuid_v4: 'no_token',
      json_string: 'hex',
    }
    for (const [format, draw] of Object.entries(layouts)) {
      const plaintext = mintFormattedCanary(format as ColumnCanaryFormat)
      const token = canaryTokenOf(plaintext)
      if (draw === 'no_token') assert.equal(token, null, format)
      else assert.ok(token !== null && plaintext.includes(token), `${format}: ${plaintext}`)
      if (draw === 'hex') assert.equal(token, hostDraw(plaintext), format)
    }
  })

  it('refuses a JSON-quoted value that is not the json_string mint layout', () => {
    const hex = randomBytes(16).toString('hex')
    for (const foreign of [
      '"kovo_tc_short"',
      `"kovo_tc_${randomBytes(15).toString('hex')}"`,
      `"kovo_tc_${'a'.repeat(32)}"`,
      `kovo_tc_${hex}"`,
      `"kovo_tc_${hex} trailing"`,
      `"${hex}"`,
      '"alice@tenant-a.test"',
      '"',
    ])
      assert.equal(canaryTokenOf(foreign), null, foreign)
  })

  it('refuses a draw below 16 bytes, a UUID layout and a non-draw', () => {
    assert.equal(canaryTokenOf(`kovo_tc_${randomBytes(15).toString('hex')}`), null)
    assert.equal(canaryTokenOf('kovo_tc_Zq_-9xY3kLmN0pQrStUvW'), null)
    assert.equal(canaryTokenOf('550e8400-e29b-41d4-a716-446655440000'), null)
    assert.equal(canaryTokenOf('kovo_tc_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'), null)
    assert.equal(canaryTokenOf('alice@tenant-a.test'), null)
  })
})
