/**
 * Lab DB plant host port + planted-seed owner-readback binding.
 *
 * - Every psql / mysql / mariadb / sqlite3 engine argv the port emits is an `exec` admitted by the SANDBOX-RULE
 *   grammar (no shell, no `-c`, no host networking) before the executor ever sees it.
 * - Real SQLite (node:sqlite over a temp-dir file) proves catalog introspection, UPDATE-only planting, primary-key
 *   readback and the cross-tenant FK-closure refusal.
 * - A planted canary binds as the round's `victim_seed` mint only through the owner's own pre-probe 2xx wire readback.
 * - `scripts/kovo-db-plant.mts` runs end to end as a real process: a PATH `docker` shim (node:sqlite) behind the
 *   SANDBOX-RULE admission and a 127.0.0.1 owner/probe server.
 * - The `kovo seed` Docker CLI admits every exit-status argv (each lab `container_exec`) through the same grammar.
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { createSeedDockerCli } from '../src/server/app/cli/seed-cli-ports.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { bindDbPlantedCanaryToOwnerReadback } from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import { grantSeedOwnerMint } from '../src/server/verify/coding-prove/prove-grant-seed-binding.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { spawnAsync, type SpawnAsyncResult } from './helpers/spawn-async.ts'
import {
  CUSTODY_FIXTURE_TABLE,
  custodyOrigin,
  custodySeedsOf,
} from './helpers/planted-seed-custody.ts'

const signal = new AbortController().signal
const CANARY_SHAPE = /^kovo_tc_[0-9a-f]{32}$/

/** Shell interpreters and host-network spellings an admitted DB argv must never contain. */
function assertNoShellOrHostNet(argv: readonly string[]): void {
  assert.equal(argv[0], 'exec')
  for (const token of argv) {
    assert.notEqual(token, '-c', `shell-style -c in ${JSON.stringify(argv)}`)
    assert.ok(!['sh', 'bash', '/bin/sh', '/bin/bash'].includes(token), 'no shell interpreter')
    assert.ok(!token.startsWith('--network') && !token.startsWith('--net='), 'no network flag')
  }
}

// ---------------------------------------------------------------------------
// Real SQLite executor (node:sqlite on a temp-dir file, addressed by the argv's own file + SQL positionals)
// ---------------------------------------------------------------------------

const dir = mkdtempSync(join(tmpdir(), 'kovo-db-plant-'))
after(() => rmSync(dir, { recursive: true, force: true }))

function sqliteExecutor(argvLog: string[][]): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      argvLog.push([...argv])
      const [verb, , client, ...rest] = argv
      assert.equal(verb, 'exec')
      assert.equal(client, 'sqlite3')
      const file = rest.at(-2)!
      const sql = rest.at(-1)!
      const db = new DatabaseSync(file)
      try {
        if (!sql.startsWith('SELECT')) {
          db.exec(sql)
          return ''
        }
        return db
          .prepare(sql)
          .all()
          .map(row => String(Object.values(row)[0]))
          .join('\n')
      } finally {
        db.close()
      }
    },
  }
}

function seedSqlite(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    PRAGMA foreign_keys = ON;
    CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE projects (id INTEGER PRIMARY KEY, tenant_id INTEGER REFERENCES tenants(id), title TEXT);
    CREATE TABLE notes (
      id TEXT PRIMARY KEY,
      project_id INTEGER REFERENCES projects(id),
      reviewer_tenant INTEGER REFERENCES tenants,
      body VARCHAR(255),
      score INTEGER
    );
    INSERT INTO tenants VALUES (1, 'alpha'), (2, 'beta');
    INSERT INTO projects VALUES (10, 1, 'p-alpha'), (20, 2, 'p-beta');
    INSERT INTO notes VALUES ('n1', 10, 1, 'hello', 3), ('n2', 10, 2, 'spans', 4), ('n3', NULL, NULL, 'orphan', 5);
  `)
  db.close()
}

function readCell(file: string, sql: string): unknown {
  const db = new DatabaseSync(file)
  try {
    return db.prepare(sql).get()
  } finally {
    db.close()
  }
}

describe('DbPlant over real SQLite (introspection, UPDATE-only plant, PK readback, FK-closure tenancy)', () => {
  const file = join(dir, 'lab.sqlite')
  seedSqlite(file)
  const argvLog: string[][] = []
  const conn: DbConnection = { engine: 'sqlite', container: 'lab-db', file }
  const plant = createDbPlant(conn, sqliteExecutor(argvLog))
  const tenantRoot = { table: 'tenants', pk: '1' }

  it('introspects tables, primary keys and FKs from the catalog (implicit parent-PK reference resolved)', async () => {
    const graph = await plant.introspect(signal)
    assert.equal(graph.engine, 'sqlite')
    assert.deepEqual(graph.rowPolicies, [])
    const notes = graph.tables.get('notes')!
    assert.deepEqual(notes.primaryKey, ['id'])
    assert.deepEqual(
      [...notes.foreignKeys].sort((a, b) => a.column.localeCompare(b.column)),
      [
        { column: 'project_id', refTable: 'projects', refColumn: 'id' },
        { column: 'reviewer_tenant', refTable: 'tenants', refColumn: 'id' },
      ],
    )
    assert.equal(notes.columns.get('body')?.declaredType, 'VARCHAR(255)')
    // An INSERT must name a TEXT key (sqlite keys admit NULL), never the INTEGER rowid alias or a nullable cell.
    assert.equal(notes.columns.get('id')?.fill, 'required')
    assert.equal(notes.columns.get('body')?.fill, 'nullable')
    assert.equal(graph.tables.get('tenants')!.columns.get('id')?.fill, 'engine_filled')
    assert.ok(!graph.tables.has('sqlite_sequence'))
  })

  it('plants a fresh kovo_tc_ canary via UPDATE into the existing row and reads it back by primary key', async () => {
    const before = readCell(file, 'SELECT count(*) AS n FROM notes') as { n: number }
    const out = await plant.plant(
      {
        cell: { table: 'notes', pk: 'n1', column: 'body' },
        scope: { kind: 'cross_tenant', tenantRoot },
      },
      signal,
    )
    assert.equal(out.kind, 'planted', JSON.stringify(out))
    if (out.kind !== 'planted') return
    assert.match(out.canary.plaintext, CANARY_SHAPE)
    assert.equal(out.canary.labProvenance, 'sandbox-lab')
    const row = readCell(file, "SELECT body, score, project_id FROM notes WHERE id = 'n1'")
    assert.deepEqual(
      { ...(row as object) },
      { body: out.canary.plaintext, score: 3, project_id: 10 },
    )
    assert.deepEqual(readCell(file, 'SELECT count(*) AS n FROM notes'), before)
    assert.deepEqual(await plant.readback({ table: 'notes', pk: 'n1', column: 'body' }, signal), {
      kind: 'value',
      value: out.canary.plaintext,
    })
    const again = await plant.plant(
      { cell: { table: 'notes', pk: 'n1', column: 'body' }, scope: { kind: 'intra_tenant' } },
      signal,
    )
    assert.deepEqual(again, { kind: 'refused', reason: 'cell_already_planted' })
  })

  it('refuses a cross-tenant cell whose FK closure spans two tenants (row untouched)', async () => {
    const out = await plant.plant(
      {
        cell: { table: 'notes', pk: 'n2', column: 'body' },
        scope: { kind: 'cross_tenant', tenantRoot },
      },
      signal,
    )
    assert.deepEqual(out, { kind: 'refused', reason: 'multi_tenant_closure' })
    assert.deepEqual(
      { ...(readCell(file, "SELECT body FROM notes WHERE id = 'n2'") as object) },
      {
        body: 'spans',
      },
    )
  })

  it('refuses unattributed rows, keys, non-text columns, unknown cells and absent rows (fail closed)', async () => {
    const cross = { kind: 'cross_tenant', tenantRoot } as const
    const cases = [
      [{ table: 'notes', pk: 'n3', column: 'body' }, 'tenant_unattributed'],
      [{ table: 'notes', pk: 'n1', column: 'project_id' }, 'column_is_key'],
      [{ table: 'notes', pk: 'n1', column: 'id' }, 'column_is_key'],
      [{ table: 'notes', pk: 'n1', column: 'score' }, 'column_not_text'],
      [{ table: 'notes', pk: 'n1', column: 'missing' }, 'column_unknown'],
      [{ table: 'nope', pk: 'n1', column: 'body' }, 'table_unknown'],
      [{ table: 'notes', pk: 'n9', column: 'body' }, 'row_absent'],
    ] as const
    for (const [cell, reason] of cases)
      assert.deepEqual(await plant.plant({ cell, scope: cross }, signal), {
        kind: 'refused',
        reason,
      })
    const missingRoot = await plant.plant(
      {
        cell: { table: 'projects', pk: '20', column: 'title' },
        scope: { kind: 'cross_tenant', tenantRoot: { table: 'tenants', pk: '7' } },
      },
      signal,
    )
    assert.deepEqual(missingRoot, { kind: 'refused', reason: 'tenant_root_absent' })
  })

  it('emits only sandbox-admitted exec argv, never INSERT, never a shell', () => {
    assert.ok(argvLog.length > 0)
    for (const argv of argvLog) {
      assertNoShellOrHostNet(argv)
      assert.ok(!/\bINSERT\b/i.test(argv.at(-1)!), 'UPDATE-only plant')
    }
    assert.ok(argvLog.some(argv => argv.at(-1)!.startsWith('UPDATE ')))
  })
})

// ---------------------------------------------------------------------------
// Server engines: argv grammar + scripted catalog (postgres / mysql / mariadb)
// ---------------------------------------------------------------------------

/** The catalog's own text-type spelling per engine (`information_schema` data_type). */
const catalogOf = (varchar: string) => ({
  columns: [
    { t: 'orgs', c: 'id', ty: 'integer', len: null, cls: 'other', fill: 'engine_filled' },
    { t: 'docs', c: 'id', ty: 'uuid', len: null, cls: 'other', fill: 'engine_filled' },
    { t: 'docs', c: 'org_id', ty: 'integer', len: null, cls: 'other', fill: 'nullable' },
    { t: 'docs', c: 'title', ty: varchar, len: 200, cls: 'text', fill: 'nullable' },
    { t: 'docs', c: 'tag', ty: varchar, len: 12, cls: 'text', fill: 'nullable' },
    { t: 'docs', c: 'meta', ty: 'jsonb', len: null, cls: 'other', fill: 'nullable' },
  ],
  primaryKeys: [
    { t: 'orgs', c: 'id', seq: 1 },
    { t: 'docs', c: 'id', seq: 1 },
  ],
  foreignKeys: [{ t: 'docs', k: 'docs_org_fk', seq: 1, c: 'org_id', rt: 'orgs', rc: 'id' }],
  rowPolicies: [{ t: 'docs', name: 'org_isolation', cmd: 'SELECT', q: '(org_id = 1)' }],
})

/** Answers catalog queries by their target, then simulates one `docs` row by primary key. */
function scriptedServerExecutor(
  argvLog: string[][],
  engine: DbConnection['engine'],
): DbPlantExecutor {
  const CATALOG = catalogOf(engine === 'postgres' ? 'character varying' : 'varchar')
  let title: string | null = 'quarterly'
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      // The MySQL-family client ladder's presence probe: this container ships its engine's own client.
      if (argv.at(-1) === '--version') {
        if (argv.at(-2) !== engine) throw new Error(`${argv.at(-2)}: not found`)
        return `${engine} Ver 15.1\n`
      }
      argvLog.push([...argv])
      const sql = argv.at(-1)!.replace(/^--(command|execute)=/, '')
      if (/pg_policies/.test(sql)) return JSON.stringify(CATALOG.rowPolicies)
      if (/pg_index|information_schema\.STATISTICS/.test(sql)) return '[]'
      if (/contype = 'f'|REFERENCED_TABLE_NAME/.test(sql))
        return JSON.stringify(CATALOG.foreignKeys)
      if (/contype = 'p'|PRIMARY/.test(sql)) return JSON.stringify(CATALOG.primaryKeys)
      if (/information_schema\.(columns|COLUMNS)/.test(sql)) return JSON.stringify(CATALOG.columns)
      if (sql.startsWith('UPDATE ')) {
        const hexes = [...sql.matchAll(/(?:decode\('|X')([0-9a-f]+)'/g)].map(m => m[1]!)
        title = Buffer.from(hexes[0]!, 'hex').toString('utf8')
        return ''
      }
      const keyHex = [...sql.matchAll(/(?:decode\('|X')([0-9a-f]+)'/g)].map(m => m[1]!)[0]!
      const key = Buffer.from(keyHex, 'hex').toString('utf8')
      if (/FROM "orgs"|FROM `orgs`/.test(sql))
        return JSON.stringify(key === '1' ? [{ q: 0, c0: '1' }] : [])
      if (key !== 'd-1') return '[]'
      if (/CAST\(("|`)org_id\1 AS/.test(sql)) return JSON.stringify([{ q: 0, c0: '1' }])
      return JSON.stringify([{ q: 0, c0: title }])
    },
  }
}

describe('DbPlant server-engine argv (postgres / mysql / mariadb)', () => {
  const engines: DbConnection[] = [
    {
      engine: 'postgres',
      container: 'lab-pg',
      user: 'app',
      database: 'app',
      auth: { kind: 'container_local' },
    },
    {
      engine: 'mysql',
      container: 'lab-my',
      user: 'root',
      database: 'app',
      auth: { kind: 'password_env', password: 'lab-only' },
    },
    {
      engine: 'mariadb',
      container: 'lab-maria',
      user: 'app',
      database: 'app',
      auth: { kind: 'container_local' },
    },
  ]
  for (const conn of engines) {
    it(`${conn.engine}: introspection + plant + readback run as admitted exec argv`, async () => {
      const argvLog: string[][] = []
      const plant = createDbPlant(conn, scriptedServerExecutor(argvLog, conn.engine))
      const graph = await plant.introspect(signal)
      assert.deepEqual(graph.tables.get('docs')?.foreignKeys, [
        { column: 'org_id', refTable: 'orgs', refColumn: 'id' },
      ])
      assert.equal(graph.rowPolicies.length, conn.engine === 'postgres' ? 1 : 0)
      for (const [column, reason] of [
        ['tag', 'column_too_short'],
        ['meta', 'column_not_text'],
      ] as const)
        assert.deepEqual(
          await plant.plant(
            { cell: { table: 'docs', pk: 'd-1', column }, scope: { kind: 'intra_tenant' } },
            signal,
          ),
          { kind: 'refused', reason },
        )
      const out = await plant.plant(
        {
          cell: { table: 'docs', pk: 'd-1', column: 'title' },
          scope: { kind: 'cross_tenant', tenantRoot: { table: 'orgs', pk: '1' } },
        },
        signal,
      )
      assert.equal(out.kind, 'planted', JSON.stringify(out))
      assert.match(out.kind === 'planted' ? out.canary.plaintext : '', CANARY_SHAPE)
      const foreignRoot = await plant.plant(
        {
          cell: { table: 'docs', pk: 'd-1', column: 'title' },
          scope: { kind: 'cross_tenant', tenantRoot: { table: 'orgs', pk: '2' } },
        },
        signal,
      )
      assert.deepEqual(foreignRoot, { kind: 'refused', reason: 'cell_already_planted' })
      assert.ok(
        argvLog.some(argv =>
          argv
            .at(-1)!
            .replace(/^--(command|execute)=/, '')
            .startsWith('UPDATE '),
        ),
      )
      for (const argv of argvLog) {
        assertNoShellOrHostNet(argv)
        assert.ok(argv.includes(conn.container))
      }
      const client = conn.engine === 'postgres' ? 'psql' : conn.engine
      assert.ok(argvLog.every(argv => argv.includes(client)))
      if (conn.engine === 'mysql')
        assert.ok(argvLog.every(argv => argv[1] === '--env' && argv[2] === 'MYSQL_PWD=lab-only'))
    })
  }
})

// ---------------------------------------------------------------------------
// Planted-seed binding: owner 2xx readback before the probe, or fail closed
// ---------------------------------------------------------------------------

const CANARY = 'kovo_tc_0123456789abcdef0123456789abcdef'

function exchange(
  over: Partial<RecordedProveExchange> & Pick<RecordedProveExchange, 'exchangeId' | 'seq'>,
): RecordedProveExchange {
  return {
    origin: 'http://app.test',
    method: 'GET',
    path: '/docs/d-1',
    pathAndQuery: '/docs/d-1',
    query: {},
    rawRequestUrl: '/docs/d-1',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: 'd-1', title: CANARY }),
    responseJson: undefined,
    actorPersona: 'victim',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-v',
    usedHandles: [],
    ...over,
  }
}

const marker = {
  plaintext: CANARY,
  ownerTenant: 'tenant-a',
  ownerPersonaIds: new Set(['victim']),
  origin: custodyOrigin(),
}
const probe = exchange({
  exchangeId: 'probe',
  seq: 5,
  roleTag: 'probe',
  actorPersona: 'attacker',
  actorTenant: 'tenant-b',
  credentialFingerprint: 'fp-a',
})

describe('bindDbPlantedCanaryToOwnerReadback', () => {
  it('fails closed (victim_mint_unbound) without an owner 2xx readback before the probe', () => {
    const unbound = { kind: 'unbound', code: 'victim_mint_unbound', gap: 'no_owner_readback' }
    assert.deepEqual(bindDbPlantedCanaryToOwnerReadback(marker, probe, [probe]), unbound)
    const denied = exchange({ exchangeId: 'r403', seq: 2, status: 403 })
    const echo = exchange({ exchangeId: 'echo', seq: 2, rawRequestBody: CANARY })
    const late = exchange({ exchangeId: 'late', seq: 9 })
    const other = exchange({
      exchangeId: 'peer',
      seq: 2,
      actorPersona: 'attacker',
      actorTenant: 'tenant-b',
    })
    const anon = exchange({
      exchangeId: 'anon',
      seq: 2,
      actorPersona: 'anonymous',
      credentialFingerprint: null,
    })
    for (const ex of [denied, echo, late, other, anon])
      assert.deepEqual(
        bindDbPlantedCanaryToOwnerReadback(marker, probe, [ex, probe]),
        unbound,
        ex.exchangeId,
      )
  })

  it('clean twin: a probe by the owner tenant or persona never binds', () => {
    const read = exchange({ exchangeId: 'read', seq: 2 })
    const selfProbe = exchange({ exchangeId: 'probe', seq: 5, roleTag: 'probe' })
    const sameTenant = exchange({
      exchangeId: 'probe',
      seq: 5,
      roleTag: 'probe',
      actorPersona: 'teammate',
      credentialFingerprint: 'fp-t',
    })
    for (const p of [selfProbe, sameTenant])
      assert.deepEqual(bindDbPlantedCanaryToOwnerReadback(marker, p, [read, p]), {
        kind: 'unbound',
        code: 'victim_mint_unbound',
        gap: 'probe_owns_marker',
      })
  })

  it('binds as the victim_seed mint anchored on the owner readback (explicit victimSetup tag preferred)', () => {
    const plain = exchange({ exchangeId: 'read', seq: 3 })
    const tagged = exchange({ exchangeId: 'setup', seq: 2, roleTag: 'victimSetup' })
    const out = bindDbPlantedCanaryToOwnerReadback(marker, probe, [tagged, plain, probe])
    assert.deepEqual(out, {
      kind: 'bound',
      mint: {
        handle: 'grant_seed:victim',
        kind: 'victimCanary',
        plaintext: CANARY,
        ownerPersona: 'victim',
        ownerTenant: 'tenant-a',
        mintedInExchangeId: 'setup',
        mintedSeq: 2,
        plantedRow: { table: CUSTODY_FIXTURE_TABLE, pk: 'kovo-fixture-pk-0' },
      },
    })
  })

  it('a DB-planted canary registered as the owner grant seed marker settles through grantSeedOwnerMint', () => {
    const persona = (
      id: string,
      tenant: string,
      seedMarkers: string[],
    ): CodingProvePersonaInfo => ({
      id,
      tenant,
      role: 'member',
      authenticated: true,
      ...custodySeedsOf(seedMarkers),
      routingHeaders: {},
    })
    const personas = [persona('victim', 'tenant-a', [CANARY]), persona('attacker', 'tenant-b', [])]
    const read = exchange({ exchangeId: 'read', seq: 2 })
    const bound = grantSeedOwnerMint(personas, [read, probe], [])
    assert.equal(bound.kind === 'bound' && bound.mint.mintedInExchangeId, 'read')
    assert.deepEqual(grantSeedOwnerMint(personas, [probe], []), { kind: 'none' })
    // Registered by both tenants: not victim-exclusive, never a seed.
    const shared = [
      persona('victim', 'tenant-a', [CANARY]),
      persona('attacker', 'tenant-b', [CANARY]),
    ]
    assert.deepEqual(grantSeedOwnerMint(shared, [read, probe], []), { kind: 'none' })
  })
})

// ---------------------------------------------------------------------------
// Real-process checkpoint CLI + seed lab exec admission (PATH `docker` shim, 127.0.0.1 server)
// ---------------------------------------------------------------------------

const SHIM_EXIT = 7

/** A PATH `docker` shim: `exec <ctr> sqlite3 ... <file> <sql>` runs on node:sqlite, anything else exits 7. */
function installDockerShim(shimDir: string, log: string): void {
  const shim = join(shimDir, 'docker')
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const { appendFileSync } = require('node:fs')
const { DatabaseSync } = require('node:sqlite')
const argv = process.argv.slice(2)
appendFileSync(${JSON.stringify(log)}, JSON.stringify(argv) + '\\n')
if (argv[0] !== 'exec' || argv[2] !== 'sqlite3') process.exit(${SHIM_EXIT})
const db = new DatabaseSync(argv.at(-2))
const sql = argv.at(-1)
if (sql.startsWith('SELECT'))
  process.stdout.write(db.prepare(sql).all().map(r => String(Object.values(r)[0])).join('\\n'))
else db.exec(sql)
db.close()
`,
  )
  chmodSync(shim, 0o755)
}

function shimArgv(log: string): string[][] {
  if (!existsSync(log)) return []
  return readFileSync(log, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(line => JSON.parse(line) as string[])
}

function runScript(
  t: TestContext,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<SpawnAsyncResult> {
  return spawnAsync(t, process.execPath, ['scripts/kovo-db-plant.mts', ...args], {
    cwd: process.cwd(),
    env,
    signal: t.signal,
  })
}

describe('scripts/kovo-db-plant.mts (real process: SANDBOX-RULE runEngineArgv + owner wire readback)', () => {
  const work = mkdtempSync(join(dir, 'cli-'))
  const log = join(work, 'docker-argv.jsonl')
  const dbFile = join(work, 'lab.sqlite')
  installDockerShim(work, log)
  seedSqlite(dbFile)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    NODE_TEST_CONTEXT: '',
    PATH: `${work}${delimiter}${process.env.PATH ?? ''}`,
    DOCKER_HOST: `unix://${join(work, 'docker.sock')}`,
  }
  let server: Server
  let origin = ''
  before(async () => {
    // Owner (`sid=owner`, tenant 1) reads its own note body from the lab DB; every other caller is denied.
    server = createServer((req, res) => {
      const owner = req.headers.cookie === 'sid=owner'
      if (owner && req.url?.startsWith('/notes/')) {
        const id = req.url.slice('/notes/'.length)
        const row = readCell(
          dbFile,
          `SELECT body FROM notes WHERE id = '${id === 'n1' ? 'n1' : 'n2'}'`,
        )
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(row))
        return
      }
      res.writeHead(owner ? 200 : 403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: owner }))
    })
    await new Promise<void>(resolveListen => server.listen(0, '127.0.0.1', resolveListen))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(() => {
    server.closeAllConnections()
    return new Promise<void>(resolveClose => server.close(() => resolveClose()))
  })

  function bug(id: string, pk: string, ownerPath: string) {
    return {
      id,
      db: { engine: 'sqlite', container: 'lab-db', file: dbFile },
      cell: { table: 'notes', pk, column: 'body' },
      scope: { kind: 'cross_tenant', tenantRoot: { table: 'tenants', pk: '1' } },
      owner: {
        tenant: 'alpha',
        persona: 'owner',
        url: `${origin}${ownerPath}`,
        headers: { cookie: 'sid=owner' },
      },
      probe: {
        tenant: 'beta',
        persona: 'attacker',
        url: `${origin}/notes/${pk}`,
        headers: { cookie: 'sid=attacker' },
      },
    }
  }

  it('--help prints usage and exits 0 without touching the engine', async t => {
    const out = await runScript(t, ['--help'], env)
    assert.equal(out.status, 0, out.stderr)
    assert.match(out.stdout, /--spec <bugs\.json>/)
    assert.deepEqual(shimArgv(log), [])
  })

  it('plants, binds via the owner readback and reports refusals / unbound plants per bug', async t => {
    const spec = join(work, 'spec.json')
    writeFileSync(
      spec,
      JSON.stringify({
        bugs: [
          bug('bound', 'n1', '/notes/n1'),
          bug('spans', 'n2', '/notes/n2'),
          bug('orphan', 'n3', '/home'),
        ],
      }),
    )
    const out = await runScript(t, ['--spec', spec, '--json'], env)
    assert.equal(out.status, 1, out.stderr)
    const report = JSON.parse(out.stdout) as { checkpoint: string; rows: unknown[] }
    assert.equal(report.checkpoint, 'a')
    assert.deepEqual(report.rows, [
      { bug: 'bound', planted: true, ownerReadbackBound: true, failureReason: null },
      {
        bug: 'spans',
        planted: false,
        ownerReadbackBound: false,
        failureReason: 'plant_refused:multi_tenant_closure',
      },
      {
        bug: 'orphan',
        planted: false,
        ownerReadbackBound: false,
        failureReason: 'plant_refused:tenant_unattributed',
      },
    ])
    const body = (readCell(dbFile, "SELECT body FROM notes WHERE id = 'n1'") as { body: string })
      .body
    assert.match(body, CANARY_SHAPE)
    assert.ok(
      !out.stdout.includes(body) && !out.stdout.includes('sid=owner'),
      'no canary or credential printed',
    )
    const argvs = shimArgv(log)
    assert.ok(argvs.length > 0)
    for (const argv of argvs) {
      assertSandboxRuleArgv(argv, 'lab')
      assertNoShellOrHostNet(argv)
    }
  })

  it('a planted cell the owner never reads back stays victim_mint_unbound (table output)', async t => {
    const spec = join(work, 'spec-unbound.json')
    const unbound = { ...bug('owner-miss', 'n1', '/home'), scope: { kind: 'intra_tenant' } }
    writeFileSync(spec, JSON.stringify({ bugs: [unbound] }))
    const out = await runScript(t, ['--spec', spec], env)
    assert.equal(out.status, 1, out.stderr)
    assert.match(out.stdout, /^MATRIX-CHECKPOINT: a$/m)
    assert.match(
      out.stdout,
      /\| owner-miss \| true \| false \| victim_mint_unbound:no_owner_readback \|/,
    )
  })

  it('a non-loopback readback origin is a spec error (exit 2, nothing planted)', async t => {
    const spec = join(work, 'spec-remote.json')
    const remote = bug('remote', 'n1', '/notes/n1')
    writeFileSync(
      spec,
      JSON.stringify({
        bugs: [{ ...remote, owner: { ...remote.owner, url: 'http://10.0.0.1/x' } }],
      }),
    )
    const before = shimArgv(log).length
    const out = await runScript(t, ['--spec', spec], env)
    assert.equal(out.status, 2)
    assert.match(out.stderr, /loopback/)
    assert.equal(shimArgv(log).length, before)
  })
})

describe('kovo seed Docker CLI: every lab container_exec status passes assertSandboxRuleArgv', () => {
  const work = mkdtempSync(join(dir, 'seed-'))
  const log = join(work, 'docker-argv.jsonl')
  installDockerShim(work, log)
  const saved = { PATH: process.env.PATH, DOCKER_HOST: process.env.DOCKER_HOST }
  before(() => {
    process.env.PATH = `${work}${delimiter}${saved.PATH ?? ''}`
    process.env.DOCKER_HOST = `unix://${join(work, 'docker.sock')}`
  })
  after(() => {
    for (const [key, value] of Object.entries(saved))
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
  })
  const cli = createSeedDockerCli(() => Promise.reject(new Error('output is not exercised here')))

  it('rejects forbidden engine flags (-c, --privileged, root --user) before anything spawns', async () => {
    for (const argv of [
      ['exec', '-c', 'lab-ctr', 'true'],
      ['exec', '--privileged', 'lab-ctr', 'true'],
      ['exec', '--user', '0', 'lab-ctr', 'true'],
      ['run', '--rm', 'img'],
    ])
      await assert.rejects(
        cli.status(argv, signal),
        /flag_not_allowlisted|forbidden_value|missing_required/,
      )
    assert.deepEqual(shimArgv(log), [])
  })

  it('spawns an admitted exec and returns its exit status', async () => {
    assert.equal(await cli.status(['exec', 'lab-ctr', 'true'], signal), SHIM_EXIT)
    assert.deepEqual(shimArgv(log), [['exec', 'lab-ctr', 'true']])
  })
})
