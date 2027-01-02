/**
 * Contract of the three lab DB engine drivers (`src/server/runtime/lab/db-engine/`): the one row stream, value and
 * operand lowering, catalog cells, and client command lines. SQLite SQL runs on a real `node:sqlite` database; the only
 * stand-in is the container engine behind `DbPlantExecutor`.
 */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import {
  type DbClientMode,
  type DbEngineDriver,
  DRIVERS,
  type ResolvedClient,
} from '../src/server/runtime/lab/db-engine/driver.ts'
import { resolveMysqlFamilyBin } from '../src/server/runtime/lab/db-engine/mysql-mariadb.ts'
import {
  DbPlantProtocolError,
  decodeStreamQuery,
  decodeStreamRows,
  type StreamQuery,
} from '../src/server/runtime/lab/db-engine/stream.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbEngine,
} from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { catalogAnswer } from './helpers/db-row-stream.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const ENGINES: readonly DbEngine[] = ['postgres', 'mysql', 'mariadb', 'sqlite']
const { postgres, mysql, sqlite } = DRIVERS
const plain = (schema: string | null, name: string) => ({ kind: 'plain', schema, name }) as const

/** `sql`'s stdout as the SQLite clients print one-column rows. */
const printed = (db: DatabaseSync, sql: string): string =>
  db
    .prepare(sql)
    .all()
    .map(row => `${String(Object.values(row)[0])}\n`)
    .join('')

const readAll = <K extends string>(db: DatabaseSync, query: StreamQuery<K>) =>
  decodeStreamQuery(query, printed(db, query.sql), 'test')

function sqliteReads(version = '3.54.0') {
  const { reads } = sqlite.catalog
  assert.equal(reads.kind, 'by_release')
  return reads.readsOf(version)
}

describe('row stream', () => {
  test('hostile cells survive, and a row is one line', () => {
    const cells = ['a\nb\r\t\0', '"\\|', '[1]', '', '日本 ', null, 'NULL']
    const line = `${JSON.stringify(cells)}\n`
    assert.deepEqual(decodeStreamRows(line + line, cells.length, 't'), [cells, cells])
    assert.deepEqual(decodeStreamRows('', 3, 't'), [])
    assert.deepEqual(decodeStreamRows('[1,-7,"x"]\n', 3, 't'), [['1', '-7', 'x']])
  })

  test('output cut at any byte is refused, or holds whole rows only', () => {
    const rows = [
      ['a', null],
      ['b"]', '2'],
    ]
    const whole = rows.map(r => `${JSON.stringify(r)}\n`).join('')
    const boundary = whole.indexOf('\n') + 1
    for (let end = 1; end < whole.length; end++) {
      const cut = whole.slice(0, end)
      // Only the transport (sentinel / exit status) can tell a cut between two rows.
      if (end === boundary) assert.deepEqual(decodeStreamRows(cut, 2, 't'), rows.slice(0, 1))
      else assert.throws(() => decodeStreamRows(cut, 2, 't'), DbPlantProtocolError)
    }
  })

  test('anything but exact text cells of the asked width is refused', () => {
    const bad = ['NULL', '', '{"a":1}', '["a"]', '["a","b","c"]', '["a",true]', '["a",["b"]]']
    for (const line of [...bad, '["a",1.5]', '["a",9007199254740993]', '["a","b"] x'])
      assert.throws(() => decodeStreamRows(`${line}\n`, 2, 't'), DbPlantProtocolError, line)
  })

  test('no engine adds a count row, a nonce or an aggregate to its statement', () => {
    const cells = ['b.x', 'b.y'] as const
    assert.equal(
      postgres.sql.streamRows(cells, 'b'),
      'SELECT to_json(ARRAY[b.x, b.y]::text[]) FROM b',
    )
    assert.equal(mysql.sql.streamRows(cells, 'b'), 'SELECT JSON_ARRAY(b.x, b.y) FROM b')
    assert.equal(sqlite.sql.streamRows(cells, 'b'), 'SELECT json_array(b.x, b.y) FROM b')
  })

  test('a SQLite row of any width is whole, NULLs and bracketed cells included', () => {
    using db = new DatabaseSync(':memory:')
    for (const width of [1, 99, 100, 101, 200, 250]) {
      const want = Array.from({ length: width }, (_, i) =>
        i % 7 === 0 ? null : i % 5 === 0 ? `[${i}]` : String(i),
      )
      const [first, ...rest] = want.map(v => (v === null ? 'NULL' : sqlite.sql.literal(v)))
      const sql = sqlite.sql.streamRows([first!, ...rest], '(SELECT 1)')
      assert.deepEqual(decodeStreamRows(printed(db, sql), width, 'wide'), [want])
      const calls = sql.split('json_array(').slice(1)
      for (const call of calls) assert.ok(call.split('CAST(X').length - 1 <= 100)
    }
  })
})

describe('operands and values', () => {
  test('a value enters SQL as hex alone, on every engine', () => {
    const value = "x' OR '1'='1 -- \\ 日本"
    const hex = Buffer.from(value, 'utf8').toString('hex')
    for (const engine of ENGINES) {
      const { sql } = DRIVERS[engine]
      const c = sql.column('c', 'text')
      const rendered = [
        sql.literal(value),
        sql.typed('JSON', value),
        sql.equals(c, value),
        sql.contains(c, value),
        sql.inTuples([c], [[value], ['b']]),
        sql.inTuples([c, c], [[value, 'b']]),
      ]
      for (const text of rendered) {
        assert.ok(text.includes(hex), `${engine}: ${text}`)
        assert.ok(!text.includes("OR '1'") && !text.includes('--'), `${engine}: ${text}`)
      }
    }
  })

  test('identifiers are quoted whole, and only a plain Postgres table is read ONLY', () => {
    assert.equal(postgres.sql.ident('a"b'), '"a""b"')
    assert.equal(mysql.sql.ident('a`b'), '`a``b`')
    assert.equal(sqlite.sql.ident('a"b'), '"a""b"')
    assert.equal(postgres.sql.readFrom(plain('s', 'a.b')), 'ONLY "s"."a.b"')
    assert.equal(postgres.sql.insertInto(plain('s', 'a.b')), '"s"."a.b"')
    const partitioned = { kind: 'partitioned', schema: 's', name: 't' } as const
    assert.equal(postgres.sql.readFrom(partitioned), '"s"."t"')
    assert.equal(mysql.sql.readFrom(plain(null, 't')), '`t`')
    assert.equal(sqlite.sql.readFrom(plain(null, 't')), '"t"')
  })

  test('a raw-byte column is lowered to hex, and a bare name is no operand', () => {
    assert.equal(postgres.sql.column('k', 'bytes_hex').sql, `encode("k", 'hex')`)
    assert.equal(mysql.sql.column('k', 'bytes_hex').sql, 'LOWER(HEX(`k`))')
    assert.throws(() => postgres.sql.column('k', 'by_storage_class'), /no per-cell storage class/)
    assert.throws(() => mysql.sql.column('k', 'by_storage_class'), /no per-cell storage class/)
    // @ts-expect-error a string is no SqlOperand
    const text = () => postgres.sql.asText('k')
    // @ts-expect-error an object only a driver may mint
    const equals = () => mysql.sql.equals({ sql: 'k' }, 'v')
    assert.equal(typeof text, typeof equals)
  })

  test('SQLite comparisons are binary, and tuples match component by component', () => {
    using db = new DatabaseSync(':memory:')
    db.exec('CREATE TABLE t (a TEXT COLLATE NOCASE, b)')
    db.exec(
      "INSERT INTO t VALUES ('x', 1), ('X', 1), ('x', 2), ('y', 2), ('x', NULL), ('k', X'00FF')",
    )
    const d = sqlite.sql
    const [a, b] = [d.column('a', 'by_storage_class'), d.column('b', 'by_storage_class')]
    const hits = (where: string) =>
      decodeStreamRows(
        printed(db, d.streamRows([d.asText(a), d.asText(b)], `t WHERE ${where} ORDER BY rowid`)),
        2,
        'hits',
      )
    assert.deepEqual(hits(d.equals(a, 'X')), [['X', '1']])
    assert.deepEqual(hits(d.inTuples([a], [['X'], ['y']])), [
      ['X', '1'],
      ['y', '2'],
    ])
    const pairs = d.inTuples(
      [a, b],
      [
        ['x', '1'],
        ['y', '2'],
        ['k', '00ff'],
      ],
    )
    assert.deepEqual(hits(pairs), [
      ['x', '1'],
      ['y', '2'],
      ['k', '00ff'],
    ])
    assert.deepEqual(hits(d.contains(b, '0f')), [['k', '00ff']])
    assert.throws(() => d.inTuples([a, b], [['x']]), /needs 2 values/)
    const max = d.streamRows([d.asText(d.max(b)), d.asText(d.nullOperand())], "t WHERE a <> 'k'")
    assert.deepEqual(decodeStreamRows(printed(db, max), 2, 'max'), [['2', null]])
  })

  test('a SQLite digest cell tells storage classes apart where the text form does not', () => {
    using db = new DatabaseSync(':memory:')
    const d = sqlite.sql
    const v = d.column('v', 'by_storage_class')
    const of = (value: string, cell: string) =>
      decodeStreamRows(
        printed(db, d.streamRows([cell], `(SELECT ${value} AS v)`)),
        1,
        'cell',
      )[0]![0]
    for (const [x, y] of [
      ["X'00FF'", "'00ff'"],
      ['1', "'1'"],
    ] as const) {
      assert.equal(of(x, d.asText(v)), of(y, d.asText(v)))
      assert.notEqual(of(x, d.digestCell(v)), of(y, d.digestCell(v)))
    }
    assert.equal(of('NULL', d.digestCell(v)), null)
  })

  /** The `form` the driver's own catalog statement answers for a column of each of `types`, run on a stand-in catalog. */
  const mysqlForms = (types: readonly string[]) => {
    using db = new DatabaseSync(':memory:')
    db.function('DATABASE', () => 'app')
    db.exec(`
      ATTACH ':memory:' AS information_schema;
      CREATE TABLE information_schema.TABLES (TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE);
      CREATE TABLE information_schema.COLUMNS (TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE, COLUMN_TYPE,
        CHARACTER_SET_NAME, CHARACTER_MAXIMUM_LENGTH, NUMERIC_SCALE, EXTRA, IS_NULLABLE, COLUMN_DEFAULT);
      INSERT INTO information_schema.TABLES VALUES ('app', 't', 'BASE TABLE');
    `)
    const add = db.prepare(
      "INSERT INTO information_schema.COLUMNS VALUES ('app', 't', ?, ?, ?, NULL, NULL, NULL, '', 'YES', NULL)",
    )
    for (const type of types) add.run(type, type, type)
    const { reads } = mysql.catalog
    assert.equal(reads.kind, 'any_release')
    return readAll(db, reads.reads.columns)
  }

  test('a MySQL digest reads FLOAT, BIT and spatial cells losslessly, and only the digest widens a FLOAT', async t => {
    const spatial = [
      ...['geometry', 'point', 'linestring', 'polygon', 'multipoint', 'multilinestring'],
      ...['multipolygon', 'geometrycollection', 'geomcollection'],
    ]
    const bytes = ['bit', 'blob', ...spatial]
    const exact = ['double', 'decimal', 'int', 'varchar', 'datetime', 'json']
    const columns = mysqlForms(['float', ...bytes, ...exact])
    assert.equal(columns.length, 1 + bytes.length + exact.length)
    const hex = (c: string) => `CAST(LOWER(HEX(\`${c}\`)) AS CHAR)`
    const text = (c: string) => `CAST(\`${c}\` AS CHAR)`
    for (const engine of ['mysql', 'mariadb'] as const) {
      const asked: string[] = []
      const conn = { engine, container: 'db-1', user: 'u', database: 'app' } as const
      const plant = createDbPlant(
        { ...conn, auth: { kind: 'password_env', password: 'pw' } },
        {
          run(argv) {
            const sql = argv.at(-1)!.replace(/^--execute=/, '')
            const answer = catalogAnswer(engine, sql, { columns })
            if (answer === null && sql !== '--version') asked.push(sql)
            return Promise.resolve(answer ?? '')
          },
          listSqliteFiles: noSqliteSearch,
          readSession: HERMETIC_READS,
        },
      )
      const scan = [{ table: 't', columns: ['float', ...bytes, ...exact] }] as const
      await plant.scanDigestRows(scan, t.signal)
      await plant.scanRows(scan, t.signal)
      const [digest, readback, ...more] = asked
      assert.deepEqual(more, [])
      assert.ok(digest!.includes('CAST(`float` * 1e0 AS CHAR)'), digest)
      assert.ok(!digest!.includes(text('float')), digest)
      assert.ok(readback!.includes(text('float')), 'a readback keeps the text the app prints')
      for (const sql of [digest!, readback!]) {
        for (const c of bytes) assert.ok(sql.includes(hex(c)), `${engine} ${c}: ${sql}`)
        for (const c of exact) assert.ok(sql.includes(text(c)), `${engine} ${c}: ${sql}`)
      }
    }
  })
})

describe('catalog', () => {
  const fixture = () => {
    const db = new DatabaseSync(':memory:')
    db.exec(`
      CREATE TABLE Users (id INTEGER PRIMARY KEY AUTOINCREMENT, email VARCHAR(40) NOT NULL UNIQUE, at DATETIME);
      CREATE TABLE docs (tenant TEXT, id TEXT, owner INTEGER REFERENCES users, body BLOB, PRIMARY KEY (tenant, id));
      CREATE UNIQUE INDEX live_only ON docs (body) WHERE body IS NOT NULL;
      INSERT INTO Users (id, email) VALUES (41, 'a');
    `)
    return db
  }

  for (const version of ['3.54.0', '3.36.0'])
    test(`SQLite ${version} reads name every table, key and column`, () => {
      using db = fixture()
      const reads = sqliteReads(version)
      const columns = readAll(db, reads.columns)
      const cell = (t: string, c: string) => columns.find(r => r.t === t && r.c === c)
      assert.equal(columns.length, 7)
      assert.deepEqual(cell('Users', 'email'), {
        ...{ t: 'Users', ns: null, rel: 'Users', part: '0', denied: '0', c: 'email' },
        ...{
          ty: 'VARCHAR(40)',
          form: 'by_storage_class',
          len: '40',
          fill: 'required',
          cls: 'text',
          scale: null,
          flt: '0',
          tiny1: '0',
        },
      })
      assert.equal(cell('Users', 'id')?.fill, 'engine_filled')
      assert.equal(cell('Users', 'at')?.cls, 'temporal')
      assert.deepEqual(
        readAll(db, reads.primaryKeys).filter(r => r.t === 'docs'),
        [
          { t: 'docs', c: 'tenant', seq: '1' },
          { t: 'docs', c: 'id', seq: '2' },
        ],
      )
      assert.deepEqual(readAll(db, reads.foreignKeys), [
        { t: 'docs', k: '0', seq: '0', c: 'owner', in: '1', rns: null, rt: 'users', rc: null },
      ])
      const uniques = readAll(db, reads.uniqueKeys)
      assert.deepEqual(
        uniques.map(r => [r.t, r.seq, r.c]),
        [['Users', '1', 'email']],
      )
    })

  test('a SQLite counter is raised upward only, and is absent before the first AUTOINCREMENT', () => {
    using bare = new DatabaseSync(':memory:')
    bare.exec('CREATE TABLE t (id INTEGER PRIMARY KEY)')
    using db = fixture()
    for (const version of ['3.54.0', '3.36.0']) {
      const { sequences } = sqliteReads(version)
      assert.deepEqual(readAll(bare, sequences.present!), [])
      assert.deepEqual(readAll(db, sequences.present!), [{ n: 'sqlite_sequence' }])
    }
    const { sequences } = sqliteReads()
    const counter = () => sequences.countersOf(printed(db, sequences.sql))
    const [users, ...others] = counter()
    assert.deepEqual(others, [])
    assert.equal(users!.next, 42n)
    assert.deepEqual(users!.key, { kind: 'primary_key_of', table: 'Users' })
    db.exec(users!.raiseTo(5_000n))
    assert.equal(counter()[0]!.next, 5_000n)
    db.exec(users!.raiseTo(100n))
    assert.equal(counter()[0]!.next, 5_000n)
  })

  test('an unreadable SQLite version is refused', () => {
    using db = new DatabaseSync(':memory:')
    const { reads } = sqlite.catalog
    assert.equal(reads.kind, 'by_release')
    assert.match(readAll(db, reads.probe)[0]!.version!, /^3\.\d+/)
    assert.throws(() => reads.readsOf('three'), DbPlantProtocolError)
  })

  test('a Postgres counter keeps int8 exact, its owning column and its denial', () => {
    const { reads } = postgres.catalog
    assert.equal(reads.kind, 'any_release')
    const row = (last: string | null, denied: string, owner: readonly (string | null)[]) =>
      `${JSON.stringify(['s', 'q"x', '77', last, '1', '9223372036854775807', '2', ...owner, denied])}\n`
    const counters = reads.reads.sequences.countersOf(
      row('9007199254740993', '0', ['s', 't', 'id']) + row(null, '1', [null, null, null]),
    )
    assert.equal(counters[0]!.next, 9_007_199_254_740_995n)
    assert.equal(counters[0]!.ceiling, 2n ** 63n - 1n)
    assert.equal(counters[0]!.access, 'raisable')
    assert.deepEqual(counters[0]!.key, {
      kind: 'column',
      relation: plain('s', 't'),
      column: 'id',
    })
    assert.equal(
      counters[0]!.raiseTo(9n),
      'SELECT setval(CAST(77 AS oid)::regclass, 9, false) FROM "s"."q""x" ' +
        'WHERE last_value < 9 - CASE WHEN is_called THEN 2 ELSE 0 END',
    )
    assert.equal(counters[1]!.next, 1n)
    assert.equal(counters[1]!.access, 'denied')
    assert.deepEqual(counters[1]!.key, { kind: 'untied' })
  })

  test('a MySQL counter is bounded by its column type', () => {
    const { reads } = mysql.catalog
    assert.equal(reads.kind, 'any_release')
    const counters = reads.reads.sequences.countersOf(
      '["a","7","id",4,1]\n["b",null,"id",4,0]\n["c","1","id",0,0]\n',
    )
    assert.deepEqual(
      counters.map(c => [c.next, c.ceiling]),
      [
        [7n, 2n ** 32n - 1n],
        [1n, 2n ** 31n - 1n],
        [1n, 0n],
      ],
    )
  })

  test('another MySQL database is never taken for this one, by the server’s own comparison', () => {
    const { reads } = mysql.catalog
    assert.equal(reads.kind, 'any_release')
    assert.match(
      reads.reads.foreignKeys.sql,
      /CASE WHEN REFERENCED_TABLE_SCHEMA = TABLE_SCHEMA THEN 1 ELSE 0 END/,
    )
  })

  test('a Postgres database name the client would read as a connection string is not plain', () => {
    const { databases } = postgres.catalog
    assert.equal(databases.kind, 'server_catalog')
    assert.deepEqual(
      ['app', 'a b', 'a=b', 'postgres://h/x'].map(n => databases.isPlainName(n)),
      [true, true, false, false],
    )
    assert.equal(sqlite.catalog.databases.kind, 'file_scoped')
  })
})

describe('client wire', () => {
  const server = (engine: 'postgres' | 'mysql' | 'mariadb'): DbConnection => ({
    engine,
    container: 'db-1',
    user: 'u',
    database: 'app',
    auth: { kind: 'password_env', password: 'pw' },
  })
  const file: DbConnection = { engine: 'sqlite', container: 'app-1', file: '/data/app.db' }
  const psql: ResolvedClient = { kind: 'psql' }
  const mariadb: ResolvedClient = { kind: 'mysql_family', bin: 'mariadb' }
  const cli: ResolvedClient = { kind: 'sqlite3_cli' }
  const oneShot: DbClientMode = { kind: 'one_shot', access: 'read', sql: 'SELECT 1' }
  const admitted = (d: DbEngineDriver, ...args: Parameters<DbEngineDriver['wire']['argv']>) => {
    const argv = d.wire.argv(...args)
    assertSandboxRuleArgv(argv, 'lab')
    return argv
  }

  test('psql is pinned to UTF-8 and UTC, except to read the server’s own settings', () => {
    const conn = server('postgres')
    const pins = ['--env', 'PGCLIENTENCODING=UTF8', '--env', 'PGTZ=UTC']
    const flags = [
      ...['psql', '--no-psqlrc', '--quiet', '--tuples-only', '--no-align'],
      ...['--set=ON_ERROR_STOP=1', '--username=u', '--dbname=app'],
    ]
    const auth = ['--env', 'PGPASSWORD=pw']
    assert.deepEqual(admitted(postgres, conn, psql, { kind: 'session' }), [
      ...['exec', '-i', ...auth, ...pins, 'db-1', ...flags],
    ])
    assert.deepEqual(admitted(postgres, conn, psql, oneShot), [
      ...['exec', ...auth, ...pins, 'db-1', ...flags, '--command=SELECT 1'],
    ])
    assert.deepEqual(
      admitted(postgres, conn, psql, { kind: 'server_settings', sql: 'SHOW TimeZone' }),
      ['exec', ...auth, 'db-1', ...flags, '--command=SHOW TimeZone'],
    )
  })

  test('an unlogged client silences its own statements before it runs any', () => {
    const mode: DbClientMode = { kind: 'unlogged', sql: 'SELECT 1' }
    const pg = admitted(postgres, server('postgres'), psql, mode)
    assert.ok(pg.indexOf('PGAPPNAME=kovo') < pg.indexOf('db-1'))
    assert.deepEqual(pg.slice(-2), ["--command=SET log_statement = 'none'", '--command=SELECT 1'])
    const my = admitted(mysql, server('mysql'), mariadb, mode)
    assert.equal(my.at(-1), '--execute=SET SESSION sql_log_off = 1; SELECT 1')
    // No other mode carries a silencing flag.
    for (const other of [oneShot, { kind: 'session' } as const]) {
      assert.doesNotMatch(
        admitted(postgres, server('postgres'), psql, other).join(' '),
        /kovo|none/,
      )
      assert.doesNotMatch(admitted(mysql, server('mysql'), mariadb, other).join(' '), /sql_log_off/)
    }
  })

  test('the MySQL family runs the resolved binary in utf8mb4', () => {
    const argv = ['--batch', '--raw', '--skip-column-names', '--default-character-set=utf8mb4']
    assert.deepEqual(admitted(mysql, server('mariadb'), mariadb, { kind: 'session' }), [
      ...['exec', '-i', '--env', 'MYSQL_PWD=pw', 'db-1', 'mariadb', ...argv],
      ...['--user=u', '--database=app', '--unbuffered'],
    ])
    assert.equal(admitted(mysql, server('mysql'), mariadb, oneShot).at(-1), '--execute=SELECT 1')
  })

  test('a client that reads row by row keeps no answer, and one that would is refused', () => {
    const mode: DbClientMode = { kind: 'row_by_row', sql: 'SELECT 1' }
    assert.equal(
      admitted(postgres, server('postgres'), psql, mode).at(-1),
      "--command=COPY (SELECT 1) TO STDOUT WITH (FORMAT csv, QUOTE E'\\x01', DELIMITER E'\\x02')",
    )
    assert.deepEqual(admitted(mysql, server('mysql'), mariadb, mode).slice(-2), [
      ...['--quick', '--execute=SELECT 1'],
    ])
    assert.throws(() => sqlite.wire.argv(file, cli, mode), /keeps the whole answer/)
  })

  test('SQLite reads are read-only on every rung, and a file has no server to configure', () => {
    assert.ok(admitted(sqlite, file, cli, { kind: 'session' }).includes('-readonly'))
    assert.ok(admitted(sqlite, file, cli, oneShot).includes('-readonly'))
    const write: DbClientMode = { kind: 'one_shot', access: 'write', sql: 'SELECT 1' }
    assert.ok(!admitted(sqlite, file, cli, write).includes('-readonly'))
    const helper: ResolvedClient = { kind: 'helper_container', user: '1000:1000' }
    for (const client of [{ kind: 'python3_stdlib' }, { kind: 'node_sqlite' }, helper] as const)
      admitted(sqlite, file, client, { kind: 'session' })
    assert.throws(() => sqlite.wire.argv(file, cli, { kind: 'unlogged', sql: '' }), /no server/)
  })

  test('a driver refuses another engine’s connection or client', () => {
    assert.throws(() => postgres.wire.argv(file, psql, oneShot), /no postgres client/)
    assert.throws(() => postgres.wire.argv(server('mysql'), psql, oneShot), /no postgres client/)
    assert.throws(() => mysql.wire.argv(server('mysql'), psql, oneShot), /no MySQL-family client/)
    assert.throws(() => sqlite.wire.argv(file, psql, oneShot), /no SQLite client/)
    assert.throws(() => sqlite.wire.argv(server('mysql'), cli, oneShot), /no SQLite file/)
  })

  test('a frame ends one statement, then prints the sentinel on its own line', () => {
    const sql = 'SELECT 1 -- note;; \n'
    const stmt = 'SELECT 1 -- note\n;\n'
    assert.equal(postgres.wire.frame(psql, sql, 'S'), `${stmt}\\echo S\n`)
    assert.equal(mysql.wire.frame(mariadb, sql, 'S'), `${stmt}SELECT 'S';\n`)
    assert.equal(sqlite.wire.frame(cli, sql, 'S'), `${stmt}.print S\n`)
    const scripted = sqlite.wire.frame({ kind: 'node_sqlite' }, sql, 'S')
    assert.deepEqual(JSON.parse(scripted), { sql, end: 'S' })
    assert.equal(scripted.indexOf('\n'), scripted.length - 1)
  })

  /** A container engine whose container ships only `bins`. */
  const shipping = (...bins: readonly string[]) => {
    const probed: string[] = []
    const run = (argv: readonly string[]): Promise<string> => {
      const bin = argv[2]!
      probed.push(bin)
      return bins.includes(bin) ? Promise.resolve('') : Promise.reject(new Error(`no ${bin}`))
    }
    return { probed, run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS }
  }

  test('resolveMysqlFamilyBin takes the engine’s own spelling first, for each tool', async t => {
    for (const [kind, own, other] of [
      ['client', 'mysql', 'mariadb'],
      ['dump', 'mysqldump', 'mariadb-dump'],
      ['admin', 'mysqladmin', 'mariadb-admin'],
    ] as const) {
      const both = shipping(own, other)
      assert.equal(await resolveMysqlFamilyBin(both, 'c', 'mysql', kind, t.signal), own)
      assert.equal(await resolveMysqlFamilyBin(both, 'c', 'mariadb', kind, t.signal), other)
      const only = shipping(other)
      assert.equal(await resolveMysqlFamilyBin(only, 'c', 'mysql', kind, t.signal), other)
      assert.deepEqual(only.probed, [own, other])
    }
  })

  test('one probe serves concurrent callers, and a failed one is asked again', async t => {
    const exec = shipping('mariadb')
    const ask = () => mysql.wire.resolve(server('mariadb'), exec, t.signal)
    assert.deepEqual(await Promise.all([ask(), ask(), ask()]), [mariadb, mariadb, mariadb])
    assert.deepEqual(exec.probed, ['mariadb'])
    const none = shipping()
    const fail = () => resolveMysqlFamilyBin(none, 'c', 'mysql', 'client', t.signal)
    await assert.rejects(fail, /no MySQL-family client binary in c \(mysql: .*; mariadb: /)
    await assert.rejects(fail)
    assert.equal(none.probed.length, 4)
  })

  test('SQLite resolves the first rung the container ships, or names them all', async t => {
    assert.deepEqual(await sqlite.wire.resolve(file, shipping('python3'), t.signal), {
      kind: 'python3_stdlib',
    })
    await assert.rejects(sqlite.wire.resolve(file, shipping(), t.signal), /no_sqlite_client/)
  })
})
