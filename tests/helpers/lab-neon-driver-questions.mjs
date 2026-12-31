/**
 * The questions a lab with Neon's database driver depends on, asked of the lab's own Neon (`packages/cli/assets/lab-neon/`) in a
 * container, through the unchanged driver and the libraries on it, with `pg` on the same database beside them.
 * `tests/lab-neon-driver.test.mjs` starts it and holds the expected answers; the packages are those of the test's image, never of this
 * repository.
 *   node lab-neon-driver-questions.mjs <settings.json>
 * The last line it prints is a JSON document.
 */
import { execFile } from 'node:child_process'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { isDeepStrictEqual, promisify } from 'node:util'
import { DATABASE_HOST, SQL_HOST } from '../../packages/cli/assets/lab-neon/settings.mjs'
import { startForTest } from './spawn-async.ts'

/** Where the image has the libraries. `pg` is the one of the server, above this file. */
const load = createRequire('/opt/client/package.json')
const { default: pg } = await import('pg')
const { eq, getTableColumns, sql: drizzleSql } = load('drizzle-orm')
const { boolean, doublePrecision, integer, jsonb, numeric, pgTable, text, timestamp } =
  load('drizzle-orm/pg-core')
const { drizzle: drizzleHttp } = load('drizzle-orm/neon-http')
const { migrate: migrateHttp } = load('drizzle-orm/neon-http/migrator')
const { drizzle: drizzleSocket } = load('drizzle-orm/neon-serverless')
const { PrismaNeon } = load('@prisma/adapter-neon')
const VERSIONS = {
  1.2: load('@neondatabase/serverless'),
  '1.0': load('neon-serverless-1-0'),
}

const settings = JSON.parse(readFileSync(process.argv[2], 'utf8'))
const { user, password, database } = settings.database
const WRONG = 'not-the-password'
const addressOf = ({ as = user, secret = password, host = DATABASE_HOST, db = database } = {}) =>
  `postgresql://${as}:${encodeURIComponent(secret)}@${host}/${db}`
const ADDRESS = addressOf()

const cleanUps = []
const run = { after: cleanUp => void cleanUps.push(cleanUp) }

async function startServer() {
  const server = startForTest(
    run,
    process.execPath,
    [
      new URL('../../packages/cli/assets/lab-neon/server.mjs', import.meta.url).pathname,
      process.argv[2],
    ],
    { cwd: tmpdir(), env: process.env },
  )
  await new Promise((resolve, reject) => {
    const look = () => server.output().includes('lab-neon ready') && resolve(undefined)
    server.child.stdout?.on('data', look)
    server.child.once('exit', code =>
      reject(new Error(`the server ended with ${code}:\n${server.output()}`)),
    )
  })
  return server
}

/** Everything of a value that an app can see, whichever copy of a library made it. */
function kindOf(value) {
  if (value === undefined) return 'undefined'
  if (value === null || typeof value !== 'object') return [typeof value, String(value)]
  if (value instanceof Date) return ['date', value.getTime()]
  if (Buffer.isBuffer(value)) return ['buffer', value.toString('hex')]
  if (Array.isArray(value)) return ['array', value.map(kindOf)]
  return ['object', Object.entries(value).map(([name, inner]) => [name, kindOf(inner)])]
}
/** What an error tells an app, without what only `pg` or only the driver has. */
const errorOf = error => {
  const {
    length: _,
    name: __,
    sourceError: ___,
    message,
    ...fields
  } = { ...error, message: error.message }
  return Object.fromEntries(
    Object.entries({ message, ...fields }).filter(([, value]) => value !== undefined),
  )
}
const failure = promise =>
  promise.then(
    result => ({ rows: result?.rows ?? result }),
    error => errorOf(error),
  )

const KINDS = `create table kinds (n int, small smallint, big bigint, exact numeric(12, 3), single real, double double precision,
  yes boolean, word text, day date, at timestamp, zoned timestamptz, span interval, ints int[], nested int[][], words text[],
  instants timestamptz[], doc json, docb jsonb, raw bytea, raws bytea[], id uuid, place point, nothing text)`
const ROWS = `insert into kinds values
  (1, -2, 9007199254740993, 12.340, 0.1, 3.141592653589793, true, 'gr\u00fc\u00df "x" \\ ''y''', '2024-02-29', '2024-02-29 12:34:56.789',
   '2024-02-29 12:34:56.789+02', '1 day 02:03:04.5', '{1,2,null}', '{{1,2},{3,4}}', '{a,"b c",null,"\\"q\\""}',
   '{2024-02-29 12:34:56+00}', '{"a": [1, null, "x"]}', '{"b": {"c": 1.5}}', '\\xdeadbeef00', '{"\\\\x01","\\\\x02"}',
   '7f0c5a34-6f0e-4b0f-9a43-1f5f3b1c2d10', '(1.5,2)', null),
  (2, null, null, 'NaN', 'Infinity', '-Infinity', false, '', '0044-03-15 BC', 'infinity', '-infinity', '-1 mon', '{}', '{}', '{}', '{}',
   'null', '[]', '', '{}', null, null, 'NULL')`
/** Values as an app gives them, and the types of the columns they are for. */
const GIVEN = [
  [42, 'int'],
  [1.5, 'numeric'],
  [9007199254740993n, 'bigint'],
  [true, 'boolean'],
  ['gr\u00fc\u00df \u{1f600}', 'text'],
  [null, 'text'],
  [undefined, 'int'],
  [new Date('2024-02-29T12:34:56.789Z'), 'timestamptz'],
  [[1, 2, 3], 'int[]'],
  [['a', 'b "c"', null], 'text[]'],
  [{ a: [1, { b: null }] }, 'jsonb'],
  [Buffer.from([0, 1, 254, 255]), 'bytea'],
  [Buffer.alloc(3_000_000, 7), 'bytea'],
]
const QUERIES = [
  { text: 'select * from kinds order by n', values: [] },
  { text: 'select n, word from kinds where n = any($1) order by n', values: [[1, 2]] },
  { text: 'select 1 as a, 2 as a', values: [] },
  { text: 'select $1 as untyped', values: ['x'] },
  { text: 'select 1 where false', values: [] },
  { text: "update kinds set nothing = 'NULL' where n = 2", values: [] },
  { text: "insert into kinds (n) values (3) returning n, 'x' as x", values: [] },
  { text: 'delete from kinds where n = 4', values: [] },
  { text: 'create table if not exists kinds (n int)', values: [] },
  ...GIVEN.map(([value, type]) => ({ text: `select $1::${type} as value`, values: [value] })),
]

/** The columns of it that Drizzle reads into the same kinds as `pg`. */
const kinds = pgTable('kinds', {
  ...{ n: integer(), exact: numeric(), double: doublePrecision(), yes: boolean(), word: text() },
  zoned: timestamp({ withTimezone: true }),
  ...{ ints: integer().array(), docb: jsonb(), nothing: text() },
})

/** @param {pg.Client} direct */
async function askAll(driver, direct) {
  const { neon, Pool, Client, neonConfig } = driver
  const answers = {}
  const pool = new Pool({ connectionString: ADDRESS })
  // Else the end of the server after a failed question hides which one it was.
  pool.on('error', () => {})
  const http = neon(ADDRESS, { fullResults: true })
  const ways = {
    http: (text, values) => http.query(text, values),
    socket: (text, values) => pool.query(text, values),
  }
  const shown = ({ command, rowCount, fields, rows }) =>
    kindOf({ command, rowCount, fields: fields.map(f => ({ ...f })), rows })

  answers[21] = {}
  for (const [way, query] of Object.entries(ways)) {
    const other = []
    for (const { text, values } of QUERIES) {
      const [given, expected] = [
        shown(await query(text, values)),
        shown(await direct.query(text, values)),
      ]
      if (!isDeepStrictEqual(given, expected)) other.push(text)
    }
    answers[21][way] = { asked: QUERIES.length, other }
  }

  answers[22] = {}
  const missing = await failure(direct.query('select * from missing_table'))
  for (const [way, query] of Object.entries(ways)) {
    const said = await failure(query('select * from missing_table'))
    answers[22][way] = { code: said.code, sameAsPg: isDeepStrictEqual(said, missing) }
  }
  answers[22].name = await http`select * from missing_table`.catch(error => error.name)

  const wrongPool = new Pool({ connectionString: addressOf({ secret: WRONG }) })
  answers[23] = {
    http: await failure(neon(addressOf({ secret: WRONG }))`select 1`),
    socket: await failure(wrongPool.query('select 1')),
    unknownUser: (await failure(neon(addressOf({ as: 'nobody' }))`select 1`)).code,
  }

  await direct.query('truncate kept')
  const kept = async () =>
    (await direct.query('select word from kept order by word')).rows.map(row => row.word)
  const plain = neon(ADDRESS)
  const add = word => plain`insert into kept values (${word}) returning word`
  const second = await failure(
    plain.transaction([add('lost'), plain`select * from missing_table`, add('lost too')]),
  )
  const afterFailure = await kept()
  const setting =
    "select current_setting('transaction_isolation') || ' ' || current_setting('transaction_read_only') || ' ' || " +
    "current_setting('transaction_deferrable') as is"
  const settingsOf = async options =>
    (await plain.transaction([plain.query(setting)], options))[0][0].is
  const whole = await plain.transaction([add('a'), add('b')])
  answers[24] = {
    second: second.code,
    afterFailure,
    whole,
    kept: await kept(),
    empty: await plain.transaction([]),
    settings: [
      await settingsOf({}),
      await settingsOf({ isolationLevel: 'ReadUncommitted' }),
      await settingsOf({ isolationLevel: 'ReadCommitted', readOnly: false, deferrable: false }),
      await settingsOf({ isolationLevel: 'RepeatableRead', readOnly: true }),
      await settingsOf({ isolationLevel: 'Serializable', readOnly: true, deferrable: true }),
    ],
    writeInReadOnly: (await failure(plain.transaction([add('c')], { readOnly: true }))).code,
    deferred: (
      await failure(
        plain.transaction([
          plain`insert into later values (1)`,
          plain`insert into later values (1)`,
        ]),
      )
    ).code,
  }

  await direct.query('truncate kept')
  const client = await pool.connect()
  await client.query('begin')
  await client.query('insert into kept values ($1)', ['taken back'])
  const inside = (await client.query('select word from kept')).rows
  await client.query('rollback')
  client.release()
  // From here on this version's own answers may be other ones: Drizzle changes how the driver reads dates, for the whole process.
  const orms = {
    http: drizzleHttp({ client: neon(ADDRESS) }),
    socket: drizzleSocket({ client: pool }),
  }
  await orms.socket
    .transaction(async tx => {
      await tx.execute(drizzleSql`insert into kept values ('by drizzle')`)
      tx.rollback()
    })
    .catch(() => {})
  answers[25] = { inside, kept: await kept() }

  answers.drizzle = {}
  const columns = Object.keys(getTableColumns(kinds)).join(', ')
  const [read] = (await direct.query(`select ${columns} from kinds where n = 1`)).rows
  for (const [way, orm] of Object.entries(orms)) {
    const [row] = await orm.select().from(kinds).where(eq(kinds.n, 1))
    const [back] = await orm
      .insert(kinds)
      .values({ ...row, n: 5 })
      .returning()
    const missing = await orm.execute(drizzleSql`select * from missing_table`).catch(error => error)
    answers.drizzle[way] = {
      asPg: isDeepStrictEqual(kindOf(row), kindOf(read)),
      written: isDeepStrictEqual(kindOf({ ...back, n: 1 }), kindOf(read)),
      missing: missing.cause?.code,
    }
  }

  /** A database that nobody may dial, though the app names it. */
  let dialled = 0
  const decoy = createServer()
  decoy.on('connection', () => void dialled++)
  decoy.listen(5999, '127.0.0.1')
  await once(decoy, 'listening')
  const toFront = neonConfig.fetchEndpoint
  neonConfig.fetchEndpoint = `https://${SQL_HOST}/sql`
  const elsewhere = await failure(neon(addressOf({ host: 'decoy.test:5999' }))`select 1`)
  neonConfig.fetchEndpoint = toFront
  answers[26] = {
    elsewhere,
    otherProject: (
      await failure(neon(addressOf({ host: 'ep-other.us-east-1.aws.neon.tech' }))`select 1`)
    ).message,
    otherDatabase: (await failure(neon(addressOf({ db: 'other' }))`select 1`)).message,
    otherDatabaseBySocket: await failure(
      new Pool({ connectionString: addressOf({ db: 'other' }) }).query('select 1'),
    ),
    dialled,
  }
  decoy.close()
  decoy.closeAllConnections()

  try {
    neon(undefined)
    answers.withoutAddress = null
  } catch (error) {
    answers.withoutAddress = error.message
  }

  neonConfig.fetchEndpoint = `https://${SQL_HOST}/sql`
  answers.authToken = (
    await failure(neon(ADDRESS, { authToken: 'a.token.here' })`select 1`)
  ).message
  neonConfig.fetchEndpoint = toFront
  answers.twoInOne = (await failure(plain.query('select 1; select 2'))).code

  // Before it is asked for its password, and only then.
  neonConfig.pipelineConnect = false
  const asked = new Client(ADDRESS)
  await asked.connect()
  answers.passwordWhenAsked = (await asked.query("select 'in' as is")).rows
  await asked.end()
  neonConfig.pipelineConnect = 'password'
  const old = neon(addressOf({ as: 'old', secret: 'old-password' }))
  const oldPool = new Pool({ connectionString: addressOf({ as: 'old', secret: 'old-password' }) })
  answers.olderLogin = [
    await old`select current_user as is`,
    (await oldPool.query('select current_user as is')).rows,
  ]
  await oldPool.end()

  answers.manyAtOnce = (
    await Promise.all(
      Array.from({ length: 150 }, (_, n) => plain`select ${n}::int as n, pg_sleep(0.2)`),
    )
  ).every(([row], n) => row.n === n)

  const connections = async () =>
    (
      await direct.query(
        "select count(*)::int as n from pg_stat_activity where application_name = 'left'",
      )
    ).rows[0].n
  const goneWithin = async what => {
    for (let n = 0; n < 100 && (await connections()) > 0; n++) await delay(50)
    return `${await connections()} left after ${what}`
  }
  const left = new Client({ connectionString: ADDRESS, application_name: 'left' })
  left.on('error', () => {})
  await left.connect()
  await left.query('begin')
  const before = await connections()
  left.connection.stream.ws.close()
  const byApp = await goneWithin('the app closed')
  const ended = new Client({ connectionString: ADDRESS, application_name: 'left' })
  const end = new Promise(resolve => ended.on('end', resolve))
  ended.on('error', () => {})
  await ended.connect()
  // The driver calls itself connected before the database has answered.
  await ended.query('select 1')
  await direct.query(
    "select pg_terminate_backend(pid) from pg_stat_activity where application_name = 'left'",
  )
  await end
  const stop = new AbortController()
  const slow = plain.transaction(
    [
      add('aborted'),
      plain`select set_config('application_name', 'left', false)`,
      plain`select pg_sleep(1)`,
    ],
    {
      fetchOptions: { signal: stop.signal },
    },
  )
  while ((await connections()) === 0) await delay(20)
  stop.abort()
  await slow.catch(() => {})
  answers.closed = {
    before,
    byApp,
    aborted: await goneWithin('the app gave up'),
    kept: await kept(),
  }

  await pool.end()
  await wrongPool.end()
  return answers
}

/** More at once than the database has connections, and what the log gets of it. */
async function underLoad(direct, server) {
  const { neon, Pool } = VERSIONS['1.2']
  /** The new lines of the log, once every connection of it is closed. */
  const linesOf = async ask => {
    const before = server.output().length
    await ask()
    const count =
      "select count(*)::int as n from pg_stat_activity where backend_type = 'client backend'"
    while ((await direct.query(count)).rows[0].n > 1) await delay(50)
    return server.output().slice(before).trimEnd().split('\n').filter(Boolean)
  }
  const sql = neon(ADDRESS)
  let answered = 0
  const https = await linesOf(async () => {
    const all = Array.from({ length: 400 }, () => sql`select pg_sleep(0.05)`)
    answered = (await Promise.all(all)).length
  })
  const said = []
  const fill = as => async () => {
    const pool = new Pool({ connectionString: addressOf(as), max: 120 })
    pool.on('error', () => {})
    const asked = Array.from({ length: 120 }, () => pool.query('select pg_sleep(0.2)'))
    for (const end of await Promise.allSettled(asked))
      if (end.status === 'rejected') said.push(end.reason.code)
    await pool.end()
  }
  const socket = await linesOf(fill({}))
  // Postgres keeps its last connections for an administrator, and tells anybody else so only after the password.
  const reserved = await linesOf(fill({ as: 'old', secret: 'old-password' }))
  return { answered, https, socket, reserved, refused: said.length, codes: [...new Set(said)] }
}

/** `drizzle-kit migrate` as an app runs it, and the migration of `drizzle-orm/neon-http`. */
async function migrations(direct) {
  const app = mkdtempSync(join(tmpdir(), 'app-'))
  const write = (folder, table) => {
    mkdirSync(join(app, folder, 'meta'), { recursive: true })
    const entry = {
      idx: 0,
      version: '7',
      when: 1700000000000,
      tag: '0000_first',
      breakpoints: true,
    }
    writeFileSync(
      join(app, folder, 'meta/_journal.json'),
      JSON.stringify({ version: '7', dialect: 'postgresql', entries: [entry] }),
    )
    const statements = [
      `create table ${table} (id serial primary key, at timestamptz default now())`,
      `insert into ${table} default values`,
    ]
    writeFileSync(
      join(app, folder, '0000_first.sql'),
      statements.join(';\n--> statement-breakpoint\n'),
    )
  }
  write('by-kit', 'by_kit')
  write('by-http', 'by_http')
  const config = {
    dialect: 'postgresql',
    out: './by-kit',
    dbCredentials: { url: ADDRESS },
    migrations: { table: 'kit' },
  }
  writeFileSync(join(app, 'drizzle.config.json'), JSON.stringify(config))
  const kit = '/opt/client/node_modules/drizzle-kit/bin.cjs'
  const { stdout } = await promisify(execFile)(
    process.execPath,
    [kit, 'migrate', '--config=drizzle.config.json'],
    { cwd: app },
  )
  await migrateHttp(drizzleHttp({ client: VERSIONS['1.2'].neon(ADDRESS) }), {
    migrationsFolder: join(app, 'by-http'),
  })
  const count = async table =>
    (await direct.query(`select count(*)::int as n from ${table}`)).rows[0].n
  return {
    driver: /Using '([^']+)' driver/.exec(stdout)?.[1],
    byKit: await count('by_kit'),
    byHttp: await count('by_http'),
  }
}

async function prisma(direct) {
  await direct.query('truncate kept')
  const adapter = await new PrismaNeon({ connectionString: ADDRESS }).connect()
  const query = (sql, args = [], argTypes = []) => ({ sql, args, argTypes })
  const { rows } = await adapter.queryRaw(query('select n from kinds where n < 3 order by n'))
  const transaction = await adapter.startTransaction()
  await transaction.executeRaw(query("insert into kept values ('by prisma')"))
  await transaction.executeRaw(query('ROLLBACK'))
  await transaction.rollback()
  await adapter.dispose()
  return { rows, kept: (await direct.query('select * from kept')).rows }
}

const result = {}
try {
  const direct = new pg.Client({ ...settings.database, host: '127.0.0.1' })
  await direct.connect()
  for (const text of [KINDS, ROWS, 'create table kept (word text)', 'create database other'])
    await direct.query(text)
  await direct.query('create table later (n int unique deferrable initially deferred)')
  await direct.query("set password_encryption = 'md5'")
  await direct.query("create role old login password 'old-password'")

  const server = await startServer()
  result.answers = {}
  for (const [name, driver] of Object.entries(VERSIONS))
    result.answers[name] = await askAll(driver, direct)
  result.load = await underLoad(direct, server)
  result.migrations = await migrations(direct)
  result.prisma = await prisma(direct)
  result.schemas = (
    await direct.query("select count(*)::int as n from pg_namespace where nspname = 'neon_auth'")
  ).rows[0].n
  const status = async (path, host, method = 'POST') =>
    (await fetch(`https://${host}${path}`, { method })).status
  result.notServed = [
    await status('/sql', SQL_HOST, 'GET'),
    await status('/v1/sql', SQL_HOST),
    await status('/sql', DATABASE_HOST),
    await status('/neondb/auth/get-session', SQL_HOST, 'GET'),
  ]
  const elsewhere = new WebSocket(`wss://${SQL_HOST}/v2`)
  result.otherSocket = await new Promise(resolve => {
    elsewhere.onopen = () => resolve('open')
    elsewhere.onerror = () => resolve('refused')
  })

  // The lab stops in the middle of a transaction over each way.
  await direct.query('truncate kept')
  const { neon, Client } = VERSIONS['1.2']
  const open = new Client(ADDRESS)
  open.on('error', () => {})
  await open.connect()
  await open.query('begin')
  await open.query("insert into kept values ('open')")
  const sql = neon(ADDRESS)
  const running = sql
    .transaction([sql`insert into kept values ('running')`, sql`select pg_sleep(1)`])
    .catch(() => 'cut')
  const others = async () =>
    (
      await direct.query(
        "select state, query from pg_stat_activity where backend_type = 'client backend' and pid <> pg_backend_pid()",
      )
    ).rows
  while (!(await others()).some(({ query }) => query.includes('pg_sleep'))) await delay(20)
  const closed = once(server.child, 'close')
  server.child.kill('SIGTERM')
  const [code, signal] = await closed
  for (let n = 0; n < 100 && (await others()).length > 0; n++) await delay(50)
  result.stopped = {
    ...{ code, signal, running: await running, left: await others() },
    kept: (await direct.query('select * from kept')).rows,
  }
  await direct.end()

  const text = server.output()
  result.log = [
    ...new Set(
      text
        .trimEnd()
        .split('\n')
        .map(line => line.replace(/kovo-lab-\d+/, 'N')),
    ),
  ]
  const secrets = [
    password,
    encodeURIComponent(password),
    WRONG,
    'old-password',
    'a.token.here',
    'missing_table',
    'taken back',
    'ep-other',
  ]
  result.leaked = secrets.filter(secret => text.includes(secret)).length
} finally {
  for (const cleanUp of cleanUps) await cleanUp()
}
console.log(JSON.stringify(result))
