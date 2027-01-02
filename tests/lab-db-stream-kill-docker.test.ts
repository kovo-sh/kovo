/**
 * M3-H9, live: the row stream carries no count row, so a statement cut mid-stream must be told apart by its transport
 * alone. A real `mysql:8.0`, `mariadb:11.4` and `postgres:16-alpine` server streams rows and is then made to end the
 * running statement, or its whole connection: through the production session (`--unbuffered`, statements on stdin) and
 * through the one-shot client, the read rejects and no row of it is ever answered as if whole. The clean twin, the same
 * statement left alone, answers every row, and the session serves the next read.
 *
 * Opt-in (CI docker-smoke): runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing engine or image fails it;
 * unset, every case is a named skip and no engine is probed, so a merge gate never starts a container. Containers run
 * hardened (non-root, no capabilities, `--network none`) and are reaped by label (`helpers/container-engines.ts`).
 */
import assert from 'node:assert/strict'
import { type TestContext, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { DRIVERS } from '../src/server/runtime/lab/db-engine/driver.ts'
import { decodeStreamRows } from '../src/server/runtime/lab/db-engine/stream.ts'
import {
  createLabDbExecutor,
  drainReadSessions,
  sqlRunner,
} from '../src/server/runtime/lab/db-plant-read-session.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { DB_IMAGES, engineRun, probeEngines } from './helpers/container-engines.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const docker = REQUIRE_DOCKER ? probeEngines()[0]! : null
const OPT_IN_SKIP = 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'

const ROWS = 4000
/** Rows sent before the statement stalls: several megabytes, far past every client and socket buffer. */
const STALL_AT = 3000
const MARK = 'kovo_stall'

interface Flavor {
  readonly engine: 'postgres' | 'mysql' | 'mariadb'
  readonly user: string
  readonly password: string
  readonly database: string
  /** The rows `1 .. ROWS` as `r(n)`. */
  readonly source: string
  /** A cell sleeping `seconds` at row `STALL_AT`. */
  readonly stall: (seconds: number) => string
  readonly running: string
  readonly end: Readonly<Record<'statement' | 'connection', (id: string) => string>>
}

const DIGITS = `(${Array.from({ length: 10 }, (_, i) => `SELECT ${i}${i === 0 ? ' AS d' : ''}`).join(' UNION ALL ')})`
const mysqlFamily = (engine: 'mysql' | 'mariadb'): Flavor => ({
  engine,
  user: 'root',
  password: 'root_pw',
  database: 'information_schema',
  source:
    `(SELECT 1 + a.d + 10 * b.d + 100 * c.d + 1000 * e.d AS n FROM ${DIGITS} a, ${DIGITS} b, ${DIGITS} c, ` +
    `(SELECT 0 AS d UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3) e) r`,
  stall: seconds => `CASE WHEN r.n = ${STALL_AT} THEN SLEEP(${seconds}) ELSE 0 END`,
  running: `SELECT ID FROM information_schema.PROCESSLIST WHERE INFO LIKE '%${MARK}%' AND ID <> CONNECTION_ID()`,
  end: { statement: id => `KILL QUERY ${id}`, connection: id => `KILL ${id}` },
})

const FLAVORS: readonly Flavor[] = [
  mysqlFamily('mysql'),
  mysqlFamily('mariadb'),
  {
    engine: 'postgres',
    user: 'postgres',
    password: 'su_pw',
    database: 'postgres',
    source: `generate_series(1, ${ROWS}) AS r(n)`,
    stall: seconds => `CASE WHEN r.n = ${STALL_AT} THEN pg_sleep(${seconds})::text ELSE '0' END`,
    running:
      `SELECT pid FROM pg_stat_activity WHERE state = 'active' AND query LIKE '%${MARK}%' ` +
      'AND pid <> pg_backend_pid()',
    end: {
      statement: id => `SELECT pg_cancel_backend(${id})`,
      connection: id => `SELECT pg_terminate_backend(${id})`,
    },
  },
]

async function killedMidStream(t: TestContext, flavor: Flavor): Promise<void> {
  const image = DB_IMAGES.find(db => db.image.startsWith(`${flavor.engine}:`))!
  assert.ok(docker !== null, 'reached only under KOVO_REQUIRE_DOCKER_TESTS=1')
  const run = engineRun(t, docker)
  const conn: DbConnection = {
    engine: flavor.engine,
    container: await run.startDb(image, flavor.engine),
    user: flavor.user,
    database: flavor.database,
    auth: { kind: 'password_env', password: flavor.password },
  }
  const lifetime = new AbortController()
  const live = createLabDbExecutor(process.env, lifetime.signal)
  const session = sqlRunner(conn, live)
  const oneShot = sqlRunner(conn, {
    run: live.run,
    listSqliteFiles: live.listSqliteFiles,
    readSession: HERMETIC_READS,
  })
  const statement = (seconds: number): string =>
    DRIVERS[flavor.engine].sql.streamRows(
      ['r.n', `CONCAT('${MARK}', REPEAT('x', 2000))`, flavor.stall(seconds)],
      flavor.source,
    )
  try {
    for (const [transport, read] of [
      ['session', session],
      ['one-shot', oneShot],
    ] as const)
      for (const what of ['statement', 'connection'] as const) {
        const cut = read(statement(60), 'read', t.signal).then(
          out => assert.fail(`${transport}: a killed ${what} answered ${out.length} bytes`),
          (err: unknown) => String(err),
        )
        let id = ''
        while (id === '') {
          t.signal.throwIfAborted()
          await delay(100)
          id = (await oneShot(flavor.running, 'read', t.signal)).trim()
        }
        // Past the first rows: the server is asleep inside row STALL_AT.
        await delay(1_000)
        await oneShot(flavor.end[what](id), 'write', t.signal)
        assert.match(
          await cut,
          /interrupted|Lost connection|cancel|terminat/i,
          `${transport} ${what}`,
        )

        const whole = await read(statement(0), 'read', t.signal)
        assert.equal(decodeStreamRows(whole, 3, 'whole').length, ROWS, `${transport} clean twin`)
      }
  } finally {
    await drainReadSessions(live, 'all')
    lifetime.abort(new Error('test over'))
  }
}

for (const flavor of FLAVORS) {
  test(
    `${flavor.engine}: a statement or connection killed mid-stream rejects, never a short answer`,
    { skip: REQUIRE_DOCKER ? false : OPT_IN_SKIP, timeout: 180_000 },
    t => killedMidStream(t, flavor),
  )
}
