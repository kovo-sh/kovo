/**
 * The one hash over all rows of a database (`serverDigest`) on real servers: Postgres, MySQL and MariaDB, with values that a
 * client could print in more than one line, cut or leave out. Without a server: `lab-copy-gate-digest.test.ts`.
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails.
 *
 * @landing-docker-images node:24-bookworm-slim postgres:16-alpine mysql:8.4.2 mariadb:11.4
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { serverDigest } from '../src/server/runtime/lab-copy-gate/databases.ts'
import type { ServerEngine, ServerLogin } from '../src/server/runtime/lab-copy-gate/databases.ts'
import { Engine } from '../src/server/runtime/lab-copy-gate/engine.ts'
import { done } from './helpers/lab-copy-ends.ts'
import { Rig, SOCKET, docker, skip } from './helpers/lab-copy-gate-rig.ts'

interface Server {
  readonly image: string
  readonly args: readonly string[]
  readonly user: string
  /** The client's command, up to the statement. */
  readonly client: readonly string[]
  /** Makes `odd (id, body, doc, raw, rate)`, without a key: its rows lie in the order they came in. */
  readonly table: string
  /** The bytes of these hex digits as a text, and as raw bytes. */
  readonly text: (hex: string) => string
  readonly raw: (hex: string) => string
}

const hexOf = (text: string): string => Buffer.from(text).toString('hex')

const MYSQL_ARGS = ['--env', 'MYSQL_ALLOW_EMPTY_PASSWORD=yes', '--env', 'MYSQL_DATABASE=app']
const mysqlFamily = (image: string, client: string): Server => ({
  ...{ image, args: MYSQL_ARGS, user: 'root' },
  client: [client, '--user=root', '--host=127.0.0.1', '--database=app', '--execute'],
  table: 'CREATE TABLE odd (id int, body longtext, doc json, raw longblob, rate float)',
  text: hex => `CONVERT(X'${hex}' USING utf8mb4)`,
  raw: hex => `X'${hex}'`,
})

const SERVERS: Readonly<Record<ServerEngine, Server>> = {
  postgres: {
    ...{ image: 'postgres:16-alpine', args: ['--env', 'POSTGRES_HOST_AUTH_METHOD=trust'] },
    user: 'postgres',
    client: ['psql', '--username=postgres', '--host=127.0.0.1', '--quiet', '--command'],
    table: 'CREATE TABLE odd (id int, body text, doc json, raw bytea, rate real)',
    text: hex => `convert_from(decode('${hex}', 'hex'), 'UTF8')`,
    raw: hex => `decode('${hex}', 'hex')`,
  },
  mysql: mysqlFamily('mysql:8.4.2', 'mysql'),
  mariadb: mysqlFamily('mariadb:11.4', 'mariadb'),
}

const LONG = 6 * 2 ** 20

describe('the hash over all rows of a real database', { skip }, () => {
  const engine = new Engine(SOCKET)
  const never = new AbortController().signal
  let rig: Rig
  before(async () => {
    rig = await Rig.open(Object.values(SERVERS).map(({ image }) => image))
  })
  after(() => rig?.close())

  for (const kind of ['postgres', 'mysql', 'mariadb'] as const) {
    const { image, args, user, client, table, text, raw } = SERVERS[kind]

    test(`${kind}: only another order of the rows leaves the hash as it is`, async t => {
      const db = await rig.container(kind, ['--network', rig.gate, ...args, image])
      const run = (sql: string): Promise<string> => docker('exec', db, ...client, sql)
      await rig.comes(kind, [db], () => {
        const up = run('SELECT 1')
        return up.then(
          () => true,
          () => false,
        )
      })
      const database = kind === 'postgres' ? 'postgres' : 'app'
      const login: ServerLogin = { engine: kind, user, database, password: null }
      const digest = async (signal = never): Promise<string> =>
        done(await serverDigest(engine, db, login, signal))

      // No text of Postgres holds a NUL.
      const nul = kind === 'postgres' ? '' : '\0'
      const lines = text(hexOf(`one\ntwo\r\n\\n "three"\t${nul}\u0001\u0002 é 😀  `))
      const doc = (n: number): string => `'{"b": [${n}, null], "a": "x\\\\ny"}'`
      const insert = (id: number, ...cells: readonly string[]): string =>
        `INSERT INTO odd VALUES (${[id, ...cells].join(', ')})`
      const rows = [
        insert(1, lines, doc(1), raw('00ff0a0d5c22'), '0.1'),
        insert(2, `repeat('long', ${LONG / 4})`, 'NULL', 'NULL', 'NULL'),
        insert(3, 'NULL', doc(2), raw('00'), '16777216'),
        insert(4, "''", 'NULL', raw(''), '1.5'),
        insert(4, "''", 'NULL', raw(''), '1.5'),
      ]
      const fill = (some: readonly string[]): Promise<string> =>
        run(['DELETE FROM odd', ...some].join('; '))
      await run(table)
      await fill(rows)
      const held = await digest()
      await fill(rows.toReversed())
      assert.equal(await digest(), held, 'the same rows in another order')

      const seen = new Set([held])
      const changes: Readonly<Record<string, readonly [sql: string, back: string]>> = {
        'a line break': [
          `UPDATE odd SET body = ${text(
            hexOf(`one\r\ntwo\r\n\\n "three"\t${nul}\u0001\u0002 é 😀  `),
          )} WHERE id = 1`,
          `UPDATE odd SET body = ${lines} WHERE id = 1`,
        ],
        'the end of a very long text': [
          `UPDATE odd SET body = concat(body, 'x') WHERE id = 2`,
          `UPDATE odd SET body = repeat('long', ${LONG / 4}) WHERE id = 2`,
        ],
        'a value inside JSON': [
          `UPDATE odd SET doc = ${doc(3)} WHERE id = 3`,
          `UPDATE odd SET doc = ${doc(2)} WHERE id = 3`,
        ],
        'one raw byte': [
          `UPDATE odd SET raw = ${raw('01')} WHERE id = 3`,
          `UPDATE odd SET raw = ${raw('00')} WHERE id = 3`,
        ],
        'the last digit of a float': [
          'UPDATE odd SET rate = 16777214 WHERE id = 3',
          'UPDATE odd SET rate = 16777216 WHERE id = 3',
        ],
        'nothing in place of an empty text': [
          "UPDATE odd SET body = NULL WHERE body = ''",
          "UPDATE odd SET body = '' WHERE id = 4",
        ],
        'a missing row': ['DELETE FROM odd WHERE id = 1', rows[0] ?? ''],
        'a row twice': [rows[2] ?? '', `DELETE FROM odd WHERE id = 3; ${rows[2] ?? ''}`],
        'both of two equal rows gone': ['DELETE FROM odd WHERE id = 4', rows.slice(3).join('; ')],
        'two values swapped': [
          'UPDATE odd SET rate = CASE id WHEN 1 THEN 16777216 ELSE 0.1 END WHERE id IN (1, 3)',
          'UPDATE odd SET rate = CASE id WHEN 1 THEN 0.1 ELSE 16777216 END WHERE id IN (1, 3)',
        ],
      }
      for (const [what, [change, back]] of Object.entries(changes)) {
        await run(change)
        const other = await digest()
        assert.ok(!seen.has(other), what)
        seen.add(other)
        await run(back)
        assert.equal(await digest(), held, `${what}, and back`)
      }

      // Enough rows that the client is still at it when nobody listens any more, and then when it is ended.
      const many =
        kind === 'postgres'
          ? "INSERT INTO odd SELECT i, repeat('row', 300) FROM generate_series(1, 400000) AS i"
          : "INSERT INTO odd (id, body) WITH RECURSIVE n AS (SELECT 1 AS i UNION ALL SELECT i + 1 FROM n WHERE i < 900) SELECT a.i, repeat('row', 300) FROM n AS a, n AS b WHERE b.i <= 450"
      await run(many)
      const reading = kind === 'postgres' ? 'COPY (%' : '%JSON_ARRAY(b.%'
      const sessions =
        kind === 'postgres'
          ? `SELECT 'at ' || pid FROM pg_stat_activity WHERE state = 'active' AND query LIKE '${reading}'`
          : `SELECT CONCAT('at ', ID) FROM information_schema.PROCESSLIST WHERE INFO LIKE '${reading}' AND ID <> CONNECTION_ID()`
      const reader = async (): Promise<string | null> =>
        /^\s*at (\d+)/m.exec((await run(sessions)).replaceAll('|', ''))?.[1] ?? null
      /** The reader of a count that is under way, which must not be over before. */
      const reads = async (count: Promise<string>): Promise<string> => {
        let over = false
        const end = (): void => void (over = true)
        count.then(end, end)
        for (;;) {
          const found = await reader()
          if (found !== null) return found
          assert.ok(!over, 'the rows were counted before anyone could look')
          await delay(20)
        }
      }
      const gone = new AbortController()
      const cut = digest(gone.signal)
      await reads(cut)
      gone.abort()
      await assert.rejects(cut, { name: 'AbortError' })
      // Nobody takes its output any more: a client that stayed would hold up the app's next change of the table.
      while ((await reader()) !== null) await delay(20)

      const ended = digest()
      const at = await reads(ended)
      await run(kind === 'postgres' ? `SELECT pg_terminate_backend(${at})` : `KILL ${at}`)
      await assert.rejects(ended, { name: 'ClientEnded' })
      t.diagnostic(`${kind}: ${seen.size} different contents told apart`)
    })
  }
})
