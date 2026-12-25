/**
 * Lab DB plant dialect pins. Rung 1, hermetic, `$0`, < 5s.
 *
 *   - SQLite: an ORM declared type naming both a date/time and a TEXT-affinity word (`timestamp_with_timezone_text`,
 *     `datetime_text`, `date_text`) classifies `temporal`, never `text` (a text marker planted there broke the app's
 *     own timestamp parser on login); `json_text` stays `json`; plain `TEXT` / `VARCHAR(n)` stay `text`.
 *   - Postgres: every comparison carries `COLLATE "C"` on the column side, so a `citext` / ICU (nondeterministic)
 *     column collation can neither widen `=` past binary equality nor make `strpos` / `split_part` refuse the query.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { DRIVERS } from '../src/server/runtime/lab/db-engine/driver.ts'
import { decodeStreamQuery } from '../src/server/runtime/lab/db-engine/stream.ts'
import { dialectOf } from '../src/server/runtime/lab/db-plant-dialects.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'

const MARKER = 'kovo_tc_7c1e9a4b2d6f8e0a3c5b7d9f1e2a4c6b'
const HEX = Buffer.from(MARKER).toString('hex')
const PG_MARKER = `convert_from(decode('${HEX}', 'hex'), 'UTF8')`

describe('sqlite declared-type value class', () => {
  test('temporal and JSON names win over TEXT affinity; plain text types stay text', () => {
    const db = new DatabaseSync(':memory:')
    db.exec(
      'CREATE TABLE sessions (id INTEGER PRIMARY KEY, expiry_time timestamp_with_timezone_text NOT NULL, ' +
        'seen datetime_text, born date_text, at TIME, body TEXT, title VARCHAR(80), doc JSON, ' +
        'meta json_text, flag BOOLEAN)',
    )
    const { reads } = DRIVERS.sqlite.catalog
    assert.ok(reads.kind === 'by_release')
    const { columns } = reads.readsOf('3.54.0')
    const rows = decodeStreamQuery(columns, printedRows(db, columns.sql), 'columns')
    db.close()
    assert.deepEqual(Object.fromEntries(rows.map(r => [r.c, r.cls])), {
      id: 'signed_int',
      expiry_time: 'temporal',
      seen: 'temporal',
      born: 'temporal',
      at: 'temporal',
      body: 'text',
      title: 'text',
      doc: 'json',
      meta: 'json',
      flag: 'boolean',
    })
  })
})

describe('postgres comparisons pin the column side to COLLATE "C"', () => {
  const pg = dialectOf('postgres')
  // A `text` and a `jsonb` column render identically: the cast to text, then the explicit binary collation.
  for (const col of ['"body"', '"data"'])
    test(`${col}: equals and contains`, () => {
      const binary = `CAST(${col} AS text) COLLATE "C"`
      assert.equal(pg.equals(col, MARKER), `${binary} = ${PG_MARKER}`)
      assert.equal(pg.contains(col, MARKER), `strpos(${binary}, ${PG_MARKER}) > 0`)
      for (const sql of [pg.equals(col, MARKER), pg.contains(col, MARKER)])
        assert.ok(!sql.includes(MARKER) && !/ LIKE /i.test(sql), sql)
    })
})
