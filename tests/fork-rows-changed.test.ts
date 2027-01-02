/**
 * What moved in a fork between two whole reads (`prove-fork-rows.ts`): of any two states it says what comparing all of their rows
 * in memory says, byte for byte, and it keeps none of the rows that stayed. Without an engine; the rows of a copy come through the
 * server's own file (`lab-copy-spool.ts`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import type { DbRowObservation, DbRowValueClass } from '../src/server/host-db-snapshot-log.ts'
import type { DbScopeRowsOfPlant } from '../src/server/runtime/lab/db-row-snapshot.ts'
import { bindLabCopySnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { LabCopySpool } from '../src/server/runtime/lab/lab-copy-spool.ts'
import { ForkRowsIndex, rowChangeOf } from '../src/server/verify/coding-prove/prove-fork-rows.ts'
import { linesOf, readingOf, sqliteLines } from './helpers/lab-copy-lines.ts'

const never = new AbortController().signal
const FORK = { kind: 'fork', forkId: 'kovo-copy-a' } as const
const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
type Rows = readonly (readonly DbRowObservation[])[]

const TABLES: Readonly<Record<string, readonly (readonly [string, DbRowValueClass])[]>> = {
  log: [
    ['at', 'temporal'],
    ['note', 'text'],
  ],
  wallet: [
    ['code', 'text'],
    ['id', 'text'],
    ['seen', 'temporal'],
  ],
}
const UNIQUE = new Map([['wallet', ['code']]])
const isKeyed = (table: string): boolean => table === 'wallet'

const rowOf = (
  table: string,
  values: readonly (string | null)[],
  pk: string,
): DbRowObservation => ({
  ...{ table, pk, presence: 'present', owner: { kind: 'owner_identity_unresolved' } },
  cells: (TABLES[table] ?? []).map(([column, valueClass], at) => {
    const value = values[at] ?? null
    return {
      ...{ column, valueClass },
      value: value === null ? { kind: 'null' } : { kind: 'text', spelling: value },
    }
  }),
})

const plantsOf = (databases: Rows): DbScopeRowsOfPlant[] =>
  databases.map((rows, plantIndex) => ({
    ...{ plantIndex, rows: () => rows, isKeyed, hasUnread: false, uniqueColumns: UNIQUE },
  }))

/** The comparison as it was when both reads were held whole: every row under a key, and the keys one by one. */
function comparedWhole(before: Rows, after: Rows) {
  const keyed = (databases: Rows) => {
    const out = new Map<string, readonly [number, DbRowObservation]>()
    for (const [database, rows] of databases.entries()) {
      const own = rows
        .filter(r => isKeyed(r.table))
        .sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
      const seen = new Map<string, number>()
      const text = (r: DbRowObservation): string => JSON.stringify([r.table, r.cells])
      const others = rows
        .filter(r => !isKeyed(r.table))
        .sort((a, b) => byText(text(a), text(b)))
        .map(row => {
          const tuple = JSON.stringify(
            row.cells.map(c => {
              if (c.value.kind === 'null') return [c.column, null]
              return [c.column, c.valueClass === 'temporal' ? 'instant' : c.value.spelling]
            }),
          )
          const group = JSON.stringify([row.table, tuple])
          const occurrence = seen.get(group) ?? 0
          seen.set(group, occurrence + 1)
          return { ...row, pk: `\u0000keyless:${occurrence}:${tuple}` }
        })
      for (const row of [...own, ...others])
        out.set(JSON.stringify([database, row.table, row.pk]), [database, row])
    }
    return out
  }
  const [pre, post] = [keyed(before), keyed(after)]
  const folded = (v: string): string => v.toLowerCase().replaceAll('-', '')
  const held = [...pre.values()].flatMap(([, r]) =>
    r.cells.flatMap(c => (c.value.kind === 'text' ? [folded(c.value.spelling)] : [])),
  )
  const heldBefore = (v: string): boolean => held.some(h => h.includes(folded(v)))
  return [...new Set([...pre.keys(), ...post.keys()])].flatMap(key => {
    const [was, now] = [pre.get(key), post.get(key)]
    const [b, a] = [was?.[1].cells ?? null, now?.[1].cells ?? null]
    if (JSON.stringify(b) === JSON.stringify(a)) return []
    const [database, { table, pk }] = now ?? was ?? assert.fail()
    const newUniqueColumns = (b === null ? (a ?? []) : []).flatMap(c =>
      (UNIQUE.get(table) ?? []).includes(c.column) &&
      c.value.kind === 'text' &&
      !heldBefore(c.value.spelling)
        ? [c.column]
        : [],
    )
    return [
      { database, table, pk, before: b, after: a, keyHeldBefore: heldBefore(pk), newUniqueColumns },
    ]
  })
}

/** Draws the same states at every run. */
function drawing(seed: number): (below: number) => number {
  let state = seed
  return below => {
    state = (state * 1_103_515_245 + 12_345) % 2_147_483_648
    return Math.floor((state / 2_147_483_648) * below)
  }
}

test('of any two states it says what a comparison of all their rows in memory says', async () => {
  const draw = drawing(7)
  const wallet = (id: number): DbRowObservation =>
    rowOf('wallet', [draw(4) === 0 ? null : `C-${draw(6)}`, `w-${id}`, `${draw(3)}`], `w-${id}`)
  const log = (): DbRowObservation =>
    rowOf('log', [draw(5) === 0 ? null : `t${draw(4)}`, `n${draw(2)}`], 'unused')
  const moved = (rows: readonly DbRowObservation[]): DbRowObservation[] => {
    const kept = rows.filter(() => draw(6) > 0)
    const changed = kept.map(row =>
      draw(5) > 0 ? row : isKeyed(row.table) ? wallet(Number(row.pk.slice(2))) : log(),
    )
    const added = Array.from({ length: draw(3) }, (_, at) => wallet(100 + at))
    return [...changed, ...added, ...Array.from({ length: draw(3) }, log)].sort(() => draw(3) - 1)
  }
  let changes = 0
  for (let round = 0; round < 400; round += 1) {
    const before = [0, 1].map(() => [
      ...Array.from({ length: draw(6) }, (_, at) => wallet(at)),
      ...Array.from({ length: draw(8) }, log),
    ])
    const after = draw(8) === 0 ? before : before.map(moved)
    const [pre, post] = [
      { kind: 'read', index: await ForkRowsIndex.of(plantsOf(before)) } as const,
      { kind: 'read', index: await ForkRowsIndex.of(plantsOf(after)) } as const,
    ]
    const rows = comparedWhole(before, after)
    const said = await rowChangeOf(FORK, pre, post)
    assert.equal(
      JSON.stringify(said),
      JSON.stringify({ ...{ kind: 'observed', forkId: FORK.forkId }, rows }),
    )
    changes += rows.length
  }
  assert.ok(changes > 1_000)
})

test('two rows under one key are no whole read', async () => {
  const twice = [[rowOf('wallet', ['a', 'w-1'], 'w-1'), rowOf('wallet', ['b', 'w-1'], 'w-1')]]
  await assert.rejects(ForkRowsIndex.of(plantsOf(twice)), /one primary key/)
})

test('the rows of a copy are in a file without a name until the copy goes, and its answer may be cut anywhere', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'fork-rows-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const catalog = { columns: [], primaryKeys: [], foreignKeys: [], uniqueKeys: [] }
  const rows = [
    ['1', 'é\n"]'],
    ['2', null],
  ]
  const lines = linesOf([
    {
      ...{ engine: 'postgres', name: 'shop', catalog, unreadable: [] },
      tables: [
        { name: 'a', columns: ['id', 'body'], rows },
        { name: 'b', columns: ['id'], rows: [['3']] },
      ],
    },
  ])
  const ANSWER = '{"kind":"rows","everyDatabase":true}'
  for (let size = 1; size < 40; size += 1) {
    const spool = await LabCopySpool.in(dir)
    const sent = Buffer.concat([lines, Buffer.from(ANSWER)])
    for (let at = 0; at < sent.length; at += size)
      assert.deepEqual(await spool.take(sent.subarray(at, at + size)), ok(undefined))
    assert.equal(spool.end(), ANSWER)
    assert.deepEqual(readdirSync(dir), [])
    const read: unknown[] = []
    for (const table of spool.databases[0]?.tables ?? [])
      for await (const some of table.rows(never)) read.push(...some)
    assert.deepEqual(read, [...rows, ['3']])
    await spool.close()
  }
  const closed = await readingOf(lines, dir)
  await closed.close()
  const ofClosed = closed.databases[0]?.tables[0]?.rows(never)
  await assert.rejects(async () => {
    for await (const _ of ofClosed ?? []) assert.fail('read a closed file')
  })
  for (const [bad, why] of [
    ['["0","1","2"]\n', /cannot read/],
    ['{"kind":"rows_of","tables":[],"cells":1}\n', /cannot read/],
    ['{"kind":"gone"}\n', /cannot read/],
    ['ann@example.com\n', /cannot read/],
  ] as const) {
    const spool = await LabCopySpool.in(dir)
    const taken = await spool.take(Buffer.from(bad))
    assert.ok(!taken.ok && taken.error.kind === 'unreadable')
    assert.match(taken.error.reason, why)
    await spool.close()
  }
})

test('every row at once is refused when they do not fit in the memory that is left, and a question for one is answered', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'fork-rows-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'app.db')
  const db = new DatabaseSync(file)
  db.exec(
    "CREATE TABLE note (id TEXT PRIMARY KEY, body TEXT); INSERT INTO note VALUES ('n-1', 'one')",
  )
  db.close()
  const lines = await sqliteLines(file, '/data/app.db')
  const portOf = (count: number) =>
    bindLabCopySnapshotPort(async () => {
      const read = await readingOf(lines, dir)
      t.after(() => read.close())
      const tables = read.databases[0]?.tables ?? []
      for (const table of tables) Object.defineProperty(table, 'count', { value: count })
      return read
    })
  const [small, large] = [portOf(1), portOf(1e9)]
  assert.ok(small.kind === 'bound' && large.kind === 'bound')
  assert.equal((await small.scanGrantRows(0, never)).kind, 'complete')
  for (const out of [await large.scanGrantRows(0, never), await large.captureScope(never)])
    assert.match(JSON.stringify(out), /"refused".*do not fit in the memory of the server/)
  const one = await large.locateAddressedRows(['n-1'], never)
  assert.ok(one.kind === 'complete' && one.rows.length === 1)
  assert.equal((await large.streamScope(never)).kind, 'complete')
})
