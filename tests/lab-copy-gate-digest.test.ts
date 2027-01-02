/**
 * The one hash over all rows of a lab's database (`serverDigest`), without an engine: what it tells apart, how it reads the
 * output of a client that comes in any pieces, and what it refuses. The same on real servers:
 * `lab-copy-gate-digest-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { ok } from '../src/server/core/fx/result.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { serverDigest, serverRows } from '../src/server/runtime/lab-copy-gate/databases.ts'
import { Engine } from '../src/server/runtime/lab-copy-gate/engine.ts'
import { fromTest } from './helpers/disposable.ts'
import { assertFault, done } from './helpers/lab-copy-ends.ts'
import { collected, databasesIn } from './helpers/lab-copy-lines.ts'

const never = new AbortController().signal
const root = { engine: 'mysql', user: 'root', database: 'app', password: '' } as const

type Row = readonly (string | null)[]
type Tables = Readonly<Record<string, readonly Row[]>>

const lineOf = (row: Row): string => `${JSON.stringify(row)}\n`
/** One column of the catalog, by the cells `DbCatalogReads.columns` names. */
const columnOf = (table: string, column: string): string =>
  lineOf([
    ...[table, null, table, '0', '0', column, 'text', 'text', null, 'nullable', 'text', null],
    ...['0', '0'],
  ])

/** Whether `sql` reads the rows of tables, not a catalog. */
const readsRows = (sql: string): boolean => sql.includes('UNION ALL') || sql.includes('1 = 1')

/** A MySQL that lists its columns in the order given and prints what `rows` answers to a read of its tables. */
class Printing extends Engine {
  readonly columns: readonly string[]
  readonly rows: string
  readonly asked: string[] = []
  /** Whether a client was told to keep the whole answer in the container of the database. */
  keptByClient = false

  constructor(columns: readonly string[], rows: string) {
    super('/none')
    this.columns = columns
    this.rows = rows
  }

  override async run(
    _container: string,
    { cmd }: { readonly cmd: readonly string[] },
    take: (piece: Buffer) => void,
  ) {
    const sql = cmd.at(-1) ?? ''
    if (sql.includes('information_schema.COLUMNS AS c')) take(Buffer.from(this.columns.join('')))
    else if (readsRows(sql)) {
      this.asked.push(sql)
      this.keptByClient ||= !cmd.includes('--quick')
      take(Buffer.from(this.rows))
    }
    return ok({ exitCode: 0, stderr: '' })
  }
}

/** The hash of two tables, `account` and `note`, each with the columns `a` and `b`. */
async function digestOf(tables: Tables): Promise<string> {
  const names = ['account', 'note']
  const columns = names.flatMap(name => ['a', 'b'].map(column => columnOf(name, column)))
  const rows = names.flatMap((name, at) =>
    (tables[name] ?? []).map(row => lineOf([String(at), ...row])),
  )
  return done(await serverDigest(new Printing(columns, rows.join('')), 'db', root, never))
}

test('the same rows give one hash in any order, and any other rows give another', async () => {
  const [ann, bob, cid]: Row[] = [
    ['ann', '1'],
    ['bob', '2'],
    ['cid', null],
  ]
  assert.ok(ann && bob && cid)
  const held = await digestOf({ account: [ann, bob, cid], note: [['x', 'y']] })
  assert.equal(await digestOf({ note: [['x', 'y']], account: [cid, ann, bob] }), held)
  const others: Readonly<Record<string, Tables>> = {
    'one changed value': { account: [ann, ['bob', '3'], cid], note: [['x', 'y']] },
    'one missing row': { account: [ann, cid], note: [['x', 'y']] },
    'one row twice': { account: [ann, bob, cid, bob], note: [['x', 'y']] },
    'one row three times': { account: [ann, bob, bob, cid, bob], note: [['x', 'y']] },
    'two values swapped between rows': {
      account: [['ann', '2'], ['bob', '1'], cid],
      note: [['x', 'y']],
    },
    'two values swapped in a row': { account: [['1', 'ann'], bob, cid], note: [['x', 'y']] },
    'an empty text in place of nothing': { account: [ann, bob, ['cid', '']], note: [['x', 'y']] },
    'a row in another table': { account: [ann, bob], note: [['x', 'y'], cid] },
    'two tables swapped': { account: [['x', 'y']], note: [ann, bob, cid] },
    'no row at all': {},
  }
  const seen = new Set([held])
  for (const [what, tables] of Object.entries(others)) {
    const other = await digestOf(tables)
    assert.ok(!seen.has(other), what)
    seen.add(other)
  }
  // The same number of rows, and each pair would cancel itself out in an exclusive-or.
  const [twoAnn, twoBob] = [{ account: [ann, ann] }, { account: [bob, bob] }]
  assert.notEqual(await digestOf(twoAnn), await digestOf(twoBob))
})

test('the order a server lists its tables and columns in changes neither the read nor the hash', async () => {
  const columns = ['a', 'b'].flatMap(column => [
    columnOf('note', column),
    columnOf('account', column),
  ])
  const one = new Printing(columns, '["0","1","2"]\n')
  const two = new Printing(columns.toReversed(), '["0","1","2"]\n')
  assert.equal(
    done(await serverDigest(one, 'db', root, never)),
    done(await serverDigest(two, 'db', root, never)),
  )
  assert.equal(one.asked.length, 1)
  assert.deepEqual(one.asked, two.asked)
  assert.ok(!one.keptByClient)
})

test('an output that is not exactly rows is refused, whatever its client ended with', async () => {
  const columns = [columnOf('account', 'a')]
  const refused = (rows: string) =>
    assert.rejects(serverDigest(new Printing(columns, rows), 'db', root, never), /protocol error/)
  await refused('["0","1"]\n["0","2"]')
  await refused('["0","1"]\nNULL\n') // how MySQL prints a row it could not make
  await refused('["0","1"\n')
  await refused('ERROR: "1","2"]\n')
  await refused('["0"]\n')
  await refused('\n')
})

test('a table of more rows than a call takes arguments is counted, and read whole', async () => {
  const count = 200_000
  const rows = Array.from({ length: count }, (_, at) => lineOf(['0', String(at)])).join('')
  const server = new Printing([columnOf('account', 'a')], rows)
  assert.match(done(await serverDigest(server, 'db', root, never)), /^[0-9a-f]{64}$/)
  const { send, all } = collected()
  done(await serverRows(server, 'db', root, send, never))
  const [read] = databasesIn(all().toString().split('\n'))
  assert.equal(read?.tables[0]?.rows.length, count)
  assert.deepEqual(read?.tables[0]?.rows.at(-1), [String(count - 1)])
})

/** An engine whose one command prints what `print` writes, in the frames and pieces it writes them in. */
async function printing(
  t: TestContext,
  print: (response: ServerResponse) => unknown,
): Promise<Engine> {
  const dir = mkdtempSync(join(tmpdir(), 'copy-digest-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const socketPath = join(dir, 'engine.sock')
  await listenDisposable(
    fromTest(t),
    (request, response) => {
      if (request.url?.endsWith('/start')) return void print(response)
      response.end(request.method === 'GET' ? '{"ExitCode":0}' : '{"Id":"one"}')
    },
    { socketPath },
  )
  return new Engine(socketPath)
}

/** One frame of an exec's stream: 1 is its output, 2 its errors. */
function frame(stream: 1 | 2, text: string | Buffer): Buffer {
  const body = Buffer.from(text)
  const head = Buffer.alloc(8)
  head[0] = stream
  head.writeUInt32BE(body.length, 4)
  return Buffer.concat([head, body])
}

test('an output cut into pieces anywhere is read as it was printed', async t => {
  const said = [frame(1, '["é'), frame(2, 'a warning'), frame(1, ''), frame(1, '"]\n["ü"]\n')]
  const bytes = Buffer.concat(said)
  let size = 1
  const engine = await printing(t, async response => {
    for (let at = 0; at < bytes.length; at += size)
      if (!response.write(bytes.subarray(at, at + size))) await once(response, 'drain')
    response.end()
  })
  for (; size < 14; size += 1) {
    const out = done(await engine.exec('db', { cmd: ['x'], env: [] }, never))
    assert.deepEqual(out, { exitCode: 0, stdout: '["é"]\n["ü"]\n', stderr: 'a warning' })
  }
})

test('an output that ends inside a frame is refused', async t => {
  const whole = frame(1, '["1"]\n')
  let cut = 1
  const engine = await printing(t, response => response.end(whole.subarray(0, cut)))
  for (; cut < whole.length; cut += 1)
    assertFault(
      await engine.exec('db', { cmd: ['x'], env: [] }, never),
      'unanswered',
      /cut the output/,
    )
})

test('a row is handed on while its client still prints the next ones', async t => {
  const taken = Promise.withResolvers<void>()
  const engine = await printing(t, async response => {
    response.write(frame(1, '["1"]\n'))
    await taken.promise
    response.end(frame(1, '["2"]\n'))
  })
  let said = ''
  const take = (piece: Buffer): void => {
    said += piece.toString()
    taken.resolve()
  }
  assert.equal(done(await engine.run('db', { cmd: ['x'], env: [] }, take, never)).exitCode, 0)
  assert.equal(said, '["1"]\n["2"]\n')
})
