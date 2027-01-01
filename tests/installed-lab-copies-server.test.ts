/**
 * What the server does around the copies of an installed lab: which runs ask a gate at all, which addresses a dial takes,
 * which reads a copy is compared by, what the rows of a copy tell its readers, and what the report says when there is no
 * copy. The copies themselves: `installed-lab-copies.test.ts`.
 */
import assert from 'node:assert/strict'
import { copyFileSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
// @ts-expect-error untyped zero-dependency CLI module
import { labAlias, labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { buildCoverageGapReport } from '../src/server/app/export/coverage-gaps/coverage-gaps.ts'
import { forkLoginEgress } from '../src/server/boundary/auth/persona-auth.ts'
import { defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import {
  forkDialedWire,
  brokerForkDialOf,
} from '../src/server/boundary/transport/broker-fork-dial.ts'
import type { CapturedWireFrame } from '../src/server/core/ports/run-graph.ts'
import { createLoopbackTargetDial, installedLabOf } from '../src/server/core/ports/universe-dial.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { labForkDbSnapshots } from '../src/server/orchestration/run-fork-prewarm.ts'
import { recordRunForkLaunches } from '../src/server/orchestration/run-fork-launch-log.ts'
import { harmlessReadsOf } from '../src/server/runtime/lab/lab-copy-answers.ts'
import { labRunAttachScope } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { LAB_COPY_GATE_ENV } from '../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import {
  bindForkDbSnapshotPort,
  bindLabCopySnapshotPort,
} from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { holdEnv } from './helpers/env-hold.ts'
import { fakeLabCopyGate } from './helpers/fake-lab-copy-gate.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { readingOf, sqliteLines } from './helpers/lab-copy-lines.ts'
import { createSeamScanSharedHost } from './helpers/seam-scan-runtime.ts'

const never = new AbortController().signal
const COPY = 'ab'.repeat(16)
/** As the host mints one: sixteen random bytes behind its prefix. */
const CANARY = `kovo_tc_${'7f3a91c4'.repeat(4)}`
const LAB_ORIGIN = 'http://shop-0123abcd-web:3000'

function scratch(t: Pick<TestContext, 'after'>): string {
  const dir = mkdtempSync(join(tmpdir(), 'installed-lab-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function setGate(t: Pick<TestContext, 'after'>, gate: string | undefined): void {
  const held = holdEnv({ [LAB_COPY_GATE_ENV]: gate })
  t.after(() => held[Symbol.dispose]())
}

test('the name of a lab is read off the address kovo gives its app, however odd the folder and the service', () => {
  const folders = [
    '/home/u/shop',
    '/home/u/My Shop.App',
    '/srv/--',
    `/srv/${'long-name'.repeat(9)}`,
  ]
  for (const folder of folders)
    for (const service of ['web', 'api_v2', `${'very-long-service'.repeat(5)}`]) {
      const project = labProjectName(folder)
      assert.equal(installedLabOf(`http://${labAlias(project, service)}:3000`), project)
      assert.equal(installedLabOf(`http://${labAlias(project, service)}`), project)
      const secure = `web.${project.slice('kovo-lab-'.length)}.localhost`
      assert.equal(installedLabOf(`http://${secure}:3000`), project)
    }
  for (const none of [
    ...['http://web:3000', 'http://127.0.0.1:3000', 'https://shop-0123abcd-web:3000'],
    ...['http://shop-0123abcd-web.example.com', 'http://shop-0123abcd', 'http://0123abcd-web'],
    // Two readings: `shop-0123abcd` with service `89abcdef-web`, or `shop-0123abcd-89abcdef` with `web`.
    ...['http://shop-0123abcd-89abcdef-web:3000', 'not a url'],
    ...[
      'https://web.shop-0123abcd.localhost:3000',
      'http://web.shop.localhost',
      'http://web.0123abcd.localhost',
    ],
    ...['http://a.web.shop-0123abcd.localhost', 'http://shop-0123abcd.localhost'],
  ])
    assert.equal(installedLabOf(none), null, none)
})

test('only a server with a gate asks for copies, and only of a lab', t => {
  for (const gate of [undefined, '', ' ']) {
    const held = holdEnv({ [LAB_COPY_GATE_ENV]: gate })
    assert.deepEqual(labRunAttachScope(false, LAB_ORIGIN), { kind: 'no_lab' })
    held[Symbol.dispose]()
  }
  setGate(t, 'http://gate:7070')
  assert.deepEqual(labRunAttachScope(false, LAB_ORIGIN, ['/', '/items']), {
    ...{ kind: 'installed_lab', origin: LAB_ORIGIN, lab: 'kovo-lab-shop-0123abcd' },
    ...{ gate: 'http://gate:7070', reads: ['/', '/items'] },
  })
  assert.deepEqual(labRunAttachScope(true, LAB_ORIGIN), { kind: 'lab' })
  assert.deepEqual(labRunAttachScope(false, 'https://app.example.com'), { kind: 'no_lab' })
  const loopback = 'http://127.0.0.1:3000'
  assert.deepEqual(labRunAttachScope(false, loopback), { kind: 'attach_origin', origin: loopback })
})

test('a dial takes the address of a lab for a copy of the gate alone, and only on 127.0.0.1', () => {
  const good = {
    ...{ forkId: `kovo-copy-${COPY}`, loopbackOrigin: 'http://127.0.0.1:4001' },
    ...{ canonicalOrigin: LAB_ORIGIN, s0Epoch: null, templateId: null },
  }
  assert.deepEqual(createLoopbackTargetDial(good), {
    ...{ kind: 'fork_forwarder', forkId: good.forkId, canonicalOrigin: LAB_ORIGIN },
    ...{ forwarderOrigin: good.loopbackOrigin, scheme: 'http' },
    ...{ physicalHost: '127.0.0.1', physicalPort: 4001 },
  })
  for (const bad of [
    { forkId: 'kovo-fork-0123456789abcdef' },
    { forkId: 'kovo-copy-1' },
    { forkId: COPY },
    { canonicalOrigin: 'http://db:3000' },
    { canonicalOrigin: 'http://10.0.0.7:3000' },
    { canonicalOrigin: 'http://app.example.com' },
    { canonicalOrigin: LAB_ORIGIN.replace('http:', 'https:') },
    { loopbackOrigin: 'http://localhost:4001' },
    { loopbackOrigin: 'http://[::1]:4001' },
    { loopbackOrigin: 'http://127.0.0.1' },
    { loopbackOrigin: 'https://127.0.0.1:4001' },
    { loopbackOrigin: `http://kovo-copy-${COPY}-egress:20000` },
    { loopbackOrigin: LAB_ORIGIN },
  ])
    assert.equal(createLoopbackTargetDial({ ...good, ...bad }), null, JSON.stringify(bad))
})

test('a sign-in and a hop reach the copy under the name of the lab', async t => {
  const heard: string[] = []
  const app = await listenDisposable(t, (req, res) => {
    heard.push(`${req.headers.host} ${req.url}`)
    res.end('ok')
  })
  for (const canonicalOrigin of [
    ...[LAB_ORIGIN, 'http://shop-0123abcd-web'],
    'http://web.shop-0123abcd.localhost:3000',
  ]) {
    const forkDial = {
      ...{ forkId: `kovo-copy-${COPY}`, loopbackOrigin: `http://127.0.0.1:${app.port}` },
      ...{ canonicalOrigin, s0Epoch: null, templateId: null },
    }
    const login = forkLoginEgress(defaultEgressBoundary, forkDial)
    assert.equal((await login.fetch(`${canonicalOrigin}/login`)).status, 200)
    await assert.rejects(login.fetch('http://db:5432/'), /not served/)
    const { host } = new URL(canonicalOrigin)
    assert.deepEqual(heard.splice(0), [`${host} /login`])

    const dial = brokerForkDialOf({ origin: canonicalOrigin, forkDial })
    assert.ok(dial !== null)
    const url = new URL(`${canonicalOrigin}/items`)
    const wire = { protocol: 'h1', url, address: { address: '10.0.0.7', family: 4 }, options: {} }
    const dialed = forkDialedWire(wire as Parameters<typeof forkDialedWire>[0], dial)
    assert.equal(dialed?.url.href, `http://127.0.0.1:${app.port}/items`)
    assert.deepEqual(dialed?.address, { address: '127.0.0.1', family: 4 })
    assert.equal(new Headers(dialed?.options.headers).get('host'), host)
  }
})

test('a copy is compared by what the run already read without an account, and by the root when that is nothing', () => {
  const frame = {
    ...{ method: 'GET', persona: 'anon', origin: LAB_ORIGIN, pathAndQuery: '/items?page=2' },
    ...{ rawResponseBody: '[]', responseBodyTruncated: false, pathTruncated: false },
  } as CapturedWireFrame
  const left = [
    { method: 'POST', pathAndQuery: '/orders' },
    { persona: 'ann', pathAndQuery: '/me' },
    { origin: 'http://other:3000', pathAndQuery: '/other' },
    { responseBodyTruncated: true, pathAndQuery: '/stream' },
    { rawResponseBody: null, pathAndQuery: '/unread' },
  ].map(change => ({ ...frame, ...change }))
  assert.deepEqual(harmlessReadsOf([frame, ...left, frame], LAB_ORIGIN), ['/items?page=2'])
  assert.deepEqual(harmlessReadsOf(left, LAB_ORIGIN), ['/'])
})

test('a runner serves an installed lab without one command to its engine', async t => {
  const gate = await fakeLabCopyGate(t)
  const runner = new LabRunner({
    ...{ stateDir: scratch(t), env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' } },
    listSqliteFiles: noSqliteSearch,
    docker: argv => Promise.reject(new Error(`asked the engine to ${argv.join(' ')}`)),
  })
  const port = runner.forkPortFor('run-a', { kind: 'installed_lab', ...gate.at })
  const out = await port.fork(never, { kind: 'fresh_state' })
  assert.ok(out.kind === 'forked')
  assert.equal(await (await fetch(out.fork.origin)).text(), '{"shop":"as seeded"}')
  assert.equal(labForkDbSnapshots(out.fork).kind, 'bound')
  await runner.disposeAttachForks('run-a')
  assert.deepEqual(gate.held(), [])
})

test('the rows of a copy tell its readers what a client in its container would', async t => {
  const dir = scratch(t)
  const file = join(dir, 'app.db')
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE account (id INTEGER PRIMARY KEY, email TEXT UNIQUE, balance INTEGER, rate REAL, seal BLOB);
    CREATE TABLE orders (id TEXT PRIMARY KEY, account_id INTEGER REFERENCES account(id), memo TEXT);
    CREATE TABLE line (order_id TEXT REFERENCES orders(id), n INTEGER, note TEXT, PRIMARY KEY (order_id, n));
    CREATE TABLE log (body TEXT);
    INSERT INTO account VALUES (1, 'ann@shop.test', 100, 0.5, x'00ff'), (2, 'bob@shop.test', NULL, 1e21, NULL);
    INSERT INTO orders VALUES ('ord_1', 1, 'for ${CANARY}'), ('ord_2', 2, NULL);
    INSERT INTO line VALUES ('ord_1', 1, 'a note'), ('ord_1', 2, NULL);
    INSERT INTO log VALUES ('same'), ('same');
  `)
  db.close()
  // The gate reads another file of the same rows, as its reader container does.
  copyFileSync(file, join(dir, 'copy.db'))
  const read = await sqliteLines(join(dir, 'copy.db'), file)
  const rows = async (everyDatabase: boolean) => {
    const reading = await readingOf(read, dir, everyDatabase)
    // As the end of the copy does, for the rows that are read one by one.
    t.after(() => reading.close())
    return reading
  }
  const copy = bindLabCopySnapshotPort(() => rows(true))
  const client = bindForkDbSnapshotPort({
    exec: {
      run: async argv => runFakeSqlite3Cli(argv, dir, printedRows),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    conns: [{ engine: 'sqlite', container: 'app', file }],
    gaps: [],
  })
  assert.ok(copy.kind === 'bound' && client.kind === 'bound')

  const personas = {
    personas: [
      { handle: 'ann', tenant: 't1', role: 'member', identities: ['ann@shop.test'] },
      { handle: 'bob', tenant: 't2', role: 'member', identities: ['bob@shop.test'] },
    ],
  } as unknown as Parameters<typeof copy.capture>[1]
  const targets = [
    { table: 'orders', pk: 'ord_1', owner: null },
    { table: 'orders', pk: 'ord_gone', owner: null },
  ]
  const answers = (port: typeof copy) =>
    Promise.all([
      port.captureScope(never),
      port.capture(targets, personas, never),
      port.capturePlant(0, targets, personas, never),
      port.capture([{ table: 'nowhere', pk: '1', owner: null }], personas, never),
      port.locateAddressedRows(['ord_1', '1'], never),
      port.scanGrantRows(0, never),
      port.locate(
        [
          { owner: 'ann', plaintext: CANARY },
          { owner: 'ann', plaintext: `${CANARY}0` },
        ],
        personas,
        never,
        'one',
      ),
    ])
  const [ofCopy, ofClient] = [await answers(copy), await answers(client)]
  assert.deepEqual(ofCopy, ofClient)
  assert.equal(ofCopy[0].kind, 'complete')
  assert.equal(ofCopy[1].capture.kind, 'complete')
  assert.equal(ofCopy[6][0]?.kind, 'row', JSON.stringify(ofCopy[6]))
  // The same rows one by one, for a reader that keeps only what moved.
  const streamed = async (port: typeof copy) => {
    const scope = await port.streamScope(never)
    assert.ok(scope.kind === 'complete', JSON.stringify(scope))
    const plants = scope.plants.map(async ({ rows, isKeyed, ...rest }) => {
      const read: string[] = []
      for await (const row of rows()) read.push(JSON.stringify([isKeyed(row.table), row]))
      return { ...rest, rows: read.sort() }
    })
    return Promise.all(plants)
  }
  const [one] = await streamed(copy)
  assert.deepEqual(await streamed(copy), await streamed(client))
  assert.equal(one?.rows.length, 8)
  // A database nobody was shown may hold the very row, so nothing is said of the whole lab; a row that was read stays read.
  const partial = bindLabCopySnapshotPort(() => rows(false))
  assert.ok(partial.kind === 'bound')
  const [scope, captured, , , addressed, grants] = await answers(partial)
  assert.deepEqual([scope.kind, addressed.kind, grants.kind], ['refused', 'refused', 'refused'])
  assert.equal((await partial.streamScope(never)).kind, 'refused')
  assert.deepEqual(captured, ofCopy[1])
  // The gate sends no digest form of a cell, so no digest is claimed.
  assert.equal((await copy.digestScope(never)).kind, 'unattested')
})

test('a reader of a copy follows the databases that come and go, and none takes the place of another', async t => {
  const dir = scratch(t)
  const held = async (name: string, ids: readonly string[]): Promise<Buffer> => {
    const file = join(dir, basename(name))
    const db = new DatabaseSync(file)
    db.exec('CREATE TABLE note (id TEXT PRIMARY KEY)')
    for (const id of ids) db.prepare('INSERT INTO note VALUES (?)').run(id)
    db.close()
    return sqliteLines(file, name)
  }
  const app = await held('/data/app.db', ['a'])
  const one = await held('/data/tenant-1.db', ['b'])
  const two = await held('/data/tenant-2.db', ['c', 'd'])
  let now = [app, one]
  let asked = 0
  const copy = bindLabCopySnapshotPort(async () => {
    asked += 1
    return readingOf(Buffer.concat(now), dir)
  })
  assert.ok(copy.kind === 'bound')
  const rows = async (): Promise<unknown> => {
    const read = await copy.captureScope(never)
    assert.ok(read.kind === 'complete', JSON.stringify(read))
    return [...read.byPlant].map(([at, { capture }]) => {
      assert.ok(capture.kind === 'complete')
      return [at, capture.rows.map(row => row.pk)]
    })
  }
  const [first, second, third] = [
    [0, ['a']],
    [1, ['b']],
    [2, ['c', 'd']],
  ]
  assert.deepEqual(await rows(), [first, second])
  now = [two, app, one]
  assert.deepEqual(await rows(), [first, second, third])
  now = [app, two]
  assert.deepEqual(await rows(), [first, third])
  assert.equal(asked, 3, 'each read is one answer of the gate, of one moment')
})

test('the report says in plain words why a scan got no copy, once for each reason', async t => {
  const host = await createSeamScanSharedHost()
  t.after(() => host.dispose())
  const { storage } = host
  const project = storage.createProject({
    ...{ requestId: 'request-project-1', name: 'shop', seeds: [LAB_ORIGIN] },
    environment: 'local-lab',
  } as Parameters<typeof storage.createProject>[0])
  const run = storage.createRun({
    ...{ requestId: 'request-run-1', projectId: project.id, goal: 'test the shop' },
    ...{ sourceMode: 'public', capabilityTier: 2 },
  } as Parameters<typeof storage.createRun>[0])
  const stop = recordRunForkLaunches(run.id, (kind, message, detail) =>
    storage.event(run.id, kind, message, detail),
  )
  const gate = await fakeLabCopyGate(t)
  gate.refuse('freeze', 'other_service', false)
  const runner = new LabRunner({
    ...{ stateDir: scratch(t), env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' } },
    listSqliteFiles: noSqliteSearch,
    docker: () => Promise.reject(new Error('no engine')),
  })
  const scope = { kind: 'installed_lab', ...gate.at } as const
  for (const runId of [run.id, run.id, 'another-run'])
    await runner.forkPortFor(runId, scope).forkability(never)
  stop()
  const gaps = buildCoverageGapReport(storage, run.id).gaps
  assert.deepEqual(
    gaps.map(gap => [gap.kind, gap.count, gap.summary]),
    [
      [
        'precondition_unmet',
        1,
        'Precondition unmet (a private copy of the lab) skipped proofs of races and of changes only the database ' +
          'shows on * (1 item(s)): Kovo could not make a private copy of the lab: The fake says other_service.',
      ],
    ],
  )
  await runner.stopAll()
})
