/**
 * The end of a scan and its stored answers: first the scan sends nothing more, then its files are forced to the disk. What a power cut
 * took before that is said, whether the scan goes on, ends, or had ended. `server-files-after-power-cut.test.ts` holds the rest.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs, {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  truncateSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { Finding } from '../src/domain.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import { Execution } from '../src/server/execution.ts'
import { STORED_ANSWERS_LOST_EVENT } from '../src/server/storage/repos/lost-answers.ts'
import { reports } from '../src/server/storage/schema.ts'
import { artifactShardFile } from '../src/server/storage/store-session-files.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const APP = 'https://app.power-cut.example'
const JSON_TYPE = { 'content-type': 'application/json' }

function dataDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-power-cut-stop-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function runningScan(storage: Store): string {
  const { id: projectId } = storage.createProject({
    ...{ requestId: crypto.randomUUID(), name: 'App A', seeds: [APP], environment: 'public' },
  })
  const { id } = storage.createRun({
    ...{ requestId: crypto.randomUUID(), projectId, goal: 'Look for broken access rules.' },
  } as Parameters<Store['createRun']>[0])
  placeRun(storage, id, { status: 'running', phase: 'investigation' })
  return id
}

function workerOf(storage: Store, runId: string) {
  return (
    storage.workerList(runId)[0] ??
    storage.makeWorker(storage.run(runId), 'investigation', undefined, 'Worker', 'Look.')
  )
}

function answer(storage: Store, runId: string, text: string = crypto.randomUUID()) {
  const row = storage.recordExchange({
    ...{ runId, assignmentId: workerOf(storage, runId).id, scopeRevision: 0, method: 'GET' },
    ...{ origin: APP, finalOrigin: APP, redirectOrigins: [], pathAndQuery: '/api/items' },
    ...{ reqHeaders: {}, respHeaders: JSON_TYPE, mediaType: 'application/json', status: 200 },
    ...{ body: JSON.stringify({ text }), extent: 'whole', durationMs: 1, personaHandle: 'user-a' },
  })
  return { row, file: artifactShardFile(storage.directory, runId, row.bodyArtifactId!, 'blobs') }
}

function findingOn(storage: Store, runId: string, exchangeIds: string[]): string {
  const id = crypto.randomUUID()
  const finding = {
    ...{ id, origin: APP, title: `Read ${id}`, severity: 'high', status: 'static_verified' },
    ...{ category: 'broken-access-control', cwe: 'CWE-639', reason: 'r', remediation: 'm' },
    ...{ evidenceIds: [], exchangeIds, scopeRevision: 0, verificationTier: 'static_verified' },
    ...{ endpoint: `/${id}`, method: 'GET', fingerprintHash: id },
  } as unknown as Finding
  storage.upsertChainFinding(storage.run(runId), APP, finding, '', [APP])
  return id
}

/** The stop button of the dashboard and `kovo stop`: the production RPC handler. */
const stopByRpc = (storage: Store, runId: string): Promise<unknown> =>
  (runsRpc.commandRun as unknown as (ctx: unknown, data: unknown) => Promise<unknown>)(
    { store: () => storage, execution: () => ({ wake: () => undefined }) },
    { action: 'stop', runId, requestId: crypto.randomUUID() },
  )

const gapsOf = (storage: Store) =>
  storage.db.select().from(reports).all().at(-1)!.body.gaps.join('\n')

/** What is forced from here on: a file with the bytes it had then, a folder with the inode of each name it had then. */
function watchDisk(t: TestContext, onAsyncSync: (path: string) => Promise<void> = async () => {}) {
  const files = new Map<string, Buffer>()
  const folders = new Map<string, Set<string>>()
  const paths = new Map<number, string>()
  const settle = (path: string) => {
    if (statSync(path).isDirectory()) folders.set(path, new Set(fs.readdirSync(path)))
    else files.set(path, readFileSync(path))
  }
  const { openSync, fsyncSync, writeFileSync } = fs
  const { open } = fs.promises
  const mocks = [
    t.mock.method(fs, 'openSync', (...args: Parameters<typeof openSync>) => {
      const fd = openSync(...args)
      paths.set(fd, String(args[0]))
      return fd
    }),
    t.mock.method(fs, 'fsyncSync', (fd: number) => {
      fsyncSync(fd)
      settle(paths.get(fd)!)
    }),
    t.mock.method(fs, 'writeFileSync', (...args: Parameters<typeof writeFileSync>) => {
      writeFileSync(...args)
      const options = args[2] as { flush?: boolean } | undefined
      if (typeof args[0] === 'string' && options?.flush) settle(args[0])
    }),
    t.mock.method(fs.promises, 'open', async (...args: Parameters<typeof open>) => {
      const handle = await open(...args)
      const sync = handle.sync.bind(handle)
      handle.sync = async () => {
        await onAsyncSync(String(args[0]))
        await sync()
        settle(String(args[0]))
      }
      return handle
    }),
  ]
  syncBuiltinESMExports()
  t.after(() => {
    for (const mock of mocks) mock.mock.restore()
    syncBuiltinESMExports()
  })
  return {
    lasts: (path: string) =>
      files.has(path) && (folders.get(dirname(path))?.has(path.split('/').at(-1)!) ?? false),
  }
}

test('the stored answers of a stopped scan are on the disk', async t => {
  const storage = new Store(dataDir(t), { autoRecover: false })
  t.after(() => storage.close())
  const disk = watchDisk(t)
  const runId = runningScan(storage)
  const { file } = answer(storage, runId)
  await stopByRpc(storage, runId)
  assert.equal(disk.lasts(file), true)
})

test('a stop takes hold at once, also when the disk is slow', async t => {
  const storage = new Store(dataDir(t), { autoRecover: false })
  t.after(() => storage.close())
  const runId = runningScan(storage)
  for (let i = 0; i < 400; i++) answer(storage, runId)
  // A disk that needs 10 ms for a flush: a hard disk, or a small cloud volume.
  watchDisk(t, () => new Promise(resolve => setTimeout(resolve, 10)))
  const from = performance.now()
  const stopping = stopByRpc(storage, runId)
  let sentAfterStop = 0
  const scan = setInterval(() => {
    // What the scan asks before each request it sends.
    if (storage.run(runId).status === 'running') sentAfterStop++
  }, 5)
  await stopping
  clearInterval(scan)
  t.diagnostic(
    `stopped after ${Math.round(performance.now() - from)} ms, still running at ${sentAfterStop} looks`,
  )
  assert.equal(storage.run(runId).status, 'stopped')
  assert.equal(sentAfterStop, 0, 'the scan went on after the user pressed stop')
})

test('a scan that is stopped after a power cut says that answers of its findings are lost', async t => {
  const dir = dataDir(t)
  let storage = new Store(dir, { autoRecover: false })
  t.after(() => storage.close())
  const runId = runningScan(storage)
  const { row, file } = answer(storage, runId)
  const findingId = findingOn(storage, runId, [row.id])
  storage.close()
  truncateSync(file, 0)
  storage = new Store(dir)
  t.diagnostic(`after the restart the scan is ${storage.run(runId).status}`)
  await stopByRpc(storage, runId)
  assert.equal(storage.run(runId).status, 'stopped')
  const said = `${gapsOf(storage)}\n${storage
    .eventsAfter(runId, 0)
    .map(e => e.message)
    .join('\n')}`
  assert.match(
    said,
    /stored answers? (was|were) gone or damaged/,
    `nothing is said of ${findingId}`,
  )
})

test('the saved proof of a finding is on the disk with its name once the scan is over', async t => {
  const storage = new Store(dataDir(t), { autoRecover: false })
  t.after(() => storage.close())
  const disk = watchDisk(t)
  const runId = runningScan(storage)
  const proof = storage.addArtifact(
    storage.run(runId),
    workerOf(storage, runId),
    'replay',
    'Proof',
    '{"proof":1}',
    `v9-verify:${crypto.randomUUID()}`,
  )
  const file = artifactShardFile(storage.directory, runId, proof.id)
  assert.equal(readFileSync(file, 'utf8'), '{"proof":1}')
  await stopByRpc(storage, runId)
  assert.equal(disk.lasts(file), true, 'its folder was never forced: a power cut takes the file')
})

test('an answer whose file a power cut took, fetched again while the stop waits, is on the disk', async t => {
  const dir = dataDir(t)
  let storage = new Store(dir, { autoRecover: false })
  t.after(() => storage.close())
  const runId = runningScan(storage)
  const text = 'the same page'
  const lost = answer(storage, runId, text)
  for (let i = 0; i < 40; i++) answer(storage, runId)
  storage.close()
  rmSync(lost.file)
  storage = new Store(dir, { autoRecover: false })
  const disk = watchDisk(t, () => new Promise(resolve => setTimeout(resolve, 10)))
  const stopping = stopByRpc(storage, runId)
  const late = new Promise<void>(resolve =>
    setTimeout(() => {
      answer(storage, runId, text)
      resolve()
    }, 5),
  )
  await Promise.all([stopping, late])
  assert.equal(storage.run(runId).status, 'stopped')
  assert.equal(readFileSync(lost.file, 'utf8'), JSON.stringify({ text }))
  assert.equal(disk.lasts(lost.file), true)
})

/** A scan with a finding that cites one answer, closed like a server that is gone, and that answer's file emptied by the cut. */
function cutOffScan(t: TestContext, before: (storage: Store, runId: string) => void = () => {}) {
  const dir = dataDir(t)
  const storage = new Store(dir, { autoRecover: false })
  const runId = runningScan(storage)
  const { row, file } = answer(storage, runId)
  const findingId = findingOn(storage, runId, [row.id])
  before(storage, runId)
  storage.close()
  truncateSync(file, 0)
  const next = new Store(dir)
  t.after(() => next.close())
  const execution = new Execution(next, { deterministicOnly: true })
  t.after(() => execution.stop())
  const lost = { answers: 1, requests: 1, findingIds: [findingId] }
  const told = () =>
    next.eventsOfKinds(runId, [STORED_ANSWERS_LOST_EVENT]).map(({ detail }) => detail)
  return { dir, storage: next, runId, findingId, execution, lost, told }
}

const until = async (holds: () => boolean) => {
  while (!holds()) await new Promise(resolve => setImmediate(resolve))
}

const command = (storage: Store, runId: string, action: 'stop' | 'resume') =>
  storage.command({ action, runId, requestId: crypto.randomUUID() })

test('a power cut after the stop and before its answers were forced: the next start says what is lost, once', async t => {
  const scan = cutOffScan(t, (storage, runId) =>
    storage.lostAnswers.endBeforeForcing(runId, () => command(storage, runId, 'stop')),
  )
  const { storage, runId } = scan
  assert.equal(storage.run(runId).status, 'stopped')
  assert.deepEqual(storage.lostAnswers.unsettledEnds(), [runId])
  assert.ok(!gapsOf(storage).includes(scan.findingId))
  scan.execution.wake()
  await until(() => scan.told().length > 0)
  assert.deepEqual(scan.told(), [scan.lost])
  assert.match(gapsOf(storage), /When this scan ended, 1 stored answer was gone or damaged/)
  assert.ok(gapsOf(storage).includes(scan.findingId))
  assert.equal(storage.db.select().from(reports).all().length, 1, 'the report is the same one')
  scan.execution.wake()
  await storage.lostAnswers.settleEnd(runId)
  assert.deepEqual(storage.lostAnswers.unsettledEnds(), [])
  assert.deepEqual(scan.told(), [scan.lost])
})

test('a scan that was cut off in its verification says what is lost before it goes on to its report', async t => {
  const scan = cutOffScan(t, (storage, runId) =>
    placeRun(storage, runId, { status: 'running', phase: 'verification' }),
  )
  const { storage, runId, execution } = scan
  const toldWhenDriven: number[] = []
  execution.driveVerification = () => void toldWhenDriven.push(scan.told().length)
  command(storage, runId, 'resume')
  execution.wake()
  assert.deepEqual(toldWhenDriven, [], 'nothing is judged yet')
  await until(() => toldWhenDriven.length > 0)
  assert.equal(toldWhenDriven[0], 1)
  assert.deepEqual(scan.told(), [scan.lost])
})

test('a scan that was cut off and ends by itself says what is lost too', async t => {
  const scan = cutOffScan(t)
  scan.storage.transaction(() => {
    scan.storage.setStatus(scan.storage.run(scan.runId), 'failed')
    scan.storage.writeReport(scan.storage.run(scan.runId), true)
  })
  scan.execution.wake()
  await until(() => scan.told().length > 0)
  assert.deepEqual(scan.told(), [scan.lost])
  assert.ok(gapsOf(scan.storage).includes(scan.findingId))
})

test('a stop holds when the disk refuses, says so, and the next start forces what is left', async t => {
  const dir = dataDir(t)
  let storage = new Store(dir, { autoRecover: false })
  t.after(() => storage.close())
  const runId = runningScan(storage)
  const { file } = answer(storage, runId)
  let refuses = true
  const disk = watchDisk(t, async () => {
    if (refuses) throw Object.assign(new Error('i/o error'), { code: 'EIO' })
  })
  await assert.rejects(stopByRpc(storage, runId), { code: 'EIO' })
  refuses = false
  assert.equal(storage.run(runId).status, 'stopped')
  assert.equal(disk.lasts(file), false)
  assert.deepEqual(storage.lostAnswers.unsettledEnds(), [], 'this server does not ask again')
  storage.close()
  storage = new Store(dir, { autoRecover: false })
  assert.deepEqual(storage.lostAnswers.unsettledEnds(), [runId])
  await storage.lostAnswers.settleEnd(runId)
  assert.equal(disk.lasts(file), true)
  assert.deepEqual(storage.lostAnswers.unsettledEnds(), [])
})

test('an answer that comes after the end is on the disk at once, and a deleted scan leaves nothing to settle', async t => {
  const storage = new Store(dataDir(t), { autoRecover: false })
  t.after(() => storage.close())
  const runId = runningScan(storage)
  const disk = watchDisk(t)
  await stopByRpc(storage, runId)
  assert.equal(disk.lasts(answer(storage, runId).file), true)

  const other = runningScan(storage)
  answer(storage, other)
  storage.lostAnswers.endBeforeForcing(other, () => command(storage, other, 'stop'))
  const settling = storage.lostAnswers.settleEnd(other)
  storage.deleteRun(other)
  await settling
  assert.deepEqual(storage.lostAnswers.unsettledEnds(), [])
  const rows = storage.client.prepare('SELECT key FROM store_settings').all()
  assert.ok(!JSON.stringify(rows).includes(other))
})

test('two processes that write the same answer at once both leave it whole', async t => {
  const dir = dataDir(t)
  const blobs = join(dir, 'blobs')
  mkdirSync(blobs)
  const files = new URL('../src/server/storage/store-session-files.ts', import.meta.url).href
  // Large answers: a write of one takes long enough for the other process to find a part of it.
  const ROUNDS = 40
  const writer = `import { createHash } from 'node:crypto'
import { existsSync, writeFileSync } from 'node:fs'
import { readBlobFile, writeBlobFile } from ${JSON.stringify(files)}
const [dir, me, other] = process.argv.slice(1)
for (let round = 0; round < ${ROUNDS}; round++) {
  const bytes = Buffer.alloc(4_000_000, 'answer ' + round + ' ')
  const id = 'blob-' + createHash('sha256').update(bytes).digest('hex')
  const path = dir + '/blobs/' + id + '.txt'
  writeFileSync(dir + '/' + me + round, '')
  while (!existsSync(dir + '/' + other + round)) continue
  writeBlobFile(path, bytes, false)
  if (readBlobFile(path, id) === null) throw new Error('round ' + round + ' is not whole')
}`
  const run = (me: string, other: string) =>
    spawnAsync(t, process.execPath, ['--input-type=module', '-e', writer, dir, me, other], {
      ...{ cwd: dir, signal: t.signal },
    })
  for (const { status, stderr } of await Promise.all([run('a', 'b'), run('b', 'a')]))
    assert.equal(status, 0, stderr)
  const names = readdirSync(blobs)
  assert.equal(names.length, ROUNDS, 'nothing is left beside them')
  for (const name of names) {
    const sum = createHash('sha256')
      .update(readFileSync(join(blobs, name)))
      .digest('hex')
    assert.equal(name, `blob-${sum}.txt`, 'whole for every reader')
  }
})
