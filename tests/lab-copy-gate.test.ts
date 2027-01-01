/**
 * Every wait of the lab copy gate has an end, without an engine: the answers here are a fake's, held back for as long as a
 * test wants. The gate's contract: `lab-copy-gate-contract.test.ts`; the same on a real engine:
 * `lab-copy-gate-docker.test.ts` and its siblings.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { CopyId, LabCopyRefusalKind } from '../src/domain/lab-copies.ts'
import { isCopyId, isFrozenId, isLabName } from '../src/domain/lab-copies.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import {
  freeBlocks,
  makeClosedNetwork,
  proveClosed,
} from '../src/server/runtime/lab-copy-gate/closed-network.ts'
import { startCopy } from '../src/server/runtime/lab-copy-gate/copy.ts'
import {
  answering,
  seesEveryDatabase,
  serverDigest,
  serverLoginsOf,
  unlessLocked,
} from '../src/server/runtime/lab-copy-gate/databases.ts'
import { Engine } from '../src/server/runtime/lab-copy-gate/engine.ts'
import type { Frozen, FrozenPart } from '../src/server/runtime/lab-copy-gate/freeze.ts'
import { LabCopyGate } from '../src/server/runtime/lab-copy-gate/gate.ts'
import { Journal } from '../src/server/runtime/lab-copy-gate/journal.ts'
import { Refused } from '../src/server/runtime/lab-copy-gate/refusal.ts'
import { namesUnsafeJournal } from '../src/server/runtime/lab-copy-gate/sqlite-files.ts'
import { sqliteFilesIn, tarFiles } from '../src/server/runtime/lab-copy-gate/tar-files.ts'
import { watch } from '../src/server/runtime/lab-copy-gate/watch.ts'
import { Workshop } from '../src/server/runtime/lab-copy-gate/workshop.ts'
import type { Log } from '../src/server/runtime/lab-copy-gate/workshop.ts'
import { fromTest } from './helpers/disposable.ts'
import { databasesIn, sqliteLines } from './helpers/lab-copy-lines.ts'

const never = new AbortController().signal
const refusedAs = (kind: LabCopyRefusalKind) => (err: unknown) =>
  err instanceof Refused && err.refusal.kind === kind

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'copy-gate-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const identity = (log: Log = () => {}) => ({
  ...{ gate: 'reach', helperImage: 'helper', log, stopping: never },
})
/** What the engine says of a network that is as closed as the gate wants it. */
const CLOSED = {
  ...{ Driver: 'bridge', Internal: true, EnableIPv6: false, Containers: {} },
  Options: { 'com.docker.network.bridge.inhibit_ipv4': 'true' },
}

/** What a fake answers to one call, told by its method and path; it may hold the response back. */
type Answers = (call: string, response: ServerResponse, request: IncomingMessage) => void

async function fakeEngine(t: TestContext, answers: Answers): Promise<Engine> {
  const socketPath = join(scratch(t), 'engine.sock')
  const listener = (request: IncomingMessage, response: ServerResponse): void => {
    const path = (request.url ?? '').split('?')[0] ?? ''
    answers(`${request.method} ${path.slice('/v1.45/'.length)}`, response, request)
  }
  await listenDisposable(fromTest(t), listener, { socketPath })
  return new Engine(socketPath)
}

/** The head of a file of `size` bytes in a tar. */
function headOf(name: string, size: string): Buffer {
  const header = Buffer.alloc(512)
  header.write(name, 0)
  header.write(size, 124)
  header.write('0', 156)
  return header
}

test('an archive the gate stops reading is closed: the engine answers nothing about the container before', async t => {
  for (const [second, stop] of [
    [headOf('b', '77777777777'), 'the reader has what it wants'],
    [headOf('b', 'no size'), 'an entry is broken'],
  ] as const) {
    const closed = Promise.withResolvers<void>()
    const engine = await fakeEngine(t, (_call, response) => {
      response.on('close', closed.resolve)
      response.write(Buffer.concat([headOf('a', '00000000001'), Buffer.alloc(512, 'a'), second]))
      const more = (): void => {
        while (!response.destroyed && response.write(Buffer.alloc(1 << 16)));
      }
      response.on('drain', more)
      more()
    })
    const tar = await engine.archive('db', '/run/secrets', never)
    if (stop === 'an entry is broken') await assert.rejects(sqliteFilesIn(tar), /size|number/i)
    else
      for await (const { path } of tarFiles(tar, 1)) {
        assert.equal(path, 'a')
        break
      }
    await closed.promise
  }
})

const id: string = 'ab'.repeat(16)
const lab: string = 'app-a'
if (!isCopyId(id) || !isFrozenId(id) || !isLabName(lab)) throw new Error('no ids of the gate')
const copyId: CopyId = id
const part = (name: 'app' | 'database'): FrozenPart => ({
  original: {
    ...{ part: name, id: 'c'.repeat(64), run: '1', config: {}, hostConfig: {}, env: new Map() },
    ...{ aliases: [name], mounts: [], inMemory: [] },
  },
  ...{ image: `image-of-${name}`, mounts: [] },
})
const frozenWith = (database: Frozen['database']): Frozen => ({
  ...{ owner: { lab, id }, app: part('app'), port: 3000, database, trees: [], keeper: 'keeper' },
  recorded: { lab, app: { container: 'c'.repeat(64), port: 3000 }, services: [], kovo: [] },
  memoryBytes: 1,
})
const SQLITE = frozenWith({ kind: 'sqlite' })
const login = { engine: 'postgres', user: 'app', database: 'app', password: null } as const
const POSTGRES = frozenWith({ kind: 'server', part: part('database'), login, digest: '' })

/**
 * A copy whose containers all run and answer no command. `asked` settles once the gate waits for an answer; `stop` ends
 * the container whose name has that end.
 */
async function silentCopy(t: TestContext, frozen: Frozen) {
  const asked = Promise.withResolvers<void>()
  const waits = new Map<string, ServerResponse>()
  const engine = await fakeEngine(t, (call, response) => {
    const [, kind = '', name = '', verb = ''] = call.split(/[ /]/)
    if (kind === 'exec' && verb === 'start') return asked.resolve()
    if (verb === 'wait') return void waits.set(name, response)
    if (call === 'GET networks') return response.end('[]')
    if (call.startsWith('GET networks/')) return response.end(JSON.stringify(CLOSED))
    if (verb === 'exec') return response.writeHead(201).end('{"Id":"e1"}')
    const Networks = { [`kovo-copy-${id}-net`]: { IPAddress: '10.220.0.2' } }
    response.end(JSON.stringify({ NetworkSettings: { Networks } }))
  })
  const shop = new Workshop(engine, new Journal(scratch(t)), identity())
  const plenty = { freeMemory: () => Infinity, freeDisk: () => Infinity }
  const setup = { reachNetwork: 'reach', egressProgram: '', ...plenty }
  const caller = new AbortController()
  const copy = startCopy(shop, setup, frozen, copyId, caller.signal)
  copy.catch(() => {})
  await asked.promise
  const stop = async (end: string): Promise<void> => {
    const held = [...waits].find(([name]) => name.endsWith(end))
    assert.ok(held, `the gate watches the ${end} of the copy`)
    held[1].end('{"StatusCode":1}')
  }
  return { copy, caller, stop }
}

const didNotStart = refusedAs('copy_did_not_start')

test('a copy is refused when a container of it stops, also while a question to it is still open', async t => {
  for (const [frozen, end] of [
    [SQLITE, '-app'],
    [SQLITE, '-egress'],
    [POSTGRES, '-database'],
  ] as const) {
    const { copy, stop } = await silentCopy(t, frozen)
    await stop(end)
    await assert.rejects(copy, didNotStart)
  }
})

test('a caller that hangs up ends the wait for an app that never answers', async t => {
  const { copy, caller } = await silentCopy(t, SQLITE)
  caller.abort(new Error('the caller hung up'))
  await assert.rejects(copy, err => !(err instanceof Refused))
})

test('why a lab does not go on yet is logged once, not at every try', async t => {
  let tries = 0
  const engine = await fakeEngine(t, (call, response) => {
    if (call.endsWith('/json')) return response.end('{"State":{"Running":true,"Paused":true}}')
    tries += 1
    response.writeHead(tries < 4 ? 500 : 204).end(tries < 4 ? 'cannot thaw' : '')
  })
  const logged: string[] = []
  const log = (event: string, err: unknown): void => void logged.push(`${event}: ${String(err)}`)
  await new Workshop(engine, new Journal(scratch(t)), identity(log)).resume(['app'])
  assert.equal(tries, 4)
  assert.equal(logged.length, 1)
  assert.match(logged[0] ?? '', /^lab_not_running_yet: .*cannot thaw/)
})

const networkOn = (...subnets: string[]) => ({
  IPAM: { Config: subnets.map(Subnet => ({ Subnet })) },
})

test('a copy gets a block of the lab pool that no network of the engine touches', () => {
  assert.equal(freeBlocks([]).length, 1024)
  assert.deepEqual(freeBlocks([networkOn('10.0.0.0/8')]), [])
  const free = freeBlocks([
    networkOn('10.220.0.0/19', 'fd00::/64'),
    networkOn('10.220.32.16/28', '10.220.32.64/27', '172.17.0.0/16'),
    { IPAM: { Config: null } },
  ])
  assert.equal(free.length, 512 - 3)
  assert.deepEqual(free.slice(0, 4), [
    ...['10.220.32.0/28', '10.220.32.32/28', '10.220.32.48/28', '10.220.32.96/28'],
  ])
})

test('a block another network took meanwhile is no failure, and any other error is one at once', async t => {
  let taken: string[] = []
  let refuse = (subnet: string): number => (taken.length === 0 ? (taken.push(subnet), 403) : 201)
  const made: string[] = []
  const engine = await fakeEngine(t, (call, response, request) => {
    if (call === 'GET networks') return response.end(JSON.stringify([networkOn(...taken)]))
    let body = ''
    request.on('data', chunk => (body += String(chunk)))
    request.on('end', () => {
      const { Subnet } = (JSON.parse(body) as ReturnType<typeof networkOn>).IPAM.Config[0]!
      const status = refuse(Subnet)
      if (status === 201) made.push(Subnet)
      response.writeHead(status).end('{}')
    })
  })
  await makeClosedNetwork(engine, 'one', {})
  assert.equal(made.length, 1)
  assert.notEqual(made[0], taken[0])

  taken = []
  let calls = 0
  refuse = () => (calls++, 500)
  await assert.rejects(makeClosedNetwork(engine, 'two', {}), /500/)
  assert.equal(calls, 1)
})

test('a block of a network the engine is still making, and does not list yet, is not asked for again', async t => {
  // All but two blocks of the pool are listed, so a second draw of the refused one would show.
  const most = freeBlocks([networkOn('10.220.0.0/27')])
  const asked: string[] = []
  const engine = await fakeEngine(t, (call, response, request) => {
    if (call === 'GET networks') return response.end(JSON.stringify([networkOn(...most)]))
    let body = ''
    request.on('data', chunk => (body += String(chunk)))
    request.on('end', () => {
      asked.push((JSON.parse(body) as ReturnType<typeof networkOn>).IPAM.Config[0]!.Subnet)
      const message = 'invalid pool request: Pool overlaps with other one on this address space'
      response.writeHead(asked.length === 1 ? 403 : 201)
      response.end(JSON.stringify(asked.length === 1 ? { message } : {}))
    })
  })
  await makeClosedNetwork(engine, 'one', {})
  assert.deepEqual(asked.sort(), ['10.220.0.0/28', '10.220.0.16/28'])
})

test('a network that is not as closed as the gate asked for is refused', async t => {
  let net: object = CLOSED
  const engine = await fakeEngine(t, (_call, response) => response.end(JSON.stringify(net)))
  await proveClosed(engine, 'one')
  for (const open of [
    { Internal: false },
    { EnableIPv6: true },
    { Options: {} },
    { Driver: 'macvlan' },
    { Containers: { a: {} } },
  ]) {
    net = { ...CLOSED, ...open }
    await assert.rejects(proveClosed(engine, 'one'), refusedAs('network_not_closed'))
  }
})

/** An engine whose database client answers a statement with what `says` makes of it, or fails with it. */
class Client extends Engine {
  readonly says: (sql: string) => { readonly exitCode: number; readonly text: string }

  constructor(says: Client['says']) {
    super('/none')
    this.says = says
  }

  override async run(
    _container: string,
    { cmd }: { readonly cmd: readonly string[] },
    take: (piece: Buffer) => void,
  ) {
    const { exitCode, text } = this.says(cmd.at(-1) ?? '')
    if (exitCode === 0) take(Buffer.from(text))
    return { exitCode, stderr: exitCode === 0 ? '' : text }
  }
}
const root = { engine: 'mysql', user: 'root', database: 'app', password: '' } as const

test('one thing that cannot be removed keeps nothing else from its removal', async t => {
  const mine = { 'sh.kovo.lab-copy': lab, 'sh.kovo.lab-copy-gate': 'reach' }
  const [stuck, lost] = [`kovo-copy-${id}-data0`, `kovo-copy-${id}-data1`]
  const asked: string[] = []
  const engine = await fakeEngine(t, (call, response) => {
    if (call.startsWith('DELETE')) asked.push(call)
    if (call === `DELETE volumes/${stuck}`) return response.writeHead(409).end('in use')
    if (call !== 'GET volumes') return response.end('[]')
    response.end(JSON.stringify({ Volumes: [{ Name: lost, Labels: mine }] }))
  })
  const journal = new Journal(scratch(t))
  journal.making({ kind: 'volume', name: stuck, lab, owner: id })
  await assert.rejects(new Workshop(engine, journal, identity()).removeEverything(), /all/)
  assert.deepEqual(asked, [`DELETE volumes/${stuck}`, `DELETE volumes/${lost}`])
  assert.deepEqual(
    journal.made.map(({ name }) => name),
    [stuck],
  )
})

test('a gate without a journal writes down which labs it lets go on, before the first one does', async t => {
  const dir = scratch(t)
  const [app, ext] = ['c'.repeat(64), 'd'.repeat(64)]
  const recordFile = join(dir, 'labs.json')
  const recorded = { lab, app: { container: app, port: 3000 }, services: [], kovo: [ext] }
  writeFileSync(recordFile, JSON.stringify({ version: 1, labs: [recorded] }))
  writeFileSync(join(dir, 'journal.json'), '{"paused":["')
  const socketPath = join(scratch(t), 'engine.sock')
  const thawed: string[] = []
  await listenDisposable(
    fromTest(t),
    (request, response) => {
      const [, , , container = '', verb = ''] = (request.url ?? '').split(/[/?]/)
      if (verb !== 'unpause')
        return response.end(
          verb === 'json' && container !== 'json'
            ? JSON.stringify({ State: { Running: true, Paused: !thawed.includes(container) } })
            : '[]',
        )
      assert.ok(new Journal(dir).paused.includes(container), 'a gate that is killed now finds it')
      thawed.push(container)
      response.writeHead(204).end()
    },
    { socketPath },
  )
  const plenty = { freeMemory: () => Infinity, freeDisk: () => Infinity }
  const gate = new LabCopyGate({
    ...{ socketPath, recordFile, stateDir: dir, helperImage: 'helper', log: () => {} },
    ...{ reachNetwork: 'reach', egressProgram: '', ...plenty },
  })
  await gate.recover()
  assert.deepEqual(thawed.sort(), [app, ext])
  assert.deepEqual(new Journal(dir).paused, [])
})

/** How a gate ends: what `node` is given in its place, and the count of the kernel that is there by then. */
const ENDS: readonly {
  readonly by: string
  readonly args: readonly string[]
  readonly counted: string | null
  readonly code: number
  readonly says: 'out_of_memory' | 'not_known'
}[] = [
  {
    by: 'the kernel, over its memory',
    args: ['-e', "process.kill(process.pid, 'SIGKILL')"],
    counted: 'low 0\nhigh 0\nmax 31\noom 1\noom_kill 1\noom_group_kill 0\n',
    ...{ code: 137, says: 'out_of_memory' },
  },
  {
    by: 'the kernel, over its memory, in a control group of the first version',
    args: ['-e', "process.kill(process.pid, 'SIGKILL')"],
    counted: 'oom_kill_disable 0\nunder_oom 0\noom_kill 2\n',
    ...{ code: 137, says: 'out_of_memory' },
  },
  {
    by: 'itself, as its heap has no room for a larger table',
    args: [
      '--max-old-space-size=20',
      '-e',
      "for (const all = new Set(); ; ) all.add('k' + all.size)",
    ],
    counted: 'oom 0\noom_kill 0\n',
    ...{ code: 134, says: 'out_of_memory' },
  },
  {
    by: 'somebody who killed it',
    args: ['-e', "process.kill(process.pid, 'SIGKILL')"],
    counted: 'max 7\noom 0\noom_kill 0\noom_group_kill 0\n',
    ...{ code: 137, says: 'not_known' },
  },
  {
    by: 'somebody who killed it, where the kernel shows no count',
    args: ['-e', "process.kill(process.pid, 'SIGKILL')"],
    counted: null,
    ...{ code: 137, says: 'not_known' },
  },
  {
    by: 'a failed check of Node',
    args: ['-e', "console.error('no memory'); process.abort()"],
    counted: 'oom 0\noom_kill 0\n',
    ...{ code: 134, says: 'not_known' },
  },
  {
    by: 'an error in the program',
    args: ['-e', "throw new Error('FATAL ERROR: out of memory')"],
    counted: 'oom 0\noom_kill 0\n',
    ...{ code: 1, says: 'not_known' },
  },
]

/** What the gate that runs next says of `lab`, of another lab, of `lab` again, and of `lab` once it froze that anew. */
async function saidAfter(t: TestContext, dir: string): Promise<string[]> {
  const recordFile = join(dir, 'labs.json')
  const recorded = { lab, app: { container: 'c'.repeat(64), port: 1 }, services: [], kovo: [] }
  writeFileSync(recordFile, JSON.stringify({ version: 1, labs: [recorded] }))
  const socketPath = join(dir, 'engine.sock')
  await listenDisposable(
    fromTest(t),
    (request, response) => {
      assert.doesNotMatch(request.url ?? '', /events/, 'the engine may not know it yet, or never')
      response.end(request.url?.includes('/volumes') ? '{}' : '[]')
    },
    { socketPath },
  )
  const plenty = { freeMemory: () => Infinity, freeDisk: () => Infinity }
  const gate = new LabCopyGate({
    ...{ socketPath, recordFile, stateDir: dir, helperImage: 'helper', log: () => {} },
    ...{ reachNetwork: 'reach', egressProgram: '', ...plenty },
  })
  await gate.recover()
  assert.equal(new Journal(dir).work, null, 'the next start does not blame this lab again')
  const ask = async (request: object): Promise<string> => {
    const sent = async (): Promise<void> => {}
    return JSON.parse(String(await gate.answer(JSON.stringify(request), never, () => {}, sent)))
      .kind
  }
  const question: object = { kind: 'lost', lab }
  const said = [await ask(question), await ask({ ...question, lab: 'app-b' }), await ask(question)]
  // Another scan tries again: what became of its request is another matter.
  await ask({ kind: 'freeze', lab })
  return [...said, await ask(question)]
}

test('a gate that starts after one that ran out of memory says so of the lab that one worked on, and of no other', async t => {
  for (const { by, args, counted, code, says } of ENDS) {
    const dir = scratch(t)
    const count = join(dir, 'memory.events')
    if (counted !== null) writeFileSync(count, counted)
    new Journal(dir).working(lab)
    const end = await watch(args, [join(dir, 'none'), count])
    assert.deepEqual(end, { exitCode: code, why: says }, by)
    if (end.why === 'out_of_memory') new Journal(dir).ranOutOfMemory()
    assert.deepEqual(await saidAfter(t, dir), [says, 'not_known', says, 'not_known'], by)
  }
})

test('after a power cut, or when its whole container was killed, nobody knows how the gate ended', async t => {
  const dir = scratch(t)
  new Journal(dir).working(lab)
  assert.deepEqual(new Set(await saidAfter(t, dir)), new Set(['not_known']))
})

test('when the process that saw the gate run out of memory is ended before its note, nobody knows either', async t => {
  const dir = scratch(t)
  const count = join(dir, 'memory.events')
  writeFileSync(count, 'oom_kill 1\n')
  new Journal(dir).working(lab)
  const watching = join(import.meta.dirname, '../src/server/runtime/lab-copy-gate/watch.ts')
  const js = `import { writeSync } from 'node:fs'
    const { watch } = await import(${JSON.stringify(pathToFileURL(watching).href)})
    const { why } = await watch(['-e', "process.kill(process.pid, 'SIGKILL')"], [${JSON.stringify(count)}])
    writeSync(1, why)
    process.kill(process.pid, 'SIGKILL')`
  const ended = spawnSync(process.execPath, ['-e', js], { encoding: 'utf8' })
  assert.deepEqual([ended.stdout, ended.signal], ['out_of_memory', 'SIGKILL'], ended.stderr)
  assert.deepEqual(new Set(await saidAfter(t, dir)), new Set(['not_known']))
})

test('a gate that ran out of memory between two requests blames no lab', t => {
  const dir = scratch(t)
  new Journal(dir).working(lab)
  new Journal(dir).idle()
  new Journal(dir).ranOutOfMemory()
  assert.equal(new Journal(dir).work, null)
})

test('a table the login may not read refuses the count of all rows', async () => {
  const hidden = (sql: string): boolean => sql.includes("CONSTRAINT_NAME = 'PRIMARY'")
  const engine = new Client(sql => ({
    exitCode: 0,
    text: hidden(sql) ? '["secret","id","1"]\n' : '',
  }))
  await assert.rejects(serverDigest(engine, 'db', root, never), refusedAs('data_not_all_visible'))
})

test('a lock that shows only while the rows are read ends the reading', async () => {
  let looks = 0
  const engine = new Client(sql => {
    if (sql.includes('PROCESSLIST')) looks += 1
    return { exitCode: 0, text: looks > 2 ? '1\n' : '0\n' }
  })
  const heldUp = (signal: AbortSignal): Promise<never> =>
    new Promise((_resolve, reject) => {
      signal.addEventListener('abort', () => reject(new Error('given up')))
    })
  await assert.rejects(unlessLocked(engine, 'db', root, never, heldUp), refusedAs('data_locked'))
  assert.equal(looks, 3)
})

test('what a database client says of a row is in no log', async () => {
  const logged: string[] = []
  const log: Log = (event, err) => void logged.push(`${event}: ${String(err)}`)
  for (const [exitCode, text] of [
    [1, 'ERROR: invalid value "ann@example.com"'],
    [0, 'ann@example.com, not JSON'],
  ] as const) {
    const engine = new Client(() => ({ exitCode, text }))
    const ask = () => serverDigest(engine, 'db', root, never)
    await assert.rejects(answering(ask, 'No.', log, never), refusedAs('database_not_answering'))
  }
  assert.equal(logged.length, 2)
  for (const line of logged) assert.doesNotMatch(line, /ann/)
})

test('a journal mode without a safe middle is seen in the settings of an app', () => {
  const names = (env: Record<string, string>, Cmd: string[] = []) =>
    namesUnsafeJournal({
      ...part('app').original,
      ...{ env: new Map(Object.entries(env)), config: { Cmd } },
    })
  assert.ok(names({ DATABASE_URL: 'file:/data/a.db?_pragma=journal_mode(OFF)' }))
  assert.ok(names({ SQLITE_JOURNAL_MODE: 'memory' }))
  assert.ok(names({}, ['serve', '--db=/a.db?_journal_mode=MEMORY&x=1']))
  assert.ok(!names({ DATABASE_URL: '/data/a.db?journal_mode=WAL', CACHE: 'memory', X: 'off' }))
  assert.ok(!names({ JOURNAL_MODE: '' }, ['off']))
})

test('of the logins a lab names, the one that is shown every database is tried first', async () => {
  const logins = async (kind: 'postgres' | 'mysql' | 'mariadb', env: Record<string, string>) => {
    const database = { id: 'db', env: new Map(Object.entries(env)) }
    const found = await serverLoginsOf(new Engine('/none'), database, kind, never)
    return found.map(login => [login.user, login.password, seesEveryDatabase(login)])
  }
  const app = { MYSQL_DATABASE: 'shop', MYSQL_USER: 'app', MYSQL_PASSWORD: 'a' }
  assert.deepEqual(await logins('mysql', { ...app, MYSQL_ROOT_PASSWORD: 'r' }), [
    ['root', 'r', true],
    ['app', 'a', false],
  ])
  assert.deepEqual(await logins('mariadb', { ...app, MARIADB_ALLOW_EMPTY_ROOT_PASSWORD: '1' }), [
    ['root', '', true],
    ['app', 'a', false],
  ])
  assert.deepEqual(await logins('mysql', app), [['app', 'a', false]])
  const postgres = { POSTGRES_USER: 'app', POSTGRES_PASSWORD: 'a', POSTGRES_ROOT_PASSWORD: 'r' }
  assert.deepEqual(await logins('postgres', postgres), [['app', 'a', true]])
})

test('a SQLite copy with rows in its write-ahead log is read whole, and no reader can lock out another', async t => {
  const dir = scratch(t)
  const live = new DatabaseSync(join(dir, 'live.db'))
  t.after(() => live.close())
  live.exec('PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0')
  live.exec(
    "CREATE TABLE account (id INTEGER PRIMARY KEY, owner TEXT); INSERT INTO account VALUES (1, 'ann')",
  )
  const file = join(dir, 'copy.db')
  for (const side of ['', '-wal']) copyFileSync(join(dir, `live.db${side}`), `${file}${side}`)

  const [read] = databasesIn((await sqliteLines(file, '/data/app.db')).toString().split('\n'))
  assert.deepEqual(read?.tables, [
    { name: 'account', columns: ['id', 'owner'], rows: [['1', 'ann']] },
  ])
  // Bytes 18 and 19 say how a database is written: 2 with a write-ahead log, whose readers can meet a lock; 1 without.
  assert.deepEqual([...readFileSync(file).subarray(18, 20)], [1, 1])
})
