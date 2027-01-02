/**
 * What the lab copy gate makes of an engine that says no, that does not answer, or that has no such thing: each is told apart from
 * the others, and from a database that says no. Without an engine: a fake one gives the answers.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { RequestListener } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { isCopyId, isLabName } from '../src/domain/lab-copies.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { readCopy } from '../src/server/runtime/lab-copy-gate/copy.ts'
import type { Copy } from '../src/server/runtime/lab-copy-gate/copy.ts'
import { Engine, ifThere } from '../src/server/runtime/lab-copy-gate/engine.ts'
import { LabCopyGate } from '../src/server/runtime/lab-copy-gate/gate.ts'
import { Journal } from '../src/server/runtime/lab-copy-gate/journal.ts'
import type { Original } from '../src/server/runtime/lab-copy-gate/original.ts'
import { Workshop } from '../src/server/runtime/lab-copy-gate/workshop.ts'
import { fromTest } from './helpers/disposable.ts'
import { assertFault, assertRefused } from './helpers/lab-copy-ends.ts'

const never = new AbortController().signal
const [APP, DB] = ['a', 'b'].map(char => char.repeat(64)) as [string, string]
const lab = 'app-a'
if (!isLabName(lab)) throw new Error('no name of a lab')

/** One frame of an exec's output. */
function frame(text: string): Buffer {
  const head = Buffer.alloc(8)
  head[0] = 1
  head.writeUInt32BE(Buffer.byteLength(text), 4)
  return Buffer.concat([head, Buffer.from(text)])
}

/** A tar of one SQLite file. */
function tarOf(name: string): Buffer {
  const head = Buffer.alloc(512)
  head.write(name, 0)
  head.write('00000000020', 124)
  head.write('0', 156)
  const body = Buffer.alloc(512)
  body.write('SQLite format 3\0', 'latin1')
  return Buffer.concat([head, body, Buffer.alloc(1024)])
}

/** What a container is to the engine: it runs unless `paused`. */
const described = (id: string, env: readonly string[], volume: string, paused: boolean) => ({
  ...{ Id: id, SizeRw: 0, State: { Running: true, Paused: paused, Pid: 7, StartedAt: 'now' } },
  ...{ Config: { Env: env }, HostConfig: { NetworkMode: 'lab' } },
  Mounts: [{ Type: 'volume', Name: volume, Destination: '/data', RW: true }],
})

/** Freezes a lab on an engine where `over` answers the calls it knows; the rest goes well. Answers the kind, and the log. */
async function frozenOn(
  t: TestContext,
  database: readonly string[] | null,
  over: (call: string, ...args: Parameters<RequestListener>) => boolean,
) {
  const dir = mkdtempSync(join(tmpdir(), 'copy-faults-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const recordFile = join(dir, 'labs.json')
  const services = database === null ? [] : [DB]
  const recorded = { lab, app: { container: APP, port: 3000 }, services, kovo: [] }
  writeFileSync(recordFile, JSON.stringify({ version: 1, labs: [recorded] }))
  const socketPath = join(dir, 'engine.sock')
  const paused = new Set<string>()
  const answer: RequestListener = (request, response) => {
    const url = new URL(request.url ?? '', 'http://engine')
    const call = `${request.method} ${url.pathname.slice('/v1.45/'.length)}`
    if (over(call, request, response)) return
    request.resume()
    const [, kind, name = '', verb] = call.split(/[ /]/)
    if (verb === 'pause') paused.add(name)
    if (verb === 'unpause') paused.delete(name)
    const json = (value: unknown): void => void response.end(JSON.stringify(value))
    if (kind === 'volumes') return json({ Driver: 'local', Options: null })
    if (kind === 'exec') return verb === 'start' ? response.end(frame('1')) : json({ ExitCode: 0 })
    if (verb === 'exec') return json({ Id: 'one' })
    if (verb === 'stats') return json({ memory_stats: { usage: 1 } })
    if (verb === 'archive' && request.method === 'GET')
      return response.end(
        tarOf(url.searchParams.get('path')?.endsWith('-wal') ? 'w' : 'data/app.db'),
      )
    if (verb === 'export') return response.end(Buffer.alloc(1024))
    if (name === 'json') return json([])
    json(
      described(
        name,
        name === DB ? (database ?? []) : [],
        `of-${name.slice(0, 1)}`,
        paused.has(name),
      ),
    )
  }
  await listenDisposable(fromTest(t), answer, { socketPath })
  const logged: string[] = []
  const gate = new LabCopyGate({
    ...{ socketPath, recordFile, stateDir: dir, helperImage: 'helper', reachNetwork: 'reach' },
    ...{ egressProgram: '', freeMemory: () => Infinity, freeDisk: () => Infinity },
    log: (event, err) => void logged.push(`${event}: ${String(err)}`),
  })
  const body = JSON.stringify({ kind: 'freeze', lab })
  const said = await gate.answer(
    body,
    never,
    () => {},
    async () => {},
  )
  assert.equal(paused.size, 0, 'the lab goes on')
  return { kind: (JSON.parse(String(said)) as { kind: string }).kind, logged }
}

/** Reads a copy whose app has one SQLite file, on an engine that says no where `no` has a status and words for it. */
async function readOn(
  t: TestContext,
  database: Copy['database'],
  no: (call: string) => readonly [number, string] | null,
) {
  const dir = mkdtempSync(join(tmpdir(), 'copy-faults-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const socketPath = join(dir, 'engine.sock')
  const answer: RequestListener = (request, response) => {
    const url = new URL(request.url ?? '', 'http://engine')
    const call = `${request.method} ${url.pathname.slice('/v1.45/'.length)}`
    request.resume()
    const refusal = no(call)
    if (refusal !== null) return response.writeHead(refusal[0]).end(refusal[1])
    if (call.endsWith('/start') && call.includes(' exec/')) return response.end()
    if (call.endsWith('/export')) return response.end(tarOf('data/app.db'))
    if (call.startsWith('GET ') && call.endsWith('/archive')) return response.end(tarOf('app.db'))
    response.end('{"Id":"one","ExitCode":0,"State":{"Running":true}}')
  }
  await listenDisposable(fromTest(t), answer, { socketPath })
  const shop = new Workshop(new Engine(socketPath), new Journal(dir), {
    ...{ gate: 'reach', helperImage: 'helper', log: () => {}, stopping: never },
  })
  const id = 'ab'.repeat(16)
  if (!isCopyId(id) || !isLabName(lab)) throw new Error('no ids of the gate')
  const original: Original = {
    ...{ part: 'app', id: APP, run: '1', config: {}, hostConfig: {}, aliases: [], mounts: [] },
    ...{ env: new Map([['DB', '/data/app.db']]), inMemory: [] },
  }
  const startedAs = { original, image: 'image', mounts: [] }
  return readCopy(
    shop,
    { owner: { lab, id }, app: APP, startedAs, database },
    async () => {},
    never,
  )
}

for (const [env, client] of [
  [['POSTGRES_PASSWORD=p'], 'psql'],
  [['MYSQL_ROOT_PASSWORD=r', 'MYSQL_DATABASE=app', 'MYSQL_USER=u', 'MYSQL_PASSWORD=p'], 'mysql'],
] as const)
  for (const fault of ['says no', 'does not answer'] as const)
    test(`an engine that ${fault} is not taken for a database that does not answer (${client})`, async t => {
      let asked = 0
      const { kind, logged } = await frozenOn(t, env, (call, _request, response) => {
        if (call !== `POST containers/${DB}/exec`) return false
        asked += 1
        if (fault === 'does not answer') response.destroy()
        else response.writeHead(500).end('of the engine')
        return true
      })
      assert.equal(kind, 'engine_error')
      assert.ok(asked <= 2, 'no other login is tried on an engine that fails')
      assert.match(logged.join('\n'), /^request_failed: .*(of the engine|hang up)/)
    })

/** What Docker 29 answers to a command for a container that does not run. */
const DEAD = [
  ['stopped', 409, '{"message":"container b is not running"}'],
  ['is gone', 404, '{"message":"No such container: b"}'],
] as const

for (const [how, status, said] of DEAD) {
  test(`a lab whose database container ${how} has a database that does not answer`, async t => {
    const { kind, logged } = await frozenOn(
      t,
      ['POSTGRES_PASSWORD=p'],
      (call, _request, response) => {
        if (call !== `POST containers/${DB}/exec`) return false
        response.writeHead(status).end(said)
        return true
      },
    )
    assert.equal(kind, 'database_not_answering')
    assert.match(logged.join('\n'), new RegExp(`^database_not_answering: .*: ${status} `))
  })

  test(`a copy whose database container ${how} has a database that does not answer`, async t => {
    const login = { engine: 'postgres', user: 'app', database: 'app', password: null } as const
    const database = { kind: 'server', container: DB, login } as const
    const end = await readOn(t, database, call =>
      call === `POST containers/${DB}/exec` ? [status, said] : null,
    )
    assertRefused(end, 'database_not_answering')
  })

  test(`a reader of the gate that ${how} says nothing about the SQLite file of a copy`, async t => {
    let asked = 0
    const end = await readOn(t, { kind: 'sqlite' }, call => {
      if (!call.endsWith('-reader/exec')) return null
      asked += 1
      // The first one makes its folders.
      return asked > 1 ? [status, said] : null
    })
    assert.equal(asked, 2)
    assertFault(end, status === 404 ? 'missing' : 'said_no', new RegExp(`: ${status} `))
  })
}

test('a database client that fails is still a database that does not answer', async t => {
  const { kind } = await frozenOn(t, ['POSTGRES_PASSWORD=p'], (call, _request, response) => {
    if (call !== 'GET exec/one/json') return false
    response.end('{"ExitCode":2}')
    return true
  })
  assert.equal(kind, 'database_not_answering')
})

/** Freezes a lab with a SQLite file whose `-wal` is there. */
const withWal = (t: TestContext, onPut: number) => {
  const puts: string[] = []
  const reader = frozenOn(t, null, (call, request, response) => {
    if (!call.startsWith('PUT ') || !call.includes('-reader/')) return false
    request.resume().on('end', () => {
      puts.push(call)
      response
        .writeHead(puts.length === onPut ? 404 : 200)
        .end(puts.length === onPut ? 'no such container' : '')
    })
    return true
  })
  return reader.then(end => ({ ...end, puts }))
}

test('a reader that is gone when it is given a write-ahead log is not taken for a database without one', async t => {
  const { kind, logged, puts } = await withWal(t, 2)
  assert.equal(puts.length, 2, 'the log is not left out while the rest goes on')
  assert.equal(kind, 'engine_error')
  assert.match(logged.join('\n'), /request_failed: .*no such container/)
})

/** An engine where every exec is `started` as the test says. */
async function startingWith(t: TestContext, started: RequestListener): Promise<Engine> {
  const dir = mkdtempSync(join(tmpdir(), 'copy-faults-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const socketPath = join(dir, 'engine.sock')
  const answer: RequestListener = (request, response) =>
    request.url?.endsWith('/start')
      ? started(request, response)
      : void response.end('{"Id":"one","ExitCode":0}')
  await listenDisposable(fromTest(t), answer, { socketPath })
  return new Engine(socketPath)
}

test('an output the engine breaks off is unanswered, and one its taker does not want is an error of the taker', async t => {
  const broken = await startingWith(t, (_request, response) => {
    response.write(frame('a'), () => response.destroy())
  })
  const command = { cmd: ['x'], env: [] }
  assertFault(await broken.run('db', command, () => {}, never), 'unanswered', /aborted/)

  const open = await startingWith(t, (_request, response) => void response.write(frame('a')))
  const unwanted = (): never => {
    throw new Error('not wanted')
  }
  await assert.rejects(open.run('db', command, unwanted, never), /not wanted/)
  const later = (): Promise<never> => Promise.reject(new Error('not wanted later'))
  await assert.rejects(open.run('db', command, later, never), /not wanted later/)

  const gone = new AbortController()
  const cut = open.run('db', command, () => gone.abort(new Error('hung up')), gone.signal)
  await assert.rejects(cut, /hung up/)
})

test('a thing is missing only when the engine says so', async t => {
  const answers = [404, 409, 0]
  const engine = await startingWith(t, (_request, response) => {
    const status = answers.shift() ?? 0
    if (status === 0) response.destroy()
    else response.writeHead(status).end('said')
  })
  const command = { cmd: ['x'], env: [] }
  const ends = []
  for (let at = 0; at < 3; at += 1) ends.push(await engine.exec('db', command, never))
  const [missing, no, silent] = ends
  assert.ok(missing && no && silent)
  assertFault(missing, 'missing', /: 404 said$/)
  assertFault(no, 'said_no', /: 409 said$/)
  assertFault(silent, 'unanswered', /hang up/)
  assert.deepEqual(ifThere(missing), ok(null))
  assert.deepEqual([ifThere(no), ifThere(silent)], [no, silent])
})
