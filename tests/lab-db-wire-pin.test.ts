/**
 * The lab DB clients' wire and session custody (`<5s`, no Docker):
 *   1. a persistent read settles only on one whole frame: trailing bytes, a raw NUL or invalid UTF-8 reject it first;
 *   2. every client argv pins UTF-8 (and UTC for Postgres), except the one that reads a server's own settings;
 *   3. each SQLite client rung holds ONE snapshot transaction across a concurrent writer;
 *   4. a caller waiting on another's client probe can abort;
 *   5. read sessions are gone before a warm reset, and before a fork's removal;
 *   6. a fork's MySQL-family clone, whose env attests no root password, still answers whole-lab reads.
 * The container engine is the only fake: a `docker` shim on `PATH` that runs the argv's client on the host, or a
 * scripted child where a test chooses the stdout chunks.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { spawnSync } from 'node:child_process'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { PassThrough } from 'node:stream'
import { after, describe, it, type TestContext } from 'node:test'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { labForkDbSnapshots } from '../src/server/orchestration/run-fork-prewarm.ts'
import {
  createLabDbExecutor,
  type DbReadSessionSpawner,
} from '../src/server/runtime/lab/db-plant-read-session.ts'
import {
  createSqlClient,
  pgServerSettingsRunner,
  sqlRunner,
} from '../src/server/runtime/lab/db-plant-read-session.ts'
import { DRIVERS } from '../src/server/runtime/lab/db-engine/driver.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { openForkLifetime } from '../src/server/runtime/lab/lab-fork-lifetime.ts'
import type { WarmPodResetPort } from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { catalogAnswer } from './helpers/db-row-stream.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-wire-pin-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const live = (): AbortSignal => new AbortController().signal
const auth = { kind: 'password_env', password: 'pw' } as const
const PG = { engine: 'postgres', container: 'app-a-db', user: 'u', database: 'd', auth } as const
const MYSQL = { ...PG, engine: 'mysql' } as const

/** Messages published on `lab.db_read_session.<name>` until the test ends. */
function published(t: TestContext, name: string): unknown[] {
  const seen: unknown[] = []
  const on = (message: unknown): void => void seen.push(message)
  subscribe(`lab.db_read_session.${name}`, on)
  t.after(() => void unsubscribe(`lab.db_read_session.${name}`, on))
  return seen
}

/** An executor whose persistent child answers each frame with exactly the chunks `answer(sentinel)` names. */
function scripted(t: TestContext, answer: (sentinel: string) => readonly Buffer[]) {
  const spawned: string[][] = []
  const oneShot: string[][] = []
  const lifetime = new AbortController()
  t.after(() => lifetime.abort(new Error('test over')))
  const readSession: DbReadSessionSpawner = {
    lifetimeSignal: lifetime.signal,
    spawn: (_host, argv) => {
      spawned.push([...argv])
      const stdio = {
        stdin: new PassThrough(),
        stdout: new EventEmitter(),
        stderr: new PassThrough(),
      }
      const child = Object.assign(new EventEmitter(), stdio)
      stdio.stdin.on('data', (frame: Buffer) => {
        const [sentinel] = /__KOVO_DB_READ_END_[0-9a-f]{32}__/.exec(frame.toString()) ?? []
        for (const chunk of answer(sentinel ?? assert.fail('no sentinel')))
          stdio.stdout.emit('data', chunk)
      })
      const killGroup = async (): Promise<void> => void child.emit('close', null, 'SIGKILL')
      return { child: child as unknown as ChildProcess, killGroup }
    },
  }
  const executor: DbPlantExecutor = {
    run: async argv => {
      oneShot.push([...argv])
      return ''
    },
    readSession,
  }
  return { executor, spawned, oneShot }
}

describe('a persistent read settles only on one whole frame', () => {
  it('bytes past the sentinel, a raw NUL and invalid UTF-8 reject the query, and the next one respawns', async t => {
    const bad: readonly (readonly [string, (end: string) => Buffer, RegExp])[] = [
      ['trailing bytes', end => Buffer.from(`row\n${end}\nstray`), /protocol_invalid: .*past/],
      ['raw NUL', end => Buffer.from(`a\0b\n${end}\n`), /protocol_invalid: raw NUL/],
      [
        'invalid UTF-8',
        end => Buffer.concat([Buffer.from([0x80, 0xff]), Buffer.from(`\n${end}\n`)]),
        /protocol_invalid: not UTF-8/,
      ],
    ]
    const frames = published(t, 'strict_frames')
    for (const [what, bytes, why] of bad) {
      let first = true
      const s = scripted(t, end => {
        const out = first ? bytes(end) : Buffer.from(`ok\n${end}\n`)
        first = false
        return [out]
      })
      const run = sqlRunner(PG, s.executor)
      await assert.rejects(run('SELECT 1', 'read', live()), why, what)
      assert.equal(await run('SELECT 1', 'read', live()), 'ok\n', what)
      assert.equal(s.spawned.length, 2, what)
    }
    assert.equal(frames.length, bad.length, 'only the whole frames count')
  })

  it('any split point yields the same text, a forged marker is data, and an empty answer is empty', async t => {
    const body = '\ufeff["日本","__KOVO_DB_READ_END_0__\\n"]\n'
    let at = 0
    const s = scripted(t, end => {
      const all = Buffer.from(`${body}${end}\n`)
      return [all.subarray(0, at), all.subarray(at)]
    })
    const run = sqlRunner(PG, s.executor)
    const length = Buffer.byteLength(body) + 54
    for (at = 0; at <= length; at++) assert.equal(await run('Q', 'read', live()), body, `at ${at}`)
    assert.equal(s.spawned.length, 1)

    const single = scripted(t, end => [...Buffer.from(`${end}\n`)].map(b => Buffer.from([b])))
    assert.equal(await sqlRunner(PG, single.executor)('Q', 'read', live()), '')
  })

  it('a multi-megabyte answer in small chunks arrives whole', async t => {
    const body = `${'["row","値"]\n'.repeat(200_000)}`
    const s = scripted(t, end => {
      const all = Buffer.from(`${body}${end}\n`)
      const chunks: Buffer[] = []
      for (let i = 0; i < all.length; i += 1021) chunks.push(all.subarray(i, i + 1021))
      return chunks
    })
    assert.ok((await sqlRunner(PG, s.executor)('Q', 'read', live())) === body)
  })
})

describe('every client argv pins its wire', () => {
  it('Postgres reads UTF-8 / UTC and MySQL utf8mb4, one-shot and persistent; never PGOPTIONS', async t => {
    const s = scripted(t, end => [Buffer.from(`${end}\n`)])
    for (const conn of [PG, MYSQL]) {
      const run = sqlRunner(conn, s.executor)
      await run('SELECT 1', 'read', live())
      await run('DELETE FROM t', 'write', live())
    }
    const argvs = [...s.spawned, ...s.oneShot.filter(a => a.at(-1) !== '--version')]
    assert.equal(argvs.length, 4)
    for (const argv of argvs) {
      const pins = argv.includes('psql')
        ? ['PGCLIENTENCODING=UTF8', 'PGTZ=UTC']
        : ['--default-character-set=utf8mb4']
      for (const pin of pins) assert.ok(argv.includes(pin), argv.join(' '))
      assert.ok(!argv.join(' ').includes('PGOPTIONS'))
    }
  })

  it("a read of the server's own settings carries no pin that would hide the configured value", async t => {
    const s = scripted(t, () => [])
    await pgServerSettingsRunner(PG, s.executor)('SHOW TimeZone', 'read', live())
    assert.deepEqual(s.oneShot[0]?.slice(0, 5), [
      'exec',
      '--env',
      'PGPASSWORD=pw',
      'app-a-db',
      'psql',
    ])
  })
})

const shimOf = (ctx: string) => `#!/bin/sh
verb=$1
while [ $# -gt 0 ]; do case "$1" in sqlite3|python3|node) break;; esac; shift; done
client=$1; [ "$verb" = run ] && client=helper
case " $(cat '${ctx}/present') " in *" $client "*) ;; *) echo "$client: not found" >&2; exit 127;; esac
"$@"
code=$?
echo "exit $client" >> '${ctx}/log'
exit $code
`

/** A `docker` on `PATH` whose containers ship only `present`, logging each client that exits on its own. */
function engineShim(present: string) {
  const ctx = mkdtempSync(join(dir, 'shim-'))
  mkdirSync(join(ctx, 'bin'))
  writeFileSync(join(ctx, 'bin', 'docker'), shimOf(ctx), { mode: 0o755 })
  writeFileSync(join(ctx, 'present'), present)
  writeFileSync(join(ctx, 'log'), '')
  const env = {
    PATH: `${join(ctx, 'bin')}${delimiter}${process.env.PATH ?? ''}`,
    DOCKER_HOST: 'unix:///nonexistent/engine.sock',
  }
  return { env, exits: () => readFileSync(join(ctx, 'log'), 'utf8').split('\n').slice(0, -1) }
}

let files = 0
function seeded(): string {
  const file = join(dir, `db-${++files}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(
    "PRAGMA journal_mode = WAL; CREATE TABLE t (id INTEGER PRIMARY KEY, v); INSERT INTO t VALUES (1, '日本')",
  )
  db.close()
  return file
}

function write(file: string, sql: string): void {
  const db = new DatabaseSync(file)
  db.exec(sql)
  db.close()
}

const hostHas = (cmd: string, ...args: string[]): boolean => spawnSync(cmd, args).status === 0
const python = hostHas('python3', '-I', '-c', 'import sqlite3')
const RUNGS = [
  ['sqlite3', hostHas('sqlite3', '-version')],
  ['python3', python],
  ['node', true],
  ['helper', python],
] as const

describe('every SQLite client rung holds a real snapshot transaction', () => {
  for (const [client, available] of RUNGS)
    it(client, { skip: !available && `no host ${client}` }, async t => {
      const file = seeded()
      const lifetime = new AbortController()
      t.after(() => lifetime.abort(new Error('test over')))
      const opened = published(t, 'sqlite_tx_snapshots')
      const conn = { engine: 'sqlite', container: 'app-a', file } as const
      const executor = createLabDbExecutor(engineShim(client).env, lifetime.signal)
      const sql = createSqlClient(conn, executor)
      const count = 'SELECT count(*) FROM t'
      const seen = await sql.readSnapshot(live(), async run => {
        const before = await run(count, 'read', live())
        write(file, "INSERT INTO t VALUES (2, X'00FF')")
        return [before, await run(count, 'read', live())]
      })
      assert.deepEqual(seen, ['1\n', '1\n'])
      assert.equal(opened.length, 1)
      assert.equal(await sql.run(count, 'read', live()), '2\n', 'the next read sees the write')
      // U+2028 is a line break to some readers, never to the frame.
      assert.equal(
        await sql.run("SELECT v, '\u2028' FROM t WHERE id = 1", 'read', live()),
        '日本|\u2028\n',
      )
      if (client !== 'sqlite3')
        assert.equal(await sql.run('SELECT v, NULL FROM t WHERE id = 2', 'read', live()), '00ff|\n')
      await assert.rejects(sql.run('DELETE FROM t', 'read', live()), /read-?only/)
      assert.equal(await sql.run(count, 'read', live()), '2\n')
    })

  it('a declared one-shot executor refuses a snapshot; a hermetic stub still answers it', async () => {
    const run = async (): Promise<string> => 'x\n'
    const startup = { run, readSession: { kind: 'startup_one_shot' } } as const
    const body = (sql: (q: string, a: 'read', s: AbortSignal) => Promise<string>) =>
      sql('SELECT 1', 'read', live())
    for (const conn of [
      PG,
      { engine: 'sqlite', container: 'app-a', file: '/data/a.db' } as const,
    ]) {
      const client = createSqlClient(conn, startup)
      assert.equal(await client.run('SELECT 1', 'read', live()), 'x\n')
      await assert.rejects(client.readSnapshot(live(), body), /startup_one_shot/)
      assert.equal(
        await createSqlClient(conn, { run, readSession: HERMETIC_READS }).readSnapshot(
          live(),
          body,
        ),
        'x\n',
      )
    }
  })
})

it("a caller waiting on another caller's client probe aborts at once", async () => {
  const gate = Promise.withResolvers<string>()
  const conn = { engine: 'sqlite', container: 'app-a', file: '/data/a.db' } as const
  const run = sqlRunner(conn, { run: () => gate.promise, readSession: HERMETIC_READS })
  const probing = run('SELECT 1', 'read', live())
  const waiter = new AbortController()
  const waiting = run('SELECT 2', 'read', waiter.signal)
  waiter.abort(new Error('caller left'))
  await assert.rejects(waiting, /caller left/)
  gate.resolve('1\n')
  assert.equal(await probing, '1\n')
})

/** Fork snapshot ports read the process's own environment: point it at `env` until the test ends. */
function useEnv(t: TestContext, env: Readonly<Record<string, string>>): void {
  for (const [name, value] of Object.entries(env)) {
    const before = process.env[name]
    process.env[name] = value
    t.after(() => {
      if (before === undefined) delete process.env[name]
      else process.env[name] = before
    })
  }
}

describe('read sessions are gone before their database is reset or removed', () => {
  it('a fork removal waits for its clients to exit on their own', async t => {
    const shim = engineShim('node')
    useEnv(t, shim.env)
    const drained = published(t, 'drained_before_reset')
    let atReap: string[] = []
    const lifetime = openForkLifetime('fork-1', async () => {
      atReap = shim.exits()
      return { kind: 'gone', faults: [] }
    })
    const conn = { engine: 'sqlite', container: 'fork-db', file: seeded() } as const
    const port = labForkDbSnapshots([conn], lifetime)
    assert.ok(port.kind === 'bound')
    assert.equal((await port.digestScope(live())).kind, 'attested')
    const probes = shim.exits().length
    await port.drainSessions('all')
    assert.equal(shim.exits().length, probes + 2, 'the read and the snapshot client both exited')
    assert.deepEqual(drained, [{ children: 2 }])
    assert.equal((await port.digestScope(live())).kind, 'attested', 'a later read spawns afresh')
    assert.deepEqual(await lifetime.close(), { kind: 'gone', faults: [] })
    assert.equal(drained.length, 2, 'the teardown drained before it reaped')
    assert.ok(atReap.length >= probes + 2)
  })

  it('a drifted explore round is reset only once its clients exited', async t => {
    const shim = engineShim('node')
    useEnv(t, shim.env)
    const drained = published(t, 'drained_before_reset')
    const file = seeded()
    const server = createServer((_req, res) => {
      write(file, 'INSERT INTO t VALUES (9, 9)')
      res.end('{}')
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    const drainsAtReset: number[] = []
    const client = ['mariadb']
    const warmReset: WarmPodResetPort = {
      kind: 'bound',
      run: async () =>
        `2026-12-24 10:00:00.000001\t1\tQuery\t${Buffer.from('SELECT 1').toString('hex')}\n`,
      sidecars: [
        {
          kind: 'cloned_db',
          engine: 'mariadb',
          restore: {
            kind: 'frozen_s0',
            resetToTemplate: async () => {
              drainsAtReset.push(drained.length)
              write(file, 'DELETE FROM t WHERE id = 9')
            },
          },
          journal: {
            kind: 'journal_attested',
            journal: { engine: 'mariadb', container: 'fork-db', client },
          },
        },
      ],
    }
    const forkId = 'kovo_fork_0000000000000001'
    const lifetime = openForkLifetime(forkId, async () => ({ kind: 'gone', faults: [] }))
    const conn = { engine: 'sqlite', container: 'fork-db', file } as const
    const forkUniverse: ProveForkUniversePort = {
      kind: 'bound',
      port: {
        forkability: forkableAtS0,
        fork: async () => ({
          kind: 'forked',
          fork: {
            forkId,
            origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
            fsSentinel: { kind: 'not_armed' },
            dbSnapshots: labForkDbSnapshots([conn], lifetime),
            ...{ ...FRESH_FORK_POD, warmReset },
            ...FORK_IDLE,
            dispose: async () => void (await lifetime.close()),
          },
        }),
      },
    }
    const counters: string[] = []
    const origin = 'http://127.0.0.1:4021'
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      forkUniverse,
      runId: 'wire-pin',
      targetOrigin: origin,
      allowedOrigins: [origin],
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      onCounter: name => void counters.push(name),
      send: async (_persona, req, signal) => {
        const url = new URL(req.url)
        const dial = `${req.forkDial?.loopbackOrigin ?? url.origin}${url.pathname}`
        const res = await fetch(dial, { method: req.method, signal })
        return { status: res.status, headers: {}, body: await res.text() }
      },
    })
    const caller: RuntimeRoundCaller = {
      ...{ kind: 'swarm_worker', workerId: 'w1', refusedWrites: { refusedWrite: () => {} } },
      signal: live(),
      sessionEnd: live(),
    }
    const script = "return (await kovo.http('alice', { method: 'GET', url: '/me' })).status"
    const out = await host.runExploreScript({ script, timeoutMs: 4_000, caller }, caller.signal)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    await host.closeExploreForks()
    assert.deepEqual(drainsAtReset, [1], String(counters))
    assert.ok(counters.includes('coding_prove.fork.explore_pod_reset'), String(counters))
  })
})

/**
 * A `docker` on `PATH` holding one MySQL-family clone as `clonedServerRunArgs` starts it (no `--env`): its app login
 * sees one database, whose `notes` table is empty. Every statement not scripted answers no row.
 */
const cloneShimOf = (engine: 'mysql' | 'mariadb', listingFails: boolean): string => {
  const { reads } = DRIVERS[engine].catalog
  const columnsSql = reads.kind === 'any_release' ? reads.reads.columns.sql : assert.fail('reads')
  const id = { t: 'notes', c: 'id', ty: 'int', cls: 'signed_int', fill: 'required' }
  const answers = { [columnsSql]: catalogAnswer(engine, columnsSql, { columns: [id] }) }
  return `#!${process.execPath}
const argv = process.argv.slice(2)
const answers = ${JSON.stringify(answers)}
const reply = sql => {
  if (${listingFails} && sql.includes('information_schema.SCHEMATA')) {
    process.stderr.write('ERROR 1045 (28000)')
    process.exit(1)
  }
  process.stdout.write(answers[sql] ?? '')
}
const oneShot = argv.find(a => a.startsWith('--execute='))
if (argv[0] === 'inspect') process.stdout.write(JSON.stringify(['/fork-db', ['PATH=/usr/bin'], '/', [], {}]))
else if (argv.at(-1) === '--version') process.stdout.write('client 1.0')
else if (oneShot) reply(oneShot.slice('--execute='.length))
else {
  let held = []
  require('node:readline').createInterface({ input: process.stdin }).on('line', line => {
    const end = /^SELECT '(__KOVO_DB_READ_END_.*)';$/.exec(line)
    if (end === null) return void held.push(line)
    reply(held.filter(l => l !== ';').join('\\n'))
    held = []
    process.stdout.write(end[1] + '\\n')
  })
}
`
}

describe("a fork's MySQL-family clone attests no root password", () => {
  const cloneEnv = (engine: 'mysql' | 'mariadb', listingFails = false) => {
    const bin = mkdtempSync(join(dir, 'clone-'))
    writeFileSync(join(bin, 'docker'), cloneShimOf(engine, listingFails), { mode: 0o755 })
    return {
      PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
      DOCKER_HOST: 'unix:///nonexistent/engine.sock',
    }
  }
  const forkPort = (t: TestContext, engine: 'mysql' | 'mariadb') => {
    const lifetime = openForkLifetime('fork-1', async () => ({ kind: 'gone', faults: [] }))
    t.after(() => lifetime.close())
    const port = labForkDbSnapshots([{ ...MYSQL, engine, container: 'fork-db' }], lifetime)
    return port.kind === 'bound' ? port : assert.fail('unbound')
  }

  for (const engine of ['mysql', 'mariadb'] as const)
    it(`${engine}: the fork's digest and addressed-row reads answer; the same server read live refuses`, async t => {
      const signal = live()
      const env = cloneEnv(engine)
      useEnv(t, env)
      const port = forkPort(t, engine)
      const digest = await port.digestScope(signal)
      assert.equal(digest.kind, 'attested', JSON.stringify(digest))
      const located = await port.locateAddressedRows(['1'], signal)
      assert.notEqual(located.kind, 'refused', JSON.stringify(located))

      const lifetime = new AbortController()
      t.after(() => lifetime.abort(new Error('test over')))
      const conns = [{ ...MYSQL, engine, container: 'fork-db' }]
      const unforked = bindLabDbSnapshotPort({
        exec: createLabDbExecutor(env, lifetime.signal),
        connections: async () => ({ conns, gaps: [] }),
      })
      const refused = unforked.kind === 'bound' ? await unforked.digestScope(signal) : assert.fail()
      assert.ok(refused.kind === 'unattested' && refused.reason === 'database_unverified')
      assert.match(refused.detail, /^app_login_only: /)
    })

  it('clean twin: a clone whose databases cannot be listed still attests nothing', async t => {
    useEnv(t, cloneEnv('mysql', true))
    const digest = await forkPort(t, 'mysql').digestScope(live())
    assert.equal(digest.kind === 'unattested' && digest.reason, 'lab_db_discovery_failed')
  })
})
