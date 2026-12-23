/**
 * Live-primary parity of every cloned-server engine (hermetic, < 2s, scripted engines of `tests/helpers/`): a clone and
 * the `S_0` restore server start with the settings the live server runs, wherever it got them (PID 1's own flags;
 * PostgreSQL's `config_file` and `postgresql.auto.conf`), and a PID 1 that hides them (`--init`, a supervisor) refuses
 * the freeze. A disposable PostgreSQL server never writes the live WAL archive and never runs a preloaded scheduler.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import {
  freezeServerS0,
  inspectClonedServerSpec,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type {
  ClonedServerAdapter,
  ClonedServerLive,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { MARIADB_ADAPTER, MYSQL_ADAPTER } from '../src/server/runtime/lab/lab-fork-mysql-server.ts'
import { PG_ADAPTER } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { mysqlForkEngine } from './helpers/mysql-fork-server-engine.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'

const NETWORK = 'app-a_default'
const SERVER = { container: 'app-a-db-1', aliases: ['db'] }

type FileSettings = readonly (readonly [string, string])[]

/** One engine's server binary, a live flag of its own, and the scripted container engine around it. */
interface EngineCase {
  readonly adapter: ClonedServerAdapter
  readonly bin: string
  readonly flag: readonly string[]
  readonly engine: (pid1: readonly string[], fileSettings: FileSettings) => ScriptedEngine
}
interface ScriptedEngine {
  readonly answer: (argv: readonly string[]) => string | undefined
  readonly inits: readonly string[][]
}

const mysqlCase = (adapter: ClonedServerAdapter, flavor: 'mysql' | 'mariadb', bin: string) => ({
  adapter,
  bin,
  flag: ['--character-set-server=latin1'],
  engine: (cmdline: readonly string[]): ScriptedEngine => {
    const engine = mysqlForkEngine({ network: NETWORK, servers: [SERVER], flavor, cmdline })
    return { answer: engine.answer, inits: engine.mysqlS0Inits }
  },
})

/** Every cloned-server engine: a new one does not compile until it is proven here. */
const ENGINES: Readonly<Record<ClonedServerLive['engine'], EngineCase>> = {
  postgres: {
    adapter: PG_ADAPTER,
    bin: 'postgres',
    flag: ['-c', 'shared_preload_libraries=auto_explain'],
    engine: (pid1, fileSettings) => {
      const engine = pgForkEngine({ network: NETWORK, servers: [SERVER], fileSettings })
      return {
        answer: argv =>
          argv.at(-1) === '/proc/1/cmdline' ? `${pid1.join('\u0000')}\u0000` : engine.answer(argv),
        inits: engine.s0Inits,
      }
    },
  },
  mysql: mysqlCase(MYSQL_ADAPTER, 'mysql', 'mysqld'),
  mariadb: mysqlCase(MARIADB_ADAPTER, 'mariadb', 'mariadbd'),
}

/** The clone's server command and the `S_0` init's env over a live server started as `pid1`. */
async function cloneAndInit(
  t: TestContext,
  { adapter, engine }: EngineCase,
  pid1: readonly string[],
  fileSettings: FileSettings = [],
) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kfpp-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const scripted = engine(pid1, fileSettings)
  const docker: DockerRunner = async args => {
    const out = scripted.answer(args)
    if (out === undefined && args[0] === 'exec') throw new Error(`exec failed: ${args.join(' ')}`)
    return out ?? ''
  }
  const exec = { run: (argv: readonly string[]) => docker([...argv]) }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const live = adapter.liveOf({
    ...{ engine: adapter.engine, container: SERVER.container, user: 'app', database: 'app' },
    auth: { kind: 'password_env', password: 'pw' },
  })
  const signal = AbortSignal.timeout(5_000)
  const inspected = { live, networkName: NETWORK, fronts: () => [], signal }
  const spec = await inspectClonedServerSpec(adapter, exec, inspected)
  const io = { docker, exec, supervisor }
  await freezeServerS0(adapter, io, { runId: 'run-pid1', spec, identities: [live], signal })
  const [init] = scripted.inits
  assert.ok(init, 'the S_0 init container ran')
  return { command: adapter.serverCommand(spec), initEnv: flagValues(init, '--env').join('\n') }
}

for (const [name, engine] of Object.entries(ENGINES)) {
  test(`${name}: a live server flag rides to the clone and to the S_0 restore server`, async t => {
    const { command, initEnv } = await cloneAndInit(t, engine, [engine.bin, ...engine.flag])
    assert.equal(command.entrypoint, engine.bin)
    assert.deepEqual(command.args.slice(0, engine.flag.length), engine.flag)
    assert.ok(initEnv.includes(engine.flag.at(-1) ?? ''), initEnv)
  })

  test(`${name}: clean twin: a live server without flags adds none to the clone`, async t => {
    const { command, initEnv } = await cloneAndInit(t, engine, [engine.bin])
    const flag = engine.flag.at(-1) ?? ''
    assert.ok(!command.args.includes(flag) && !initEnv.includes(flag))
  })

  for (const wrapper of ['/sbin/docker-init', 'tini', '/usr/bin/supervisord'])
    test(`${name}: a ${wrapper} PID 1 hides the server's flags and refuses the freeze`, async t => {
      const pid1 = [wrapper, '--', engine.bin, ...engine.flag]
      await assert.rejects(cloneAndInit(t, engine, pid1), /PID 1 of app-a-db-1 is/)
    })
}

/** The last value a command line gives each `-c` setting (PostgreSQL: the last one wins). */
const settingsOf = (args: readonly string[]): Map<string, string> =>
  new Map(
    flagValues(args, '-c').map(a => [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)]),
  )

test('postgres: config_file and postgresql.auto.conf settings ride along, under the live flags', async t => {
  const pid1 = ['postgres', '-c', 'config_file=/etc/app/pg.conf', '-c', 'work_mem=8MB']
  const { command, initEnv } = await cloneAndInit(t, ENGINES.postgres, pid1, [
    ['app.greeting', "it's, here"],
    ['max_connections', '300'],
    ['ssl', 'on'],
    ['work_mem', '4MB'],
  ])
  const settings = settingsOf(command.args)
  assert.equal(settings.get('app.greeting'), "it's, here")
  assert.equal(settings.get('max_connections'), '300')
  assert.equal(settings.get('work_mem'), '8MB', 'a command line flag beats the file')
  for (const owned of ['config_file', 'ssl']) assert.ok(!settings.has(owned), owned)
  assert.ok(initEnv.includes('max_connections=300'))
})

test('postgres: neither disposable server archives, replicates or runs a preloaded scheduler', async t => {
  const pid1 = [
    ...['postgres', '-c', 'archive_mode=on', '-c', 'archive_command=cp %p /mnt/wal/%f'],
    ...['--primary-conninfo=host=db-0', '-c', 'shared_preload_libraries=pg_cron,auto_explain'],
  ]
  const { command, initEnv } = await cloneAndInit(t, ENGINES.postgres, pid1, [
    ['archive_library', 'basic_archive'],
    ['restore_command', 'cp /mnt/wal/%f %p'],
    ['shared_preload_libraries', '"$libdir/pg_net", pg_cron'],
  ])
  const settings = settingsOf(command.args)
  assert.equal(settings.get('archive_mode'), 'off')
  for (const off of ['archive_command', 'archive_library', 'restore_command', 'primary_conninfo'])
    assert.equal(settings.get(off), '', off)
  assert.equal(settings.get('shared_preload_libraries'), 'auto_explain')
  assert.ok(!command.args.some(a => a.includes('pg_cron') || a.includes('pg_net')))
  assert.ok(!initEnv.includes('/mnt/wal') && !initEnv.includes('db-0'), initEnv)
  // The offline restore needs the library for the dump's `CREATE EXTENSION`; its launcher runs no job.
  assert.ok(initEnv.includes("'shared_preload_libraries=pg_cron,auto_explain'"), initEnv)
  assert.ok(initEnv.includes("'cron.launch_active_jobs=off'"), initEnv)
})
