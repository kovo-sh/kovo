/**
 * Proof (P1 candidate 13, engine parity): a live PostgreSQL server started as
 * `postgres -c shared_preload_libraries=<lib>` must keep that server flag on its per-fork clone AND on the `S_0` init
 * container's restore server (a dump with `CREATE EXTENSION <lib>` and `ON_ERROR_STOP=1` otherwise aborts the freeze).
 * The MySQL adapter carries PID 1's own flags over (`cloneServerArgs`); the PostgreSQL adapter must reach parity.
 * Hermetic (< 1s): the scripted engine of `tests/helpers/pg-fork-server-engine.ts`, plus PID 1's cmdline.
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
import { PG_ADAPTER } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import type { PgLiveConnection } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { pgForkEngine } from './helpers/pg-fork-server-engine.ts'

const LIVE_NET = 'app-a_default'
const LIVE: PgLiveConnection = {
  engine: 'postgres',
  container: 'app-a-db-1',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'pw' },
}
const PRELOAD = 'shared_preload_libraries=pg_cron'

/** The live server's own PID 1 flags and settings, as `/proc/1/cmdline` and `SHOW` attest them. */
function pid1Answer(argv: readonly string[], pid1: readonly string[]): string | undefined {
  if (argv.includes('/proc/1/cmdline')) return `${pid1.join('\u0000')}\u0000`
  if (argv.includes('--command=SHOW shared_preload_libraries'))
    return pid1.includes(PRELOAD) ? 'pg_cron\n' : '\n'
  return undefined
}

function harness(t: TestContext, pid1: readonly string[]) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kfpp-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const engine = pgForkEngine({
    network: LIVE_NET,
    servers: [{ container: LIVE.container, aliases: ['db'] }],
  })
  const answer = (argv: readonly string[]): string | undefined =>
    pid1Answer(argv, pid1) ?? engine.answer(argv)
  const docker: DockerRunner = async args => answer(args) ?? ''
  const exec = { run: async (argv: readonly string[]) => answer(argv) ?? '' }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  return { io: { docker, exec, supervisor }, engine }
}

async function cloneAndInit(t: TestContext, pid1: readonly string[]) {
  const h = harness(t, pid1)
  const spec = await inspectClonedServerSpec(PG_ADAPTER, h.io.exec, {
    live: LIVE,
    networkName: LIVE_NET,
    fronts: () => [],
    signal: AbortSignal.timeout(5_000),
  })
  await freezeServerS0(PG_ADAPTER, h.io, {
    runId: 'run-pid1',
    spec,
    identities: [LIVE],
    signal: AbortSignal.timeout(5_000),
  })
  const [init] = h.engine.s0Inits
  assert.ok(init, 'the S_0 init container ran')
  return { command: PG_ADAPTER.serverCommand(spec), init }
}

test('a live `postgres -c shared_preload_libraries=...` keeps the flag on its clone and its S_0 restore', async t => {
  const { command, init } = await cloneAndInit(t, ['postgres', '-c', PRELOAD])
  assert.ok(
    command.args.includes(PRELOAD),
    `clone serverCommand drops the live PID 1 flag: ${JSON.stringify(command.args)}`,
  )
  assert.ok(
    init.some(arg => arg.includes(PRELOAD) || arg.includes('pg_cron')),
    'the S_0 init restore server starts without the live shared_preload_libraries',
  )
})

test('clean twin: a live server without extra PID 1 flags keeps the fixed clone command', async t => {
  const { command } = await cloneAndInit(t, ['postgres'])
  assert.ok(!command.args.some(arg => arg.includes('shared_preload_libraries')))
  assert.deepEqual(command.args.slice(-2), ['-c', 'listen_addresses=*'])
})
