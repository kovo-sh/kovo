/**
 * What a disposable fork attests about itself: the statements its own cloned server ran, bracketed around one probe, and
 * what code inside a cold container fork left behind (`lab-fork-statement-journal.ts`, `lab-fork-journal-binding.ts`,
 * `lab-fork-cold-witness.ts`).
 *
 * The loopback cases always run: the engine is the only fake, and the witness sink is its real script in a local process.
 * The container cases run every exported in-container command on the real images, the canary plant's grants included.
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image FAILS them (never pulled).
 * @landing-docker-images postgres:16-alpine postgres:16 mysql:8.4.2 node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import type { ForkStatementJournalSpec } from '../src/server/core/ports/guest-witness-ports.ts'
import { DEFAULT_UNPRIVILEGED_LAB_USER, LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import type { ForkIo, ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { bindColdDockerWitness } from '../src/server/runtime/lab/lab-fork-cold-witness.ts'
import { bindForkStatementJournals } from '../src/server/runtime/lab/lab-fork-journal-binding.ts'
import { openForkLifetime } from '../src/server/runtime/lab/lab-fork-lifetime.ts'
import {
  clonePgServerArgs,
  pgStatementCsvlogPath,
  pgStatementJournalArgs,
} from '../src/server/runtime/lab/lab-fork-pg-flags.ts'
import type { ForkSentinelMount } from '../src/server/runtime/lab/lab-fork-shared-mounts.ts'
import {
  openForkStatementBracket,
  pgCsvlogTrustOf,
} from '../src/server/runtime/lab/lab-fork-statement-journal.ts'
import type { ForkStatementRead } from '../src/server/runtime/lab/lab-fork-statement-journal.ts'
import {
  plantSqlCanary,
  readSqlCanaryCell,
} from '../src/server/runtime/lab/lab-sql-canary-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { ProveStatementJournalPort } from '../src/server/verify/coding-prove/prove-statement-probe.ts'
import { kovoOwned } from './helpers/owner-labels.ts'
import { fencedCsvlogRun } from './helpers/pg-journal-fence.ts'
import { startForTest } from './helpers/spawn-async.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const NO_SIGNAL = new AbortController().signal
const DATA = '/var/lib/postgresql/data'
const PG = {
  ...{ kind: 'postgres', container: 'kovo-lab-forkpg-a', dataDirectory: DATA },
  superuserRoles: ['postgres'],
} as const satisfies ForkStatementJournalSpec

/** One `csvlog` row of `user`'s session. */
function row(
  user: string,
  session: string,
  message: string,
  location = 'exec_simple_query, postgres.c:1',
): string[] {
  const cols = Array.from({ length: 26 }, () => '')
  ;[cols[0], cols[1], cols[5], cols[11]] = ['2026-12-24 10:00:00.001 UTC', user, session, 'LOG']
  ;[cols[13], cols[21]] = [message, location]
  return cols
}
const csv = (rows: readonly string[][]): string =>
  rows.map(cols => `${cols.map(c => `"${c.replaceAll('"', '""')}"`).join(',')}\n`).join('')
const sqlOf = (read: ForkStatementRead): string[] =>
  read.kind === 'complete' || read.kind === 'positive_only'
    ? read.statements.map(s => s.sql)
    : assert.fail(JSON.stringify(read))
const ended = (user: string, session: string): string[] =>
  row(user, session, 'disconnection: session time: 0:00:00.001', 'log_disconnections, postgres.c:1')

describe('Postgres csvlog bracket', () => {
  it('starts at the cursor, and closes only once the flush nonce is in the log', async () => {
    const log = [row('app', 's1', 'statement: SELECT 1')]
    const calls: string[][] = []
    const engine = fencedCsvlogRun(
      () => csv(log),
      argv => void calls.push(argv),
    )
    // The collector lags: the first read after the refusal still shows the log as it was before the probe.
    let stale: string | null = null
    const run = async (argv: string[]) => {
      const out = await engine(argv)
      if (stale === null || !argv.includes(pgStatementCsvlogPath(DATA))) return out
      const behind = stale
      stale = null
      return behind
    }
    const bracket = await openForkStatementBracket(run, PG, NO_SIGNAL)
    stale = csv(log)
    log.push(row('app', 's1', "statement: SELECT 'probe'"))
    const read = await bracket.close(NO_SIGNAL)
    assert.equal(read.kind, 'complete')
    assert.deepEqual(sqlOf(read), ["SELECT 'probe'"])
    assert.deepEqual(calls[0], ['exec', PG.container, 'cat', pgStatementCsvlogPath(DATA)])
    assert.equal(pgStatementCsvlogPath(DATA), `${DATA}/kovo-journal/kovo-statements.csv`)
    const dials = calls.filter(argv => argv.includes('psql'))
    assert.equal(dials.length, 1)
    assert.match(dials[0]?.join(' ') ?? '', / --port=5432 --username=kovo_flush_[0-9a-f]{32} /)
    for (const argv of calls) assertSandboxRuleArgv(argv, 'lab')
  })

  it('classifies trust by role and session alone, never by what a statement says', () => {
    const trust = (rows: string[][], since: number) =>
      pgCsvlogTrustOf(rows, { since, to: rows.length }, ['postgres'])
    const app = row('app', 's1', "statement: SET log_statement = 'none'; -- postgres superuser")
    const admin = row('postgres', 's2', 'connection authorized: user=postgres', 'x, postinit.c:1')
    const fatal = row('postgres', 's2', 'password authentication failed', 'auth_failed, auth.c:1')
    fatal[11] = 'FATAL'
    assert.equal(trust([app, app], 1), 'non_superuser_complete')
    assert.equal(trust([app, admin], 1), 'superuser_positive_only', 'a superuser in the window')
    assert.equal(trust([admin, app], 1), 'superuser_positive_only', 'one still connected')
    assert.equal(trust([admin, ended('postgres', 's2'), app], 2), 'non_superuser_complete')
    assert.equal(trust([admin, ended('postgres', 's3'), app], 2), 'superuser_positive_only')
    assert.equal(trust([admin, fatal, app], 2), 'non_superuser_complete')
  })

  it('keeps a logged statement of a superuser window and says the rest proves nothing', async () => {
    const log = [row('postgres', 's2', 'connection authorized: user=postgres', 'x, postinit.c:1')]
    const bracket = await openForkStatementBracket(
      fencedCsvlogRun(() => csv(log)),
      PG,
      NO_SIGNAL,
    )
    log.push(row('app', 's1', 'statement: SELECT 2'))
    const read = await bracket.close(NO_SIGNAL)
    assert.equal(
      read.kind === 'positive_only' ? read.reason : read.kind,
      'csvlog_superuser_session',
    )
    assert.deepEqual(sqlOf(read), ['SELECT 2'])
  })

  it('a nonce that never lands leaves the bracket truncated, never complete', async t => {
    const expired = AbortSignal.abort()
    t.mock.method(AbortSignal, 'timeout', () => expired)
    const run = async (argv: string[]) => (argv.includes('psql') ? '' : csv([]))
    const bracket = await openForkStatementBracket(run, PG, NO_SIGNAL)
    const read = await bracket.close(NO_SIGNAL)
    assert.equal(read.kind === 'truncated' ? read.cause : read.kind, 'csvlog_flush_unsettled')
  })
})

describe('MySQL general_log', () => {
  const login = { argv: ['--user=root'], auth: { kind: 'password_env', password: 'pw-a' } } as const
  const spec = {
    kind: 'mysql_admin',
    engine: 'mysql',
    container: 'kovo-lab-forkmy-a',
    clientBin: 'mysql',
    login,
  } as const

  it('mutes its own session and hands the client its password by MYSQL_PWD alone', async () => {
    const calls: string[][] = []
    const run = async (argv: string[]) => (calls.push(argv), '')
    const bracket = await openForkStatementBracket(run, spec, NO_SIGNAL)
    await bracket.close(NO_SIGNAL)
    assert.equal(calls.length, 2)
    for (const argv of calls) {
      assertSandboxRuleArgv(argv, 'lab')
      const client = argv.slice(argv.indexOf(spec.container) + 1)
      assert.ok(client.includes('--init-command=SET SESSION sql_log_off = 1'))
      assert.ok(!client.some(arg => arg.includes('pw-a')), 'the client argv names no password')
      assert.ok(argv.includes('MYSQL_PWD=pw-a'))
    }
  })

  it('a server without an admin login stays listed and reads unattested', async () => {
    const lifetime = openForkLifetime(labForkIds.of('fork-a'), async () => ({
      kind: 'gone',
      faults: [],
    }))
    const exec = {
      run: () => assert.fail('nothing to ask'),
      listSqliteFiles: noSqliteSearch,
      readSession: { kind: 'startup_one_shot' },
    } as const
    const none = {
      kind: 'no_admin_login',
      engine: 'mysql',
      container: 'kovo-lab-forkmy-a',
    } as const
    const port: ProveStatementJournalPort = bindForkStatementJournals([none], exec, lifetime)
    const [journal] = port.kind === 'bound' ? port.journals() : []
    assert.ok(journal?.kind === 'cloned_server')
    const bracket = await openForkStatementBracket(journal.run, journal.source, NO_SIGNAL)
    assert.deepEqual(await bracket.close(NO_SIGNAL), {
      ...{ kind: 'unattested', reason: 'general_log_no_admin_login' },
    })
    assert.equal(bindForkStatementJournals([], exec, lifetime).kind, 'unavailable')
  })

  it('a bound journal reads nothing once its fork is torn down', async () => {
    const lifetime = openForkLifetime(labForkIds.of('fork-a'), async () => ({
      kind: 'gone',
      faults: [],
    }))
    const exec = {
      run: async () => '',
      listSqliteFiles: noSqliteSearch,
      readSession: { kind: 'startup_one_shot' },
    } as const
    const port = bindForkStatementJournals([spec], exec, lifetime)
    const [journal] = port.kind === 'bound' ? port.journals() : []
    assert.ok(journal)
    await journal.run(['exec', spec.container, 'true'], NO_SIGNAL)
    await lifetime.close()
    await assert.rejects(journal.run(['exec', spec.container, 'true'], NO_SIGNAL), /torn down/)
  })
})

/** A witness over `docker`, and what its launch claimed. */
function witnessOver(
  docker: DockerRunner,
  sentinel: ForkSentinelMount,
  container = 'kovo-lab-fork-app-a',
  labels: Record<string, string> = {},
) {
  const ledger: ForkLedger = { runId: 'run-a', created: [] }
  const claimed: string[] = []
  const io = {
    pod: { endpoint: { kind: 'host' }, docker },
    supervisor: {
      ownerExtraLabels: () => labels,
      claimArtifact: (_run: string, { name }: { name: string }) => void claimed.push(name),
    },
  } as unknown as ForkIo
  const lifetime = openForkLifetime(labForkIds.of('fork-a'), async () => ({
    kind: 'gone',
    faults: [],
  }))
  const fork = { container, sentinel, image: LAB_PROXY_IMAGE_DEFAULT, readyTimeoutMs: 20_000 }
  const port = bindColdDockerWitness(io, { ...fork, lifetime }, ledger)
  return { port, ledger, claimed, lifetime }
}

const boundOf = ({ port }: ReturnType<typeof witnessOver>) =>
  port.kind === 'bound' ? port : assert.fail(port.reason)

/** Where the sink of `argv` listens, read from the address and port its script is started with. */
function sinkUrlOf(argv: readonly string[] | undefined): string {
  const [address, port] = argv?.slice(argv.indexOf('-e') + 2) ?? []
  return address && port ? `http://${address}:${port}` : assert.fail('no sink was started')
}

function dropDir(t: TestContext, root = tmpdir()) {
  mkdirSync(root, { recursive: true })
  const hostDir = mkdtempSync(join(root, 'kovo-witness-'))
  t.after(() => rmSync(hostDir, { recursive: true, force: true }))
  const sentinel: ForkSentinelMount = {
    ...{ kind: 'private_write_dir', hostDir, writeDir: '/kovo-sentinel/write', own: [], added: [] },
  }
  return { hostDir, sentinel }
}

/** An engine whose one container is the sink's real script in a local process. */
function localSink(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sink-'))
  const log = join(dir, 'requests.jsonl')
  const runs: string[][] = []
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const docker: DockerRunner = async args => {
    assertSandboxRuleArgv(args, 'lab')
    if (args[0] === 'run') {
      runs.push([...args])
      const script = args.slice(args.indexOf('-e'))
      startForTest(
        t,
        process.execPath,
        script.map(a => (a === '/tmp/requests.jsonl' ? log : a)),
        { cwd: dir, env: process.env },
      )
      return 'id'
    }
    if (args[0] === 'exec') return readFileSync(log, 'utf8')
    return JSON.stringify({ Status: 'running', ExitCode: 0 })
  }
  return { docker, runs }
}

describe('cold_docker ForkWitnessPort', () => {
  it('fences what one arm saw, in order, by sequence', async t => {
    const { hostDir, sentinel } = dropDir(t)
    const { docker, runs } = localSink(t)
    const witness = witnessOver(docker, sentinel)
    const port = boundOf(witness)
    assert.equal(port.backend, 'cold_docker')
    assert.equal(runs.length, 0, 'a fork nobody arms starts no sink')

    await port.arm('arm-a', NO_SIGNAL)
    const sinkUrl = sinkUrlOf(runs[0])
    await fetch(`${sinkUrl}/before-b`)
    await port.arm('arm-b', NO_SIGNAL)
    assert.equal(runs.length, 1, 'one sink serves every arm')
    assert.ok(runs[0]?.includes('container:kovo-lab-fork-app-a'))
    assert.deepEqual(witness.claimed, [runs[0]?.[runs[0].indexOf('--name') + 1]])
    assert.deepEqual(
      witness.ledger.created.map(r => r.kind),
      ['container'],
    )

    writeFileSync(join(hostDir, 'arm-a', 'out'), 'first')
    await fetch(`${sinkUrl}/hit?x=1`, { method: 'POST', body: 'n=42' })
    const one = await port.fence('arm-a', 0, NO_SIGNAL)
    assert.deepEqual(one, {
      nextSeq: 3,
      capture: {
        kind: 'complete',
        dropEntries: [{ name: 'out', bytesUtf8: 'first' }],
        loopbackRequests: [
          { target: '/before-b', bodyUtf8: '' },
          { target: '/hit?x=1', bodyUtf8: 'n=42' },
        ],
      },
    })
    const other = await port.fence('arm-b', 0, NO_SIGNAL)
    assert.deepEqual(other.capture, {
      ...{ kind: 'complete', dropEntries: [] },
      loopbackRequests: [{ target: '/hit?x=1', bodyUtf8: 'n=42' }],
    })
    const nothing = await port.fence('arm-a', one.nextSeq, NO_SIGNAL)
    assert.deepEqual(nothing, {
      ...{ nextSeq: 3, capture: { kind: 'complete', dropEntries: [], loopbackRequests: [] } },
    })
    writeFileSync(join(hostDir, 'arm-a', 'out'), 'second')
    const two = await port.fence('arm-a', one.nextSeq, NO_SIGNAL)
    assert.deepEqual(two.capture.kind === 'complete' && two.capture.dropEntries, [
      { name: 'out', bytesUtf8: 'second' },
    ])
  })

  it('a capture it cannot read whole is truncated, with why, and moves no cursor', async t => {
    const { hostDir, sentinel } = dropDir(t)
    const { docker, runs } = localSink(t)
    const port = boundOf(witnessOver(docker, sentinel))
    const plants: [string, (dir: string) => void][] = [
      ['non_utf8', dir => writeFileSync(join(dir, 'f'), Buffer.from([0xff, 0xfe]))],
      ['oversized', dir => writeFileSync(join(dir, 'f'), 'x'.repeat(64 * 1024 + 1))],
      ['non_regular', dir => symlinkSync('/etc/passwd', join(dir, 'f'))],
      ['fence_failed', dir => rmSync(dir, { recursive: true })],
    ]
    for (const [reason, plant] of plants) {
      await port.arm(reason, NO_SIGNAL)
      plant(join(hostDir, reason))
      assert.deepEqual(await port.fence(reason, 0, NO_SIGNAL), {
        ...{ nextSeq: 0, capture: { kind: 'truncated', reason } },
      })
    }
    await port.arm('big-body', NO_SIGNAL)
    await fetch(sinkUrlOf(runs[0]), { method: 'POST', body: 'x'.repeat(64 * 1024 + 1) })
    const big = await port.fence('big-body', 0, NO_SIGNAL)
    assert.deepEqual(big.capture, { kind: 'truncated', reason: 'oversized' })
  })

  it('refuses a name that is no fresh path segment, and a fork that carries no drop dir', async t => {
    const { hostDir, sentinel } = dropDir(t)
    const { docker } = localSink(t)
    const port = boundOf(witnessOver(docker, sentinel))
    for (const name of ['..', '.', 'a/b', '/a', ''])
      await assert.rejects(port.arm(name, NO_SIGNAL), /no fresh arm name/)
    await port.arm('arm-a', NO_SIGNAL)
    await assert.rejects(port.arm('arm-a', NO_SIGNAL), /no fresh arm name/)
    await assert.rejects(port.fence('arm-z', 0, NO_SIGNAL), /no arm/)
    assert.deepEqual(readdirSync(hostDir), ['arm-a'])
    assert.deepEqual(witnessOver(docker, { kind: 'not_armed' }).port, {
      ...{ kind: 'unavailable', reason: 'no_lab' },
    })
    assert.deepEqual(witnessOver(docker, { kind: 'not_carried', why: 'target_occupied' }).port, {
      ...{ kind: 'unavailable', reason: 'witness_mount_occupied' },
    })
  })
})

// ---- Real containers ----

const execFileAsync = promisify(execFile)
const docker: DockerRunner = async (args, signal) => {
  assertSandboxRuleArgv(args, 'lab')
  return (await execFileAsync('docker', [...args], { signal, maxBuffer: 2 ** 26 })).stdout
}
const skip =
  process.env.KOVO_REQUIRE_DOCKER_TESTS === '1' ? false : 'KOVO_REQUIRE_DOCKER_TESTS is not set'
const forkExecutor = {
  endpoint: { kind: 'host' },
  run: (argv: readonly string[], signal: AbortSignal) => docker([...argv], signal),
  listSqliteFiles: noSqliteSearch,
  readSession: { kind: 'startup_one_shot' },
} as const

/** Start a hardened container that is removed with the test. */
async function start(t: TestContext, name: string, args: readonly string[]): Promise<void> {
  t.after(() => execFileAsync('docker', ['rm', '--force', '--volumes', name]))
  await docker(
    [
      ...['run', '-d', '--pull=never', '--name', name, '--cap-drop', 'ALL'],
      ...['--security-opt', 'no-new-privileges', '--log-driver', 'json-file'],
      ...kovoOwned,
      ...args,
    ],
    t.signal,
  )
}

async function until(t: TestContext, name: string, ask: () => Promise<boolean>): Promise<void> {
  while (!(await ask().catch(() => false))) {
    const running = await docker(['inspect', '--format', '{{.State.Running}}', name], t.signal)
    assert.equal(running.trim(), 'true', `${name} runs`)
    await delay(200, undefined, { signal: t.signal })
  }
}

/** Plant, use the canary as the app's login does, and see a login that may not plant refused. */
async function assertCanary(
  t: TestContext,
  planter: DbConnection,
  app: DbConnection,
  asApp: (sql: string) => Promise<string>,
): Promise<void> {
  const fork = { connections: [app], dbExecutor: forkExecutor } as const
  const value = `kovo_secret_${randomBytes(8).toString('hex')}`
  const plant = { planter, appRoles: ['app'], value } as const
  const planted = await plantSqlCanary(fork, plant, t.signal)
  assert.ok(planted.kind === 'planted', JSON.stringify(planted))
  assert.ok(!planted.s0Tables.includes(planted.table))
  assert.equal((await asApp(`SELECT canary FROM ${planted.table}`)).trim(), value)
  await asApp(`UPDATE ${planted.table} SET canary = NULL`)
  const cell = await readSqlCanaryCell(fork, planter, planted.table, t.signal)
  assert.deepEqual(cell, { kind: 'sql_null' })
  const unknown = { ...plant, appRoles: ['nobody_here'] } as const
  const refused = await plantSqlCanary(fork, unknown, t.signal)
  assert.equal(refused.kind === 'refused' && refused.reason, 'sql_canary_unplantable')
  const denied = await plantSqlCanary(fork, { ...plant, planter: app }, t.signal)
  assert.equal(denied.kind === 'refused' && denied.reason, 'sql_canary_unplantable')
}

describe('real containers', { concurrency: true, skip }, () => {
  for (const hostAuth of ['trust', 'scram-sha-256'])
    it(`Postgres (${hostAuth}): fenced statements, superuser sessions and the canary`, async t => {
      const name = `kovo-lab-forkpg-${randomBytes(6).toString('hex')}`
      const parameters = 'log_parameter_max_length\nlog_parameter_max_length_on_error\n'
      await start(t, name, [
        ...['--network', 'none', '--user', '70:70', '--tmpfs', `${DATA}:uid=70,gid=70,mode=0700`],
        ...['--tmpfs', '/var/run/postgresql:uid=70,gid=70', '--env', 'POSTGRES_PASSWORD=pw'],
        ...['--env', `POSTGRES_INITDB_ARGS=--auth-host=${hostAuth}`],
        ...['--', 'postgres:16-alpine', 'postgres', ...pgStatementJournalArgs(parameters)],
      ])
      const psql = (user: string, sql: string) =>
        docker(
          [
            ...['exec', '--env', 'PGPASSWORD=pw', name, 'psql', '-qAt', '--set=ON_ERROR_STOP=1'],
            ...['--host=127.0.0.1', `--username=${user}`, '--dbname=postgres', `--command=${sql}`],
          ],
          t.signal,
        )
      await until(t, name, async () => (await psql('postgres', 'SELECT 1')).trim() === '1')
      await psql('postgres', "CREATE ROLE app LOGIN PASSWORD 'pw' IN ROLE pg_read_all_stats")
      const spec = { ...PG, container: name }
      const run = (argv: string[], signal: AbortSignal) => docker(argv, signal)
      const open = () => openForkStatementBracket(run, spec, t.signal)

      const quiet = await open()
      await psql('app', "SELECT 'from the app'")
      const complete = await quiet.close(t.signal)
      assert.equal(complete.kind, 'complete', JSON.stringify(complete))
      assert.deepEqual(sqlOf(complete), ["SELECT 'from the app'"])

      // A superuser turns its log off before the bracket opens, and is still connected while the app runs.
      const held = assert.rejects(
        psql('postgres', "SET log_statement = 'none'; SELECT pg_sleep(3600)"),
        /terminating connection/,
      )
      const sleeping = "SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'PgSleep'"
      await until(t, name, async () => (await psql('app', sleeping)).trim() === '1')
      const beside = await open()
      await psql('app', "SELECT 'beside a superuser'")
      const positive = await beside.close(t.signal)
      assert.equal(positive.kind, 'positive_only', JSON.stringify(positive))
      assert.deepEqual(sqlOf(positive), ["SELECT 'beside a superuser'"])
      const end = 'SELECT pg_terminate_backend(pid) FROM pg_stat_activity'
      await psql('postgres', `${end} WHERE wait_event = 'PgSleep'`)
      await held

      const on = { engine: 'postgres', container: name, database: 'postgres' } as const
      const auth = { kind: 'password_env', password: 'pw' } as const
      const app = { ...on, user: 'app', auth }
      await assertCanary(t, { ...on, user: 'postgres', auth }, app, sql => psql('app', sql))
    })

  it('Postgres whose live server speaks German: the clone journals every statement', async t => {
    const name = `kovo-lab-forkpg-${randomBytes(6).toString('hex')}`
    const locale = 'de_DE.utf8'
    const live = ['-c', `lc_messages=${locale}`]
    // The Debian image ships the server's German messages, but not the locale that selects them.
    const compile = `localedef -i de_DE -f UTF-8 "$LOCPATH/${locale}"`
    await start(t, name, [
      ...['--network', 'none', '--user', '999:999', '--tmpfs', `${DATA}:uid=999,gid=999,mode=0700`],
      ...['--tmpfs', '/var/run/postgresql:uid=999,gid=999', '--tmpfs', '/locales:uid=999,gid=999'],
      ...['--env', 'LOCPATH=/locales', '--env', `LANG=${locale}`, '--env', 'POSTGRES_PASSWORD=pw'],
      ...['--entrypoint', 'sh', '--', 'postgres:16', '-c'],
      ...[`${compile} && exec docker-entrypoint.sh "$@"`, 'sh', 'postgres'],
      ...[...clonePgServerArgs(live), ...pgStatementJournalArgs('')],
    ])
    const psql = (user: string, sql: string) =>
      docker(
        [
          ...['exec', '--env', 'PGPASSWORD=pw', name, 'psql', '-qAt', '--host=127.0.0.1'],
          ...[`--username=${user}`, '--dbname=postgres', `--command=${sql}`],
        ],
        t.signal,
      )
    await until(t, name, async () => (await psql('postgres', 'SELECT 1')).trim() === '1')
    await psql('postgres', "CREATE ROLE app LOGIN PASSWORD 'pw'")
    const run = (argv: string[], signal: AbortSignal) => docker(argv, signal)
    const bracket = await openForkStatementBracket(run, { ...PG, container: name }, t.signal)
    await psql('app', "SELECT 'from the app'")
    await assert.rejects(psql('app', "SELEC 'rejected'"))
    const read = await bracket.close(t.signal)
    const journal = await docker(['exec', name, 'cat', pgStatementCsvlogPath(DATA)], t.signal)
    assert.equal(read.kind, 'complete', JSON.stringify(read))
    assert.deepEqual(sqlOf(read), ["SELECT 'from the app'", "SELEC 'rejected'"], journal)
  })

  it('MySQL: an admin session that mutes itself, and the canary', async t => {
    const name = `kovo-lab-forkmy-${randomBytes(6).toString('hex')}`
    await start(t, name, [
      ...['--network', 'none', '--user', '999:999'],
      ...['--tmpfs', '/var/lib/mysql:uid=999,gid=999,mode=0700'],
      ...['--env', 'MYSQL_ROOT_PASSWORD=root_pw', '--env', 'MYSQL_DATABASE=app'],
      ...['--env', 'MYSQL_USER=app', '--env', 'MYSQL_PASSWORD=app_pw'],
      ...['--', 'mysql:8.4.2', '--general-log=ON', '--log-output=TABLE'],
    ])
    const as = (user: string, password: string) => (sql: string) =>
      docker(
        [
          ...['exec', '--env', `MYSQL_PWD=${password}`, name, 'mysql', `--user=${user}`],
          ...['--protocol=TCP', '-h127.0.0.1', '--batch', '--skip-column-names'],
          ...['--database=app', `--execute=${sql}`],
        ],
        t.signal,
      )
    const [asApp, asRoot] = [as('app', 'app_pw'), as('root', 'root_pw')]
    await until(t, name, async () => (await asApp('SELECT 1')).trim() === '1')
    const auth = { kind: 'password_env', password: 'root_pw' } as const
    const spec = {
      kind: 'mysql_admin',
      engine: 'mysql',
      container: name,
      clientBin: 'mysql',
      login: { argv: ['--user=root'], auth },
    } as const
    const run = (argv: string[], signal: AbortSignal) => docker(argv, signal)
    const bracket = await openForkStatementBracket(run, spec, t.signal)
    await asApp("SELECT 'from the app'")
    const read = await bracket.close(t.signal)
    assert.equal(read.kind, 'complete', JSON.stringify(read))
    assert.ok(sqlOf(read).includes("SELECT 'from the app'"))
    assert.ok(!sqlOf(read).some(sql => sql.includes('mysql.general_log')), 'its own read is muted')

    const on = { engine: 'mysql', container: name, database: 'app' } as const
    await asRoot("REVOKE ALL ON app.* FROM 'app'@'%'; GRANT INSERT ON app.* TO 'app'@'%'")
    const app = { ...on, user: 'app', auth: { ...auth, password: 'app_pw' } }
    await assertCanary(t, { ...on, user: 'root', auth }, app, asApp)
  })

  it('cold witness: only code in the app container reaches the sink and the drop dir', async t => {
    const { sentinel, hostDir } = dropDir(t, join(homedir(), '.cache', 'kovo', 'tmp'))
    const app = `kovo-lab-fork-${randomBytes(6).toString('hex')}`
    const label = `dev.kovo.test-witness=${app}`
    // Started before its owner's removal hook is registered, so it is removed first.
    await start(t, app, [
      ...['--network', 'none', '--user', DEFAULT_UNPRIVILEGED_LAB_USER],
      ...['--mount', `type=bind,source=${hostDir},target=/kovo-sentinel/write`],
      ...['--entrypoint', 'node', '--', LAB_PROXY_IMAGE_DEFAULT],
      ...['-e', 'setInterval(() => {}, 1000)'],
    ])
    await execFileAsync('chmod', ['0777', hostDir])
    const runs: string[][] = []
    const recorded: DockerRunner = (args, signal) => {
      if (args[0] === 'run') runs.push([...args])
      return docker(args, signal)
    }
    const witness = witnessOver(recorded, sentinel, app, { 'dev.kovo.test-witness': app })
    t.after(async () => {
      const filter = ['--all', '--quiet', '--filter', `label=${label}`]
      const { stdout } = await execFileAsync('docker', ['ps', ...filter])
      const ids = stdout.split('\n').filter(Boolean)
      if (ids.length > 0) await execFileAsync('docker', ['rm', '--force', ...ids])
    })
    const port = boundOf(witness)
    await port.arm('arm-a', t.signal)
    const sinkUrl = sinkUrlOf(runs[0])
    const program =
      "require('fs').writeFileSync('/kovo-sentinel/write/arm-a/out','42');" +
      `fetch('${sinkUrl}/hit',{method:'POST',body:'n=42'}).then(r=>console.log(r.status))`
    const status = await docker(['exec', app, 'node', '-e', program], t.signal)
    assert.equal(status.trim(), '204')
    const { capture } = await port.fence('arm-a', 0, t.signal)
    assert.deepEqual(capture, {
      kind: 'complete',
      dropEntries: [{ name: 'out', bytesUtf8: '42' }],
      loopbackRequests: [{ target: '/hit', bodyUtf8: 'n=42' }],
    })
    await assert.rejects(fetch(sinkUrl), 'the host reaches no loopback of the fork')
    await docker(['exec', app, 'rm', '-r', '/kovo-sentinel/write/arm-a/out'], t.signal)
  })
})
