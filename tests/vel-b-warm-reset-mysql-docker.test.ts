/**
 * Rung 1 (real engine) for the MySQL-family warm reset (`lab-fork-mysql-warm-reset.ts`): the REAL adapter clones a live
 * server, `openForkWarmReset` checkpoints the running clone, and the fork's REAL digest port judges every reset.
 *   - A session-touch drift (rows written, updated and deleted across two databases, with a foreign key, a trigger and an
 *     auto-increment key) resets to exactly the pre-round digest, twice over, and the statement journal still reads whole.
 *   - A table the round created survives the replay, so the digest names the drift (the caller discards the fork).
 *   - A table an open app transaction still holds refuses the reset instead of queueing behind it.
 *
 * Gate: runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image FAILS it (never pulled). Every
 * container is non-root, `--cap-drop ALL`, `no-new-privileges`, on internal networks only (SANDBOX-RULE).
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { createLabDbExecutor } from '../src/server/runtime/lab/db-plant-read-session.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import {
  dropServerS0,
  freezeServerS0,
  inspectClonedServerSpec,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkIo, ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import {
  MARIADB_ADAPTER,
  MYSQL_ADAPTER,
  type MysqlLiveConnection,
} from '../src/server/runtime/lab/lab-fork-mysql-server.ts'
import { resetWarmPod } from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { openForkWarmReset } from '../src/server/runtime/lab/lab-fork-warm-reset.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const execFileAsync = promisify(execFile)
const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const FLAVORS = [
  { image: 'mariadb:11.4', engine: 'mariadb', client: 'mariadb', prefix: 'MARIADB' },
  { image: 'mysql:8.0', engine: 'mysql', client: 'mysql', prefix: 'MYSQL' },
] as const

const raw = async (args: readonly string[], signal?: AbortSignal): Promise<string> =>
  (await execFileAsync('docker', [...args], { signal, maxBuffer: 64 * 1024 * 1024 })).stdout
const docker: DockerRunner = async (args, signal, role) => {
  assertSandboxRuleArgv(args, role ?? 'lab')
  return raw(args, signal)
}

async function roundTrip(t: TestContext, flavor: (typeof FLAVORS)[number]): Promise<void> {
  const { engine, prefix: p } = flavor
  const runId = `velb-${engine}-${process.pid}-${Date.now().toString(36)}`
  const label = `dev.kovo.run=${runId}`
  t.after(async () => {
    for (const kind of ['container', 'volume', 'network'] as const) {
      const all = kind === 'container' ? ['-a'] : []
      const ids = (await raw([kind, 'ls', ...all, '-q', '--filter', `label=${label}`])).split('\n')
      const live = ids.filter(Boolean)
      const force = kind === 'network' ? [] : ['--force']
      if (live.length > 0) await raw([kind, 'rm', ...force, ...live]).catch(() => '')
    }
  })
  const signal = AbortSignal.timeout(280_000)
  const labels = ['--label', 'dev.kovo.lab=1', '--label', label]
  const net = `kovo-lab-livenet-${runId}`
  await docker(['network', 'create', '--driver', 'bridge', '--internal', ...labels, net], signal)
  const liveDb = `kovo-lab-livemy-${runId}`
  await docker(
    [
      ...['run', '-d', '--pull=never', '--name', liveDb, '--network', net, ...labels],
      ...['--user', '999:999', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
      ...['--tmpfs', '/var/lib/mysql:uid=999,gid=999,mode=0750'],
      ...['--env', `${p}_ROOT_PASSWORD=root_pw`, '--env', `${p}_DATABASE=app`],
      ...['--env', `${p}_USER=app`, '--env', `${p}_PASSWORD=app_pw`, '--', flavor.image],
    ],
    signal,
  )
  const sqlOn = async (container: string, sql: string): Promise<string> =>
    (
      await docker(
        [
          ...['exec', '--env', 'MYSQL_PWD=root_pw', container, flavor.client, '--user=root'],
          ...[
            '--protocol=TCP',
            '-h127.0.0.1',
            '--batch',
            '--skip-column-names',
            `--execute=${sql}`,
          ],
        ],
        signal,
      )
    ).trim()
  while ((await sqlOn(liveDb, 'SELECT 1').catch(() => '')) !== '1') {
    signal.throwIfAborted()
    await new Promise(resolve => setTimeout(resolve, 500))
  }
  await sqlOn(
    liveDb,
    [
      'CREATE DATABASE app2',
      "GRANT ALL ON app2.* TO 'app'@'%'",
      'CREATE TABLE app.users (id INT PRIMARY KEY, name VARCHAR(32), seen TIMESTAMP NULL)',
      "INSERT INTO app.users VALUES (1, 'a', '2026-01-02 03:04:05'), (2, 'b', NULL)",
      'CREATE TABLE app.sessions (id INT AUTO_INCREMENT PRIMARY KEY, user_id INT NOT NULL, ' +
        'payload BLOB, FOREIGN KEY (user_id) REFERENCES app.users (id))',
      "INSERT INTO app.sessions (user_id, payload) VALUES (1, x'00FF0A09')",
      'CREATE TABLE app.audit (n INT)',
      'CREATE TRIGGER app.s_ai AFTER INSERT ON app.sessions FOR EACH ROW INSERT INTO app.audit VALUES (NEW.id)',
      "CREATE TABLE app2.cache (k VARCHAR(32), v TEXT); INSERT INTO app2.cache VALUES ('k', 'v')",
    ].join('; '),
  )
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const stateDir = mkdtempSync(join(root, 'velb-state-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const exec = createLabDbExecutor(process.env, signal)
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const io: ForkIo = { docker, exec, supervisor }
  const adapter = engine === 'mysql' ? MYSQL_ADAPTER : MARIADB_ADAPTER
  const auth = { kind: 'password_env', password: 'app_pw' } as const
  const live: MysqlLiveConnection = {
    engine,
    container: liveDb,
    user: 'app',
    database: 'app',
    auth,
  }
  const inspect = { live, networkName: net, fronts: () => [], signal }
  const spec = await inspectClonedServerSpec(adapter, exec, inspect)
  const s0 = await freezeServerS0(adapter, io, { runId, spec, identities: [live], signal })
  const ledger: ForkLedger = { runId, created: [] }
  const resolver = { kind: 'engine_internal' } as const
  const isolate = { runId, servers: [s0], peers: [], resolver, readyTimeoutMs: 90_000, signal }
  const isolation = await startForkIsolation(io, isolate, ledger)
  const clone = isolation.clones[0]?.container ?? assert.fail('no clone')

  const connections = [{ ...live, container: clone }]
  const db = bindLabDbSnapshotPort({ exec, connections: async () => connections })
  const digest = async (): Promise<string> => {
    const read = db.kind === 'bound' ? await db.digestScope(signal) : assert.fail('unbound')
    return read.kind === 'attested' ? read.digest : assert.fail(JSON.stringify(read))
  }
  const warm = openForkWarmReset(exec, { servers: [s0], isolation, connections })
  const port = warm.port.kind === 'bound' ? warm.port : assert.fail(JSON.stringify(warm.port))
  const before = await digest()
  assert.deepEqual(await resetWarmPod(port, signal), { kind: 'reset' }, 'an untouched clone resets')
  assert.equal(await digest(), before)

  const nextKey = () => sqlOn(clone, 'SHOW CREATE TABLE app.sessions')
  const keyBefore = await nextKey()
  for (let round = 0; round < 2; round++) {
    await sqlOn(
      clone,
      "INSERT INTO app.sessions (user_id, payload) VALUES (2, 'x'); UPDATE app.users SET seen = NOW(); " +
        'DELETE FROM app2.cache',
    )
    assert.notEqual(await digest(), before, 'the drift is seen')
    assert.deepEqual(await resetWarmPod(port, signal), { kind: 'reset' })
    assert.equal(await digest(), before, 'exactly the pre-round rows')
    assert.equal(await nextKey(), keyBefore, 'the auto-increment key went back too')
  }
  assert.equal(
    await sqlOn(
      clone,
      'INSERT INTO app.sessions (user_id) VALUES (1); SELECT COUNT(*) FROM app.audit',
    ),
    '1',
    'the trigger is back',
  )

  // An app transaction that still holds a table: refused, never queued behind it.
  const holder = sqlOn(
    clone,
    'START TRANSACTION; SELECT COUNT(*) FROM app.sessions; SELECT SLEEP(12)',
  )
  const held = "SELECT COUNT(*) FROM information_schema.processlist WHERE INFO LIKE 'SELECT SLEEP%'"
  while ((await sqlOn(clone, held)) === '0') signal.throwIfAborted()
  const refused = await resetWarmPod(port, signal)
  assert.match(
    refused.kind === 'cold_fork' ? refused.reason : 'reset',
    /reset_failed.*[Ll]ock wait/s,
  )
  await holder

  await sqlOn(
    clone,
    'CREATE TABLE app.made_by_round (n INT); INSERT INTO app.made_by_round VALUES (1)',
  )
  assert.deepEqual(await resetWarmPod(port, signal), { kind: 'reset' })
  assert.notEqual(await digest(), before, 'a table the round made outlives the replay, and is seen')

  await warm.stop()
  await stopForkIsolation(io, ledger)
  await dropServerS0(io, runId, s0)
  assert.deepEqual(ledger.created, [])
  const left = await raw(['volume', 'ls', '-q', '--filter', `label=${label}`])
  assert.equal(left.trim(), '', 'the checkpoint went with its volume')
}

for (const flavor of FLAVORS)
  test(
    `${flavor.engine}: a running clone resets to its exact pre-round digest under a live app`,
    { skip: REQUIRE_DOCKER ? false : 'KOVO_REQUIRE_DOCKER_TESTS is not set', timeout: 290_000 },
    t => roundTrip(t, flavor),
  )
