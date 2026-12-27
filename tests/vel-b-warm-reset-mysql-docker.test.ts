/**
 * Rung 1 (real engine) for the MySQL-family warm reset (`lab-fork-mysql-server.ts`): the REAL adapter clones a live
 * server, its app writes while booting, and the fork's REAL digest port judges every reset to that post-boot state.
 *   - A session-touch drift (rows written, updated and deleted across two databases, with a foreign key, a trigger and an
 *     auto-increment key) resets to exactly the pre-round digest, twice over, and the statement journal still reads whole.
 *   - A table the round created survives the replay, so the digest names the drift (the caller discards the fork).
 *   - The REAL prove host keeps that one fork over rounds that write its database, and discards it after a round that
 *     creates a table.
 *   - A table an open app transaction still holds refuses the reset instead of queueing behind it.
 *
 * Gate: runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image FAILS it (never pulled). Every
 * container is non-root, `--cap-drop ALL`, `no-new-privileges`, on internal networks only (SANDBOX-RULE).
 * A warm-fork diff runs it before landing (merge-stream.sh `run_docker_fidelity`), on a node that holds these images:
 * @landing-docker-images mysql:8.0 mariadb:11.4
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { createLabDbExecutor } from '../src/server/runtime/lab/db-plant-read-session.ts'
import { bindForkDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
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
import {
  CLEAN_S0_HEAP,
  resetWarmPod,
  takeDbBaselines,
} from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import type { WarmPodResetPort } from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { openForkWarmReset } from '../src/server/runtime/lab/lab-fork-warm-reset.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type {
  ProveDbSnapshotPort,
  ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { FORK_IDLE, OWN_BOOT } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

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

/**
 * The REAL prove host's explore rounds on the one running clone, served by an app that runs a request's SQL there: two
 * writing rounds are reset and verified on the same fork, then a round that creates a table retires it.
 */
async function hostRounds(
  t: TestContext,
  input: {
    readonly engine: 'mysql' | 'mariadb'
    readonly dbSnapshots: ProveDbSnapshotPort
    readonly warmReset: WarmPodResetPort
    readonly sql: (text: string) => Promise<string>
    readonly signal: AbortSignal
  },
): Promise<void> {
  const { engine, dbSnapshots, warmReset, sql, signal } = input
  const rows = 'SELECT COUNT(*) FROM app.boots'
  const statements: Readonly<Record<string, string>> = {
    '/write': `INSERT INTO app.boots (body) VALUES ('probe'); ${rows}`,
    '/read': rows,
    '/ddl': `CREATE TABLE app.made_by_host_round (n INT); ${rows}`,
  }
  const server = createServer((req, res) => {
    sql(statements[req.url ?? ''] ?? 'no such route').then(
      out => res.end(out),
      (error: unknown) => {
        res.statusCode = 500
        res.end(String(error))
      },
    )
  })
  await new Promise<void>(up => server.listen(0, '127.0.0.1', up))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  let forked = 0
  let disposed = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        forked += 1
        return {
          kind: 'forked',
          fork: {
            forkId: `kovo_fork_${String(forked).padStart(16, '0')}`,
            origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
            fsSentinel: { kind: 'not_armed' },
            ...{ dbSnapshots, warmReset, heap: CLEAN_S0_HEAP, entropy: OWN_BOOT, ...FORK_IDLE },
            writeSurface: { rootfs: 'read_only', writableMounts: [], clonedMounts: [] },
            dispose: async () => void (disposed += 1),
          },
        }
      },
    },
  }
  const origin = 'http://127.0.0.1:4021'
  const counters: string[] = []
  const count = (name: string) => counters.filter(c => c === `coding_prove.fork.${name}`).length
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    ...{ forkUniverse, runId: 'velb-host', targetOrigin: origin, allowedOrigins: [origin] },
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => void counters.push(name),
    send: async (_persona, req, s) => {
      const dial = req.forkDial?.loopbackOrigin ?? assert.fail('the round dialed the live app')
      const res = await fetch(`${dial}${new URL(req.url).pathname}`, {
        method: req.method,
        signal: s,
      })
      return { status: res.status, headers: {}, body: await res.text() }
    },
  })
  const caller: RuntimeRoundCaller = {
    ...{ kind: 'swarm_worker', workerId: 'w1', refusedWrites: { refusedWrite: () => {} } },
    ...{ signal, sessionEnd: signal },
  }
  const explore = async (method: 'GET' | 'POST', url: string): Promise<unknown> => {
    const script = `return await (await kovo.http('alice', { method: '${method}', url: '${url}' })).text()`
    const out = await host.runExploreScript({ script, timeoutMs: 60_000, caller }, signal)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out.returnValue
  }
  for (let round = 0; round < 2; round++) {
    assert.equal(await explore('POST', '/write'), '3')
    assert.equal(
      await explore('GET', '/read'),
      '2',
      'the boot rows, and no row of the round before',
    )
  }
  assert.equal(count('explore_reset_unverified'), 0, String(counters))
  assert.equal(count('explore_reset_refused'), 0)
  assert.equal(count('explore_db_baseline_failed'), 0)
  assert.equal(count(`explore_pod_reset.${engine}`), 2)
  assert.equal(count('explore_reused'), 3)
  assert.deepEqual([forked, disposed], [1, 0], 'one fork served every round')

  assert.equal(await explore('POST', '/ddl'), '2')
  assert.equal(count('explore_reset_unverified'), 1, 'a table the round made is seen')
  assert.equal(count('explore_spent.db_rows_changed'), 1)
  assert.deepEqual([forked, disposed], [1, 1], 'and its fork is never served again')
  await host.closeExploreForks()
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
      'CREATE TABLE app2.readings (f FLOAT, d DOUBLE, b BIT(64), p POINT)',
      "INSERT INTO app2.readings VALUES (0.5, 0.5, b'1', ST_GeomFromText('POINT(1 2)'))",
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
  const db = bindForkDbSnapshotPort({ exec, conns: connections })
  const digest = async (): Promise<string> => {
    const read = db.kind === 'bound' ? await db.digestScope(signal) : assert.fail('unbound')
    return read.kind === 'attested' ? read.digest : assert.fail(JSON.stringify(read))
  }
  const warm = openForkWarmReset(exec, { kind: 'cloned_servers', servers: [s0], isolation })
  const port = warm.kind === 'bound' ? warm : assert.fail(JSON.stringify(warm))
  const early = await resetWarmPod(port, signal)
  assert.match(early.kind === 'cold_fork' ? early.reason : 'reset', /no post-boot baseline/)
  // What an app writes while it boots, after `S_0` froze: a table of its own, rows in both databases, a new database.
  const frozen = await digest()
  await sqlOn(
    clone,
    [
      'CREATE TABLE app.boots (id INT AUTO_INCREMENT PRIMARY KEY, body VARCHAR(32), at TIMESTAMP DEFAULT NOW())',
      "INSERT INTO app.boots (body) VALUES ('boot'), ('job')",
      "INSERT INTO app2.cache VALUES ('boot', 'v')",
      "CREATE DATABASE booted; GRANT ALL ON booted.* TO 'app'@'%'",
      'CREATE TABLE booted.marks (n INT); INSERT INTO booted.marks VALUES (7)',
    ].join('; '),
  )
  await takeDbBaselines(port, signal)
  await assert.rejects(takeDbBaselines(port, signal), /already taken/)
  const bootRows = () =>
    sqlOn(
      clone,
      'SELECT * FROM app.boots ORDER BY id; SELECT * FROM app2.cache ORDER BY k; SELECT * FROM booted.marks',
    )
  const booted = await bootRows()
  const s0Files = await docker(
    [
      ...['run', '--rm', '--pull=never', '--network', 'none', '--user', '999:999', ...labels],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only'],
      ...['--mount', `type=volume,source=${s0.volume},target=/s0,readonly`, '--entrypoint', 'ls'],
      ...['--', flavor.image, '-A', '/s0'],
    ],
    signal,
  )
  assert.match(s0Files, /kovo-running\.sql/)
  assert.doesNotMatch(s0Files, /reset/, 'the baseline is on the clone alone, never on S_0')

  const before = await digest()
  assert.notEqual(before, frozen, 'the app booted away from S_0')
  assert.deepEqual(await resetWarmPod(port, signal), { kind: 'reset' }, 'an untouched clone resets')
  assert.equal(await digest(), before)

  // Two texts `latin1` cannot tell apart (both `??`) must move the digest.
  await sqlOn(clone, "UPDATE app.users SET name = CONVERT(X'E697A5E69CAC' USING utf8mb4)")
  const japan = await digest()
  await sqlOn(clone, "UPDATE app.users SET name = CONVERT(X'E4B8ADE59BBD' USING utf8mb4)")
  assert.notEqual(await digest(), japan, 'a non-ASCII change is seen')
  // Adjacent values the plain text cast renders alike (a FLOAT), or as NULL (bytes that are no UTF-8), or refuses.
  for (const [column, x, y] of [
    ['f', '1234567', '1234568'],
    ['f', '0.1', '0.10000001'],
    ['d', '0.1', '0.10000000000000002'],
    ['b', '200', '201'],
    ['b', '18446744073709551614', '18446744073709551615'],
    ['p', "ST_GeomFromText('POINT(1 200)')", "ST_GeomFromText('POINT(1 201)')"],
  ] as const) {
    const write = (v: string) => sqlOn(clone, `UPDATE app2.readings SET ${column} = ${v}`)
    await write(x)
    const was = await digest()
    await write(x)
    assert.equal(await digest(), was, `${column} = ${x} again keeps one digest`)
    await write(y)
    assert.notEqual(await digest(), was, `${column}: ${x} -> ${y} is seen`)
  }
  const readers = "SELECT COUNT(*) FROM information_schema.processlist WHERE USER = 'app'"
  assert.notEqual(await sqlOn(clone, readers), '0', 'the persistent sessions are open')
  await (db.kind === 'bound' ? db.drainSessions('all') : assert.fail('unbound'))
  assert.equal(await sqlOn(clone, readers), '0', 'a drain leaves no client connected')
  assert.deepEqual(await resetWarmPod(port, signal), { kind: 'reset' })
  assert.equal(await digest(), before)

  const nextKey = () => sqlOn(clone, 'SHOW CREATE TABLE app.sessions')
  const keyBefore = await nextKey()
  for (let round = 0; round < 2; round++) {
    await sqlOn(
      clone,
      "INSERT INTO app.sessions (user_id, payload) VALUES (2, 'x'); UPDATE app.users SET seen = NOW(); " +
        "DELETE FROM app2.cache; INSERT INTO app.boots (body) VALUES ('probe'); DELETE FROM booted.marks",
    )
    assert.notEqual(await digest(), before, 'the drift is seen')
    assert.deepEqual(await resetWarmPod(port, signal), { kind: 'reset' })
    assert.equal(await digest(), before, 'exactly the pre-round rows')
    assert.equal(await bootRows(), booted, 'the boot-time writes included')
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

  // The fork as the prove host gets it: its baseline taken at the first lease.
  const fresh = await startForkIsolation(io, isolate, ledger)
  const served = fresh.clones[0]?.container ?? assert.fail('no clone')
  await sqlOn(
    served,
    'CREATE TABLE app.boots (id INT AUTO_INCREMENT PRIMARY KEY, body VARCHAR(32)); ' +
      "INSERT INTO app.boots (body) VALUES ('boot'), ('job')",
  )
  await hostRounds(t, {
    engine,
    dbSnapshots: bindForkDbSnapshotPort({ exec, conns: [{ ...live, container: served }] }),
    warmReset: openForkWarmReset(exec, {
      ...{ kind: 'cloned_servers', servers: [s0], isolation: fresh },
    }),
    sql: text => sqlOn(served, text),
    signal,
  })

  await stopForkIsolation(io, ledger)
  await dropServerS0(io, runId, s0)
  assert.deepEqual(ledger.created, [])
  const left = await raw(['volume', 'ls', '-q', '--filter', `label=${label}`])
  assert.equal(left.trim(), '', 'the staged dump went with its volume')
}

for (const flavor of FLAVORS)
  test(
    `${flavor.engine}: a running clone resets to its exact pre-round digest under a live app`,
    { skip: REQUIRE_DOCKER ? false : 'KOVO_REQUIRE_DOCKER_TESTS is not set', timeout: 290_000 },
    t => roundTrip(t, flavor),
  )
