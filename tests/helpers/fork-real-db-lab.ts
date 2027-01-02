/**
 * A real app over a real live database server, forked by the production coordinator, on containers alone or on clones of
 * one VM template; and what every fork of it must hold whichever way it was made ({@link registerForkIsolationSuite}).
 *
 * Every container is non-root, `--cap-drop ALL`, `no-new-privileges`, on internal networks only (SANDBOX-RULE), and
 * images are never pulled.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { labRunIds } from '../../src/server/core/ids/lab-ids.ts'
import type { ForkNeed } from '../../src/server/core/ports/fork-entropy.ts'
import { LAB_PROXY_IMAGE_DEFAULT, listDockerSqliteFiles } from '../../src/server/lab-proxy.ts'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../../src/server/lab-runner.ts'
import { labForkDbSnapshots } from '../../src/server/orchestration/run-fork-prewarm.ts'
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import type { LabForkTemplate } from '../../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import type { LabForkUniverse } from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import { AttachRunIngress } from '../../src/server/runtime/lab/lab-fork-ingress-proxy.ts'
import type { ForkSnapshots } from '../../src/server/runtime/lab/lab-fork-snapshot.ts'
import {
  hostForkSnapshots,
  probeCloningHost,
} from '../../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import { openForkStatementBracket } from '../../src/server/runtime/lab/lab-fork-statement-journal.ts'
import { discoverLabForkLiveDbs } from '../../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { buildLabContainerRunArgs } from '../../src/server/runtime/lab/lab-proxy-container-args.ts'
import type { LabContainerRunArgsInput } from '../../src/server/runtime/lab/lab-proxy-container-args.ts'
import { S0Ledger } from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from '../../src/server/runtime/lab/sandbox-rule.ts'
import { FRESH_STATE, hostBootedForks, databasesOf } from './fork-db-ports.ts'
import { labRunLabels } from './lab-run-labels.ts'
import {
  NO_RUN_RELAYS,
  REQUIRE_KVM,
  VM_CACHE,
  provisionedCloningHost,
  published,
} from './vm-host-artifacts.ts'
import { readLabRunRecord } from './lab-run-record.ts'
import { unwatchedForks } from './fork-sensor-watch.ts'

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const ROUND_TWO = { kind: 'independent_boot', why: 'round_two' } as const

const execFileAsync = promisify(execFile)
const raw = async (args: readonly string[], signal?: AbortSignal): Promise<string> =>
  (await execFileAsync('docker', [...args], { signal, maxBuffer: 64 * 1024 * 1024 })).stdout
const docker: DockerRunner = async (args, signal, role) => {
  assertSandboxRuleArgv(args, role ?? 'lab')
  return raw(args, signal)
}

/** One database server image and how to talk to it. */
export interface DbFlavor {
  readonly engine: 'postgres' | 'mysql' | 'mariadb'
  readonly image: string
  /** The `uid:gid` of its data directory, and where that is. */
  readonly user: string
  readonly dataDir: string
  readonly env: readonly string[]
  /** The argv after `exec <container>` that runs `sql` in database `app` and prints bare rows. */
  readonly client: (sql: string) => readonly string[]
  /** Creates table `notes` with exactly one row, and whatever else a clone must carry over. */
  readonly seed: string
  /** The program of the app: it answers `GET /` with 200 once it reached the server named `db`. */
  readonly appJs: string
  /** What the app does with its database: counts (and on `POST` adds) notes in it, or only connects. */
  readonly appAnswers: 'note_count' | 'greeting'
}

/** Every engine object of `kind` that carries the run's label. */
async function labelled(kind: 'container' | 'volume' | 'network', label: string) {
  const all = kind === 'container' ? ['--all'] : []
  const format = kind === 'container' ? '{{.Names}}' : '{{.Name}}'
  const out = await raw([kind, 'ls', ...all, '--format', format, '--filter', `label=${label}`])
  return out.split('\n').filter(Boolean).sort()
}

async function realDbLab(t: TestContext, flavor: DbFlavor, snapshots: ForkSnapshots) {
  const runId = `rdb-${flavor.engine}-${process.pid}-${Date.now().toString(36)}`
  const label = `dev.kovo.run=${runId}`
  const { signal } = t
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const stateDir = mkdtempSync(join(root, 'rdb-'))
  t.after(async () => {
    for (const kind of ['container', 'volume', 'network'] as const) {
      const live = await labelled(kind, label)
      const force = kind === 'network' ? [] : ['--force']
      if (live.length > 0) await raw([kind, 'rm', ...force, ...live])
    }
    rmSync(stateDir, { recursive: true, force: true })
  })
  const labels = labRunLabels(runId)
  const [net, liveDb] = [`kovo-lab-livenet-${runId}`, `kovo-lab-livedb-${runId}`]
  await docker(['network', 'create', '--driver', 'bridge', '--internal', ...labels, net], signal)
  const [uid, gid] = flavor.user.split(':')
  await docker(
    [
      ...['run', '-d', '--pull=never', '--name', liveDb, '--network', net, ...labels],
      // A booted lab names every service it runs; its discovery reads no other container.
      ...['--label', 'dev.kovo.service=db', '--network-alias', 'db', '--user', flavor.user],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--log-driver', 'json-file'],
      ...['--tmpfs', `${flavor.dataDir}:uid=${uid},gid=${gid},mode=0700`],
      ...[...flavor.env, '--', flavor.image],
    ],
    signal,
  )
  const execIn = (container: string, sql: string) => ['exec', container, ...flavor.client(sql)]
  const liveSql = async (sql: string) => (await docker(execIn(liveDb, sql), signal)).trim()
  while ((await liveSql('SELECT 1').catch(() => '')) !== '1') {
    // A server that exited, or was removed, never answers: rejects or fails here.
    const running = await raw(['inspect', '--format', '{{.State.Running}}', liveDb], signal)
    assert.equal(running.trim(), 'true', `${liveDb} runs`)
    await delay(300, null, { signal })
  }
  await liveSql(flavor.seed)

  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const exec: DbPlantExecutor = {
    run: (argv, s) => docker([...argv], s),
    listSqliteFiles: listDockerSqliteFiles,
    readSession: { kind: 'startup_one_shot' },
  }
  const runArgs: LabContainerRunArgsInput = {
    ...{ containerName: `kovo-lab-app-${runId}`, networkName: net, runId, serviceName: 'web' },
    ...{ imageName: LAB_PROXY_IMAGE_DEFAULT, cmd: ['node', '-e', flavor.appJs] },
    ...{ internalPort: 3000, env: {}, extraEnv: {}, mountArgs: [] },
    ...{ memoryLimit: '256m', cpus: '0.5', pidsLimit: 64, user: '1000:1000' },
    extraLabels: supervisor.ownerExtraLabels(),
    resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
    networkIdentity: { kind: 'service_aliases' },
  }
  // Its own compose project, as an attached app has: only then is a container of another project, whose network's owner is
  // gone for a moment, known to be none of this lab's. Other suites restart such containers on the same engine.
  const project = ['--label', `com.docker.compose.project=${runId}`]
  const [verb = '', ...launch] = buildLabContainerRunArgs(runArgs)
  const primaryId = (await docker([verb, ...project, ...launch], signal)).trim()
  const deps = { docker, exec, supervisor, relayImage: { kind: 'lab_proxy_default' } } as const
  const ingress = new AttachRunIngress(
    {
      ...deps,
      live: { endpoint: { kind: 'host' }, exec },
      pod: { endpoint: { kind: 'host' }, docker },
    },
    deps.relayImage,
    process.env,
  )
  t.after(() => ingress.drop(runId))
  const { proxyDir, proxyContainer } = await ingress.open(runId, signal)
  const template: LabForkTemplate = {
    ...{ runArgs, proxyDir, proxyContainer, services: [] },
    primaryContainer: { name: runArgs.containerName, id: primaryId },
    ...{ liveOrigin: 'http://127.0.0.1:4021', internalPort: 3000 },
    ...{ healthPath: '/', healthTimeoutMs: 120_000 },
  }
  const forks = hostBootedForks({
    ...{ ...deps, snapshots, s0: new S0Ledger(), templateFor: () => template },
    dbFronts: () => () => [],
    discover: (labRunId, s) => discoverLabForkLiveDbs(exec, { kind: 'kovo_lab', labRunId }, s),
    ...{ forkResolverFor: () => ({ kind: 'engine_internal' }), fsSentinelFor: () => undefined },
    watchForkSensors: unwatchedForks,
  })
  t.after(() => forks.disposeRun(labRunIds.of(runId)))
  const port = forks.portFor(labRunIds.of(runId))
  const open = async <N extends ForkNeed>(need: N): Promise<LabForkUniverse> => {
    const out = await port.fork(signal, need)
    return out.kind === 'forked' ? out.fork : assert.fail(JSON.stringify(out))
  }
  /** Run `sql` in the fork's own database, on the engine that runs it. */
  const forkSql = async (fork: LabForkUniverse, sql: string) => {
    const { connections, dbExecutor } = databasesOf(fork)
    return (await dbExecutor.run(execIn(connections[0].container, sql), signal)).trim()
  }
  const digest = async (fork: LabForkUniverse): Promise<string> => {
    const bound = labForkDbSnapshots(fork)
    const read = bound.kind === 'bound' ? await bound.digestScope(signal) : assert.fail('unbound')
    return read.kind === 'attested' ? read.digest : assert.fail(JSON.stringify(read))
  }
  /** What the run still holds beside its live stack once it is disposed. */
  const leaks = async () => ({
    containers: (await labelled('container', label)).filter(
      name => ![liveDb, runArgs.containerName].includes(name),
    ),
    volumes: await labelled('volume', label),
    networks: (await labelled('network', label)).filter(name => name !== net),
    record: readLabRunRecord(stateDir, runId),
    vmDirs: readdirSync(stateDir).filter(name => name.startsWith('kovo-lab-vm-')),
    vms: readdirSync('/proc').filter(pid => {
      try {
        return readFileSync(`/proc/${pid}/cmdline`, 'utf8').includes(`${stateDir}/kovo-lab-vm-`)
      } catch {
        return false // not a process, or one that just ended
      }
    }),
  })
  const dispose = async (): Promise<void> => {
    await forks.disposeRun(labRunIds.of(runId))
    await ingress.drop(runId)
  }
  return { port, open, forkSql, liveSql, digest, leaks, dispose, signal }
}

const NO_LEAKS = {
  ...{ containers: [], volumes: [], networks: [], record: null },
  ...{ vmDirs: [], vms: [] },
}

/** The fork's own journal, bound by its launch, holds a statement its server ran inside one bracket. */
async function assertJournalAttests(
  { forkSql, signal }: Awaited<ReturnType<typeof realDbLab>>,
  fork: LabForkUniverse,
): Promise<void> {
  const bound = fork.statementJournal
  const [journal] = bound.kind === 'bound' ? bound.journals() : assert.fail(bound.reason)
  if (journal === undefined) return assert.fail('no journal of the cloned server')
  const bracket = await openForkStatementBracket(journal.run, journal.source, signal)
  const sql = `SELECT 'marker ${randomBytes(8).toString('hex')}'`
  await forkSql(fork, sql)
  const read = await bracket.close(signal)
  if (read.kind !== 'complete' && read.kind !== 'positive_only')
    return assert.fail(JSON.stringify(read))
  // The suite's own Postgres client is the superuser, which may keep statements out of its log.
  assert.equal(read.kind, journal.source.kind === 'postgres' ? 'positive_only' : 'complete')
  assert.ok(read.statements.some(s => s.sql === sql))
}

/**
 * Every fork starts from exactly the frozen `S_0`, however it was made; what one writes is seen by itself alone (a row
 * another fork or the live server saw would be a false positive); and nothing is left once the run ends.
 */
async function assertForksIsolated(
  t: TestContext,
  flavor: DbFlavor,
  snapshots: ForkSnapshots,
  fresh: 'template_clone' | 'independent_boot',
): Promise<void> {
  const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
  const captured = published(t, 'lab.fork.vm_template_captured')
  const served = published(t, 'lab.fork.vm_clone_served')
  const lab = await realDbLab(t, flavor, snapshots)
  const { open, forkSql, liveSql, digest } = lab
  const [a, b, boot] = [await open(FRESH_STATE), await open(FRESH_STATE), await open(ROUND_TWO)]
  assert.deepEqual(
    [a, b].map(f => f.entropy.kind),
    [fresh, fresh],
    JSON.stringify(cold),
  )
  assert.equal(boot.entropy.kind, 'independent_boot')
  if (fresh === 'template_clone') {
    assert.equal(captured.length, 1, 'one capture for the whole run')
    assert.ok(served.length >= 2, 'each fork woke a clone of its own')
    assert.deepEqual(cold, [])
    t.diagnostic(`capture ${Math.round(Number(captured[0]?.captureMs))} ms`)
    t.diagnostic(`clones ${served.map(s => Math.round(Number(s.restoreMs))).join(', ')} ms`)
  } else assert.deepEqual([captured.length, served.length], [0, 0], 'no VM was started')

  const s0 = await digest(boot)
  for (const fork of [a, b]) {
    assert.equal(await digest(fork), s0, 'the databases a container boot of the same S_0 has')
    assert.equal((await fetch(fork.origin)).status, 200, 'the app reaches its own database')
  }
  const rows = 'SELECT COUNT(*) FROM notes'
  for (const fork of [a, b, boot]) assert.equal(await forkSql(fork, rows), '1')
  await forkSql(a, "INSERT INTO notes (body) VALUES ('written in a')")
  assert.notEqual(await digest(a), s0, 'the write moves its own digest')
  assert.equal(await forkSql(a, rows), '2')
  for (const fork of [b, boot]) {
    assert.equal(await digest(fork), s0, 'and no other')
    assert.equal(await forkSql(fork, rows), '1')
  }
  assert.equal(await liveSql(rows), '1', 'the live server is untouched')
  if (flavor.appAnswers === 'note_count') {
    const over = async (fork: LabForkUniverse, method: string) =>
      (await fetch(fork.origin, { method })).text()
    assert.equal(await over(a, 'POST'), '3', 'the app of a fork writes the database of that fork')
    assert.deepEqual([await over(b, 'GET'), await over(boot, 'GET')], ['1', '1'])
  }
  for (const fork of [b, boot]) await assertJournalAttests(lab, fork)
  await a.dispose()
  const next = await open(FRESH_STATE)
  assert.equal(next.entropy.kind, fresh)
  assert.equal(await digest(next), s0, 'a later fork starts from S_0 again')
  await lab.dispose()
  assert.deepEqual(await lab.leaks(), NO_LEAKS)
}

/** This flavor's forks on a host without VM artifacts, and on one that clones. */
export function registerForkIsolationSuite(flavor: DbFlavor): void {
  const skip = REQUIRE_DOCKER ? false : 'KOVO_REQUIRE_DOCKER_TESTS is not set'
  test(`${flavor.image}: container boots of one S_0 are isolated, and start no VM`, { skip }, t =>
    assertForksIsolated(
      t,
      flavor,
      hostForkSnapshots(join(VM_CACHE, 'absent'))(NO_RUN_RELAYS),
      'independent_boot',
    ),
  )
  test(`${flavor.image}: VM clones hold exactly what a container boot holds`, { skip }, async t => {
    if (REQUIRE_KVM) await provisionedCloningHost(t.signal)
    const home = REQUIRE_KVM ? VM_CACHE : join(homedir(), '.kovo')
    const host = await probeCloningHost(home)
    if (host.kind === 'cold_docker_only') return t.skip(host.detail)
    await assertForksIsolated(t, flavor, hostForkSnapshots(home)(NO_RUN_RELAYS), 'template_clone')
  })
}
