/** Collecting whole benchmark folders for the run viewer, delivering them to the shared machine, and its installer. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { parseRemoteDest } from '../tools/run-viewer/collect/deliver.ts'
import { type Manifest, readManifest, recordRun } from '../tools/run-viewer/collect/manifest.ts'
import { destProblem, storageReport } from '../tools/run-viewer/collect/destination.ts'

const VIEWER = join(import.meta.dirname, '../tools/run-viewer')
const SWEEP = join(VIEWER, 'collect/sweep.mts')
const INSTALL = join(VIEWER, 'deploy/install.sh')
const LOGIN = 'planted-login-7f3a9c21e4b8d605'
const ORIGIN = 'https://app-a.example.test'
const DAY_MS = 86_400_000

interface Machine {
  readonly home: string
  readonly root: string
  readonly dest: string
  readonly env: NodeJS.ProcessEnv
}

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-sweep-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function machine(dir: string): Machine {
  const root = join(dir, 'runs/nightly')
  mkdirSync(root, { recursive: true })
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ HOME: dir, KOVO_TMPDIR: join(dir, 'work'), KOVO_DATA_DIR: join(dir, 'kovo-data') },
    // How full this machine's disk is must not decide these tests.
    KOVO_RUN_VIEWER_MIN_FREE_GB: '0',
  }
  for (const name of ['BENCH_HOST', 'KOVO_RUN_VIEWER_SWEEP_ROOTS', 'KOVO_RUN_VIEWER_REMOTE_DEST'])
    delete env[name]
  delete env.XDG_CONFIG_HOME
  return { home: dir, root, dest: join(dir, 'share/runs'), env }
}

/** One benchmark folder with one run; returns the run's ID. */
function addRun(root: string, cell: string, status = 'complete'): string {
  const data = join(root, cell, 'data')
  const store = new Store(data)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN], environment: 'public' },
  })
  const persona = createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'owner_a', roleLabel: 'Owner' },
    ...{ originAllowlist: [ORIGIN], authKind: 'bearer', secret: LOGIN, canaryMarkers: [] },
  })
  const { id } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check app-a', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [persona.id], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  store.close()
  edit(root, cell, `UPDATE runs SET status = '${status}'`)
  mkdirSync(join(data, 'scratch', id), { recursive: true })
  writeFileSync(join(data, 'scratch', id, 'notes.txt'), `sent ${LOGIN}`)
  return id
}

function edit(root: string, cell: string, sql: string): void {
  const db = new DatabaseSync(join(root, cell, 'data/kovo.sqlite'))
  db.exec('PRAGMA foreign_keys = OFF')
  db.exec(sql)
  db.exec('PRAGMA journal_mode = DELETE')
  db.close()
}

function sweep(m: Machine, args: readonly string[] = [], env: NodeJS.ProcessEnv = {}) {
  const given = ['--roots', m.root, '--dest', m.dest, '--from', 'worker-1', ...args]
  return spawnSync(process.execPath, [SWEEP, ...given], {
    encoding: 'utf8',
    env: { ...m.env, ...env },
  })
}

function sweepJson(m: Machine, args: readonly string[] = [], env: NodeJS.ProcessEnv = {}) {
  const { stdout, stderr } = sweep(m, [...args, '--json'], env)
  assert.notEqual(stdout, '', stderr)
  return JSON.parse(stdout)
}

/** Every path under `dir` with its kind, mode, time and bytes. */
function snapshot(dir: string): string[] {
  return readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .sort()
    .map(name => {
      const stat = lstatSync(join(dir, name))
      const bytes = stat.isFile() ? readFileSync(join(dir, name)).toString('base64') : ''
      return `${name} ${stat.mode} ${stat.mtimeMs} ${bytes}`
    })
}

test('a sweep copies every finished run once, and a second one changes nothing', t => {
  const m = machine(tempDir(t))
  const ids = [addRun(m.root, 'cell-1'), addRun(m.root, 'cell-2')]
  addRun(m.root, 'cell-3', 'running')
  mkdirSync(join(m.root, 'not-a-run'))
  addRun(m.home, 'elsewhere')
  const before = snapshot(m.root)

  const first = sweep(m)
  assert.equal(first.status, 0, first.stderr)
  assert.match(
    first.stdout,
    /^collected: 2, already_collected: 0, not_copied: 0, refused: 0, unfinished: 1\nstorage: 2 runs, \d+ bytes, ~\d+ bytes\/day\n/,
  )
  assert.deepEqual(snapshot(m.root), before)
  assert.deepEqual(Object.keys(readManifest(m.dest).runs).sort(), [...ids].sort())
  for (const id of ids)
    assert.equal(
      readFileSync(join(m.dest, 'runs', id, 'scratch', id, 'notes.txt'), 'utf8').includes(LOGIN),
      false,
    )
  for (const line of ['.', 'runs']) assert.equal(lstatSync(join(m.dest, line)).mode & 0o777, 0o700)

  const after = snapshot(m.dest)
  const second = sweepJson(m)
  assert.deepEqual([second.collected, second.already_collected], [0, 2])
  assert.deepEqual(snapshot(m.dest), after)
})

test('a run found on two machines is kept once', t => {
  const m = machine(tempDir(t))
  const id = addRun(m.root, 'cell-1')
  assert.equal(sweepJson(m).collected, 1)
  const other = join(m.home, 'other')
  cpSync(m.root, other, { recursive: true })
  const again = sweepJson({ ...m, root: other }, ['--from', 'worker-2'])
  assert.deepEqual([again.collected, again.already_collected, again.totalRuns], [0, 1, 1])
  assert.equal(readManifest(m.dest).runs[id]?.from, 'worker-1')
})

test('runs that cannot be copied are listed with the reason and do not stop the sweep', t => {
  const m = machine(tempDir(t))
  const older = addRun(m.root, 'cell-1')
  edit(m.root, 'cell-1', 'ALTER TABLE assignments DROP COLUMN session_id')
  const locked = addRun(m.root, 'cell-2')
  rmSync(join(m.root, 'cell-2/data/credentials'), { recursive: true })
  mkdirSync(join(m.root, 'cell-3'))
  writeFileSync(join(m.root, 'cell-3/kovo.sqlite'), 'half-written')
  const fine = addRun(m.root, 'cell-4')

  const { status, stdout, stderr } = sweep(m)
  assert.equal(status, 0, stderr)
  assert.match(
    stdout,
    /^collected: 1, already_collected: 0, not_copied: 2 \(logins could not be loaded: 1, run database could not be read: 1\), refused: 0/,
  )
  assert.match(stdout, /^skipped, in an older format: 1$/m)
  assert.ok(!(stdout + stderr).includes(older))
  const { runs } = readManifest(m.dest)
  assert.equal(runs[fine]?.status, 'collected')
  assert.deepEqual(Object.keys(runs).sort(), [locked, fine].sort())
  const entry = runs[locked]
  assert.equal(entry?.status, 'not_copied')
  assert.equal(entry.reason, 'logins could not be loaded')

  // Counted again, though not tried again.
  const list = readFileSync(join(m.dest, 'manifest.json'), 'utf8')
  const second = sweep(m)
  assert.match(second.stdout, /not_copied: 2 \(logins could not be loaded: 1,/)
  assert.match(
    second.stderr,
    /logins could not be loaded .*nothing it failed on has changed since$/m,
  )
  assert.equal(readFileSync(join(m.dest, 'manifest.json'), 'utf8'), list)
})

test('runs are found however deep a benchmark put them, and named after their place', t => {
  const m = machine(tempDir(t))
  const root = join(m.home, 'runs')
  const cell = addRun(root, 'bench-a/cells/cells/cell-1/out')
  const agentic = addRun(root, 'org-bench/batch-1/app-b/white_box/agentic')
  const beside = addRun(root, 'bench-a/cells/cells/cell-1/out/again')
  const direct = addRun(root, 'nightly/cell-2')
  // Finished only by the summary beside `data/`.
  edit(root, 'bench-a/cells/cells/cell-1/out', "UPDATE runs SET status = 'budget_paused'")
  writeFileSync(join(root, 'bench-a/cells/cells/cell-1/out/summary.json'), '{}')
  const before = snapshot(root)

  const swept = sweepJson({ ...m, root })
  assert.deepEqual([swept.collected, swept.refused, swept.olderFormatSkipped], [4, 0, 0])
  assert.deepEqual(snapshot(root), before)
  const { runs } = readManifest(m.dest)
  const labels = (id: string) => [runs[id]?.benchmark, runs[id]?.app]
  assert.deepEqual(labels(cell), ['bench-a', 'cell-1'])
  assert.deepEqual(labels(agentic), ['org-bench', 'app-b'])
  assert.deepEqual(labels(beside), ['bench-a', 'again'])
  assert.deepEqual(labels(direct), ['nightly', 'cell-2'])
  assert.equal(existsSync(join(m.dest, 'runs', cell, 'summary.json')), true)
  // The same folder by two names is read once.
  const twice = sweepJson({ ...m, root: `${root},${join(root, 'nightly')}` })
  assert.deepEqual([twice.collected, twice.already_collected], [0, 4])
})

test('a sweep enters no skipped folder, no link, no run folder and no cleaned copy', t => {
  const m = machine(tempDir(t))
  const id = addRun(m.root, 'cell-1')
  addRun(m.home, 'outside')
  for (const place of [
    ...['node_modules/x', '.git/x', '.cache/x', 'credentials/x', 'worktrees/x', 'repo/x', 'src/x'],
    ...['checkout/x', 'checkouts/x', 'dist/x', 'build/x', 'scratch/x', 'artifacts/x'],
    ...[
      'sessions/x',
      'transcripts/x',
      '.incoming/x',
      '.staging/x',
      'cell-1/data/below',
      'copied/x',
    ],
  ])
    cpSync(join(m.home, 'outside'), join(m.root, place), { recursive: true })
  writeFileSync(join(m.root, 'copied/x/data/.viewer-cleaned.json'), '{}')
  symlinkSync(join(m.home, 'outside'), join(m.root, 'linked'))
  symlinkSync(m.root, join(m.root, 'loop'))

  const { collected, not_copied, refused } = sweepJson(m)
  assert.deepEqual([collected, not_copied, refused], [1, 0, 0])
  assert.deepEqual(Object.keys(readManifest(m.dest).runs), [id])
})

test('a folder that may not be read is reported and does not stop the sweep', t => {
  const m = machine(tempDir(t))
  addRun(m.root, 'cell-1')
  const closed = join(m.root, 'a-closed')
  mkdirSync(closed, { mode: 0 })
  if (process.getuid?.() === 0) return t.skip('root reads every folder')
  const { status, stdout, stderr } = sweep(m, ['--json'])
  chmodSync(closed, 0o700) // so the test's own cleanup can remove it
  assert.equal(status, 0, stderr)
  assert.match(stderr, /^passed over: .*a-closed/m)
  const { collected, unreadableFolders } = JSON.parse(stdout)
  assert.deepEqual([collected, unreadableFolders], [1, 1])
})

test('older-format runs are counted, and the lines earlier sweeps gave them are dropped', t => {
  const { worker, shared, toShared } = twoMachines(t)
  // One lacks what the viewer needs, one only what reading the logins needs, one is no Kovo database any more.
  const older = addRun(worker.root, 'cell-1')
  edit(worker.root, 'cell-1', 'ALTER TABLE assignments DROP COLUMN session_id')
  addRun(worker.root, 'cell-2')
  edit(worker.root, 'cell-2', 'DROP TABLE personas')
  addRun(worker.root, 'cell-3')
  edit(worker.root, 'cell-3', 'ALTER TABLE runs RENAME COLUMN id TO old_id')
  // A newer Kovo's database only has more, which is worth a line.
  const newer = addRun(worker.root, 'cell-4')
  edit(worker.root, 'cell-4', 'ALTER TABLE runs ADD COLUMN from_the_future TEXT')
  const locked = randomUUID()
  const line = (runId: string, reason: string) => ({
    ...{ status: 'not_copied' as const, runId, from: 'worker-1', reason, benchmark: null },
    ...{ app: null, kovoVersion: null, result: null, costUsd: null, startedAt: null },
    recordedAt: '2026-01-01T00:00:00.000Z',
  })
  const inbox = join(shared.dest, '.incoming/worker-1')
  for (const list of [worker.dest, shared.dest, inbox]) {
    mkdirSync(list, { recursive: true })
    recordRun(list, line(older, 'older format'))
    recordRun(list, line(randomUUID(), 'run database is damaged or from another Kovo version'))
    recordRun(list, line(locked, 'logins could not be loaded'))
  }

  const swept = sweepJson(worker, toShared)
  assert.deepEqual([swept.olderFormatSkipped, swept.not_copied, swept.collected], [3, 1, 0])
  const reasons = (dest: string) =>
    Object.values(readManifest(dest).runs).map(run => [
      run.runId,
      run.status === 'not_copied' && run.reason,
    ])
  assert.deepEqual(reasons(worker.dest), [
    [locked, 'logins could not be loaded'],
    [newer, 'run database is damaged or from a newer Kovo version'],
  ])
  // A machine whose sweep is not updated yet still sends such a line.
  recordRun(inbox, line(older, 'older format'))
  sweepJson(shared, ['--bench-host', hostname()])
  assert.ok(reasons(shared.dest).every(([id]) => id === locked || id === newer))
  assert.equal(readManifest(shared.dest).runs[locked]?.status, 'not_copied')
  const after = snapshot(shared.dest)
  sweepJson(shared, ['--bench-host', hostname()])
  assert.deepEqual(snapshot(shared.dest), after)
})

test('the storage report counts copies and spreads their size over the days since the first', t => {
  const dest = tempDir(t)
  const empty: Manifest = { version: 1, runs: {}, machines: {} }
  const now = Date.parse('2026-01-11T00:00:00Z')
  assert.deepEqual(storageReport(dest, empty, now), { totalRuns: 0, totalBytes: 0, bytesPerDay: 0 })

  const labels = { benchmark: null, app: null, kovoVersion: null, result: null }
  const entry = (runId: string, ageDays: number) => ({
    ...{ status: 'collected' as const, runId, from: 'worker-1', ...labels, costUsd: null },
    ...{ startedAt: null, omittedFiles: [] },
    collectedAt: new Date(now - ageDays * DAY_MS).toISOString(),
  })
  for (const id of ['a', 'b']) {
    mkdirSync(join(dest, 'runs', id), { recursive: true })
    writeFileSync(join(dest, 'runs', id, 'file'), 'x'.repeat(500))
  }
  const two = { ...empty, runs: { a: entry('a', 10), b: entry('b', 2) } }
  assert.deepEqual(storageReport(dest, two, now), {
    ...{ totalRuns: 2, totalBytes: 1000, bytesPerDay: 100 },
  })
  // All copied just now: one day, not a division by nothing.
  const fresh = { ...empty, runs: { a: entry('a', 0) } }
  assert.equal(storageReport(dest, fresh, now).bytesPerDay, 1000)
})

test('a destination that a scan, sandbox or checkout can reach is refused before anything is written', t => {
  const m = machine(tempDir(t))
  addRun(m.root, 'cell-1')
  mkdirSync(join(m.home, 'checkout/.git'), { recursive: true })
  for (const dest of [
    ...[join(m.root, 'copies'), join(m.home, 'runs'), join(m.home, 'checkout/copies')],
    ...[join(m.home, 'kovo-data/copies'), join(m.home, 'work/copies')],
  ]) {
    const { status, stderr } = sweep({ ...m, dest })
    assert.equal(status, 2, dest)
    assert.match(stderr, /^refused: the destination /)
    assert.equal(existsSync(join(dest, 'manifest.json')), false)
  }
  assert.match(destProblem(join(m.root, 'cell-1/x'), [])!, /inside the run folder/)
  assert.equal(destProblem(m.dest, [m.root]), null)
})

test('an existing destination is made owner-only', t => {
  const m = machine(tempDir(t))
  mkdirSync(m.dest, { recursive: true, mode: 0o755 })
  assert.equal(sweep(m).status, 0)
  assert.equal(lstatSync(m.dest).mode & 0o777, 0o700)
})

test('the shared machine is kovo-worker-4 unless the variable or the flag says otherwise', t => {
  const m = machine(tempDir(t))
  assert.equal(sweepJson(m).benchHost, 'kovo-worker-4')
  assert.equal(sweepJson(m, [], { BENCH_HOST: 'worker-8' }).benchHost, 'worker-8')
  const both = sweepJson(m, ['--bench-host', 'worker-9'], { BENCH_HOST: 'worker-8' })
  assert.equal(both.benchHost, 'worker-9')
  const mismatch = sweep(m, ['--bench-host', 'worker-9', '--remote-dest', 'worker-8:runs'])
  assert.equal(mismatch.status, 2)
  assert.match(mismatch.stderr, /must be on the shared machine, worker-9/)
})

test('roots come from the flag or the variable only, and a missing one is reported', t => {
  const m = machine(tempDir(t))
  addRun(m.root, 'cell-1')
  const run = (env: NodeJS.ProcessEnv) =>
    spawnSync(process.execPath, [SWEEP, '--dest', m.dest, '--json'], {
      encoding: 'utf8',
      env: { ...m.env, ...env },
    })
  assert.equal(run({}).status, 2)
  assert.equal(existsSync(m.dest), false)
  const swept = run({ KOVO_RUN_VIEWER_SWEEP_ROOTS: '~/gone,~/runs/nightly' })
  assert.equal(swept.status, 1)
  assert.match(swept.stderr, /^refused: root could not be read .*gone/)
  assert.equal(JSON.parse(swept.stdout).collected, 1)
})

test('a remote destination is a host and a plain path', () => {
  assert.deepEqual(parseRemoteDest('kovo@worker-9:~/share/runs/'), {
    ...{ login: 'kovo@worker-9', host: 'worker-9', path: 'share/runs' },
  })
  assert.equal(parseRemoteDest('worker-9:/srv/runs')?.path, '/srv/runs')
  assert.equal(parseRemoteDest('worker-9:.local/share')?.path, '.local/share')
  for (const text of ['/srv/runs', 'worker-9:', 'worker-9:/', '-oX=1:runs', 'a:$(id)', 'a:b c'])
    assert.equal(parseRemoteDest(text), null, text)
})

/** Two machines, with an `ssh` that runs its command in the shared machine's home folder. */
function twoMachines(t: TestContext) {
  const dir = tempDir(t)
  const worker = machine(join(dir, 'worker'))
  const shared = machine(join(dir, 'shared'))
  const shim = join(dir, 'bin/ssh')
  mkdirSync(dirname(shim))
  writeFileSync(
    shim,
    `#!/bin/sh
while [ "$1" = -o ]; do shift 2; done
[ "$1" = worker-9 ] || { echo "no route to $1" >&2; exit 255; }
shift
cd '${shared.home}' && HOME='${shared.home}' exec sh -c "$*"
`,
    { mode: 0o755 },
  )
  worker.env.PATH = `${dirname(shim)}:${process.env.PATH}`
  const toShared = ['--bench-host', 'worker-9', '--remote-dest', 'worker-9:share/runs']
  return { worker, shared, toShared }
}

test('copies are delivered to the shared machine and moved in there once', t => {
  const { worker, shared, toShared } = twoMachines(t)
  const id = addRun(worker.root, 'cell-1')
  const locked = addRun(worker.root, 'cell-2')
  rmSync(join(worker.root, 'cell-2/data/credentials'), { recursive: true })

  assert.equal(sweepJson(worker, toShared).delivered, 1)
  const inbox = join(shared.dest, '.incoming/worker-1')
  for (const name of ['.', ...readdirSync(inbox, { recursive: true, encoding: 'utf8' })]) {
    const stat = lstatSync(join(inbox, name))
    assert.equal(stat.mode & 0o777, stat.isDirectory() ? 0o700 : 0o600, name)
  }
  // Not moved in yet: sent again, which must do no harm.
  assert.equal(sweepJson(worker, toShared).delivered, 1)

  const onShared = ['--bench-host', hostname()]
  const received = sweepJson(shared, onShared)
  assert.deepEqual([received.received, received.totalRuns, received.problems], [1, 1, []])
  const manifest = readManifest(shared.dest)
  assert.equal(manifest.runs[id]?.from, 'worker-1')
  const failed = manifest.runs[locked]
  assert.ok(failed?.status === 'not_copied')
  // What it failed on is a matter of the worker's own files.
  assert.equal(failed.failure, undefined)
  const failedThere = readManifest(worker.dest).runs[locked]
  assert.ok(failedThere?.status === 'not_copied' && failedThere.failure)
  assert.ok(manifest.machines['worker-1'])
  assert.deepEqual(
    snapshot(join(shared.dest, 'runs', id)).map(line => line.split(' ')[0]),
    snapshot(join(worker.dest, 'runs', id)).map(line => line.split(' ')[0]),
  )

  assert.equal(sweepJson(worker, toShared).delivered, 0)
  const after = snapshot(shared.dest)
  assert.equal(sweepJson(shared, onShared).received, 0)
  assert.deepEqual(snapshot(shared.dest), after)
})

test('a delivery that is not a marked, whole copy is left in its inbox', t => {
  const { worker, shared, toShared } = twoMachines(t)
  const id = addRun(worker.root, 'cell-1')
  sweepJson(worker, toShared)
  const copy = join(shared.dest, '.incoming/worker-1/runs', id)
  rmSync(join(copy, '.viewer-cleaned.json'))
  const { problems, received } = sweepJson(shared, ['--bench-host', hostname()])
  assert.equal(received, 0)
  assert.match(problems[0], /not marked cleaned/)
  assert.equal(existsSync(copy), true)
  assert.equal(existsSync(join(shared.dest, 'runs', id)), false)
})

test('a delivery that fails is reported, and the copies stay on this machine', t => {
  const { worker } = twoMachines(t)
  addRun(worker.root, 'cell-1')
  const args = ['--bench-host', 'worker-7', '--remote-dest', 'worker-7:share/runs']
  const { status, stdout, stderr } = sweep(worker, args)
  assert.equal(status, 1)
  assert.match(stdout, /^collected: 1,/)
  assert.match(stderr, /^failed: delivery to worker-7: rsync exited .*no route to worker-7/)
})

function install(m: Machine, ...args: string[]) {
  return spawnSync(INSTALL, ['--roots', m.root, ...args], { encoding: 'utf8', env: m.env })
}

test('the installer refuses public and unclear addresses', t => {
  const m = machine(tempDir(t))
  for (const host of ['0.0.0.0', '::', '0', '8.8.8.8', '::ffff:8.8.8.8', '2001:db8::1', 'a.test']) {
    const { status, stdout, stderr } = install(m, '--dry-run', '--bind-host', host)
    assert.equal(status, 2, host)
    assert.equal(stdout, '')
    assert.match(stderr, /must be a loopback or private address/)
  }
  for (const host of ['127.0.0.1', '::1', '100.100.1.2', '192.168.1.5']) {
    const { status, stdout, stderr } = install(m, '--dry-run', '--bind-host', host)
    assert.equal(status, 0, stderr)
    assert.ok(stdout.includes(`--host "${host}"`))
  }
  assert.equal(existsSync(join(m.home, '.config')), false)
  assert.equal(existsSync(join(m.home, '.local')), false)
})

test('the installer writes the units and an owner-only token, and keeps the token when run again', t => {
  const m = machine(tempDir(t))
  const first = install(m)
  assert.equal(first.status, 0, first.stderr)
  assert.match(first.stdout, /systemctl --user enable --now kovo-run-viewer\.service/)
  const config = join(m.home, '.config')
  const units = join(config, 'systemd/user')
  assert.deepEqual(readdirSync(units).sort(), [
    'kovo-run-viewer-sweep.service',
    'kovo-run-viewer-sweep.timer',
    'kovo-run-viewer.service',
  ])
  const viewer = readFileSync(join(units, 'kovo-run-viewer.service'), 'utf8')
  assert.match(viewer, /^Restart=on-failure$/m)
  assert.match(viewer, /--host "127\.0\.0\.1"$/m)
  const collecting = readFileSync(join(units, 'kovo-run-viewer-sweep.service'), 'utf8')
  assert.match(collecting, /^Environment="BENCH_HOST=kovo-worker-4"$/m)
  assert.ok(collecting.includes(`KOVO_RUN_VIEWER_SWEEP_ROOTS=${m.root}"`))
  for (const text of [viewer, collecting]) assert.doesNotMatch(text, /@[A-Z_]+@/)

  const tokenFile = join(config, 'kovo-run-viewer/token.env')
  const token = readFileSync(tokenFile, 'utf8')
  assert.match(token, /^KOVO_RUN_VIEWER_TOKEN=[\w-]{32,}\n$/)
  assert.ok(!(first.stdout + first.stderr + viewer).includes(token.trim().split('=')[1]!))
  assert.equal(lstatSync(tokenFile).mode & 0o777, 0o600)
  assert.equal(lstatSync(join(m.home, '.local/share/kovo-run-viewer/runs')).mode & 0o777, 0o700)

  const before = readdirSync(units).map(name => readFileSync(join(units, name), 'utf8'))
  assert.equal(install(m).status, 0)
  assert.equal(readFileSync(tokenFile, 'utf8'), token)
  assert.deepEqual(
    readdirSync(units).map(name => readFileSync(join(units, name), 'utf8')),
    before,
  )
})
