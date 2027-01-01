/**
 * A process that died left a run `running`. Until recovery has paused it, the engine would go on with it and spend model
 * money, so a start whose recovery fails starts no engine, says why, and tries again. A real store on disk refuses the
 * write; the server entry, the built server and `kovo scan` each run in a process of their own.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { newRun } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'
import { runNode } from './helpers/drainer-fixture.ts'
import { HARDENED_NODE_FLAGS, spawnKovoServer } from './helpers/kovo-server.ts'
import { placeRun } from './helpers/place-run.ts'
import { admitTestRepos, makeTestRepo } from './helpers/repo-admission.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'

const ROOT = resolve(import.meta.dirname, '..')
const REFUSE = `CREATE TRIGGER refuse_pause BEFORE UPDATE OF status ON runs WHEN NEW.status = 'paused'
  BEGIN SELECT RAISE(ABORT, 'simulated full disk'); END`
const ACCEPT = 'DROP TRIGGER refuse_pause'

/** A data directory as a dead process leaves it. */
async function crashed(t: TestContext, recovery: 'works' | 'fails') {
  const root = mkdtempSync(join(tmpdir(), 'kovo-failed-recovery-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const dataDir = join(root, 'out', 'data')
  mkdirSync(dataDir, { recursive: true })
  const store = new Store(dataDir)
  await seedEnabledModelProfile(store)
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Crashed scan',
    seeds: ['https://app-a.example'],
    environment: 'public',
  })
  const { id: runId } = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Crashed scan',
      capabilityTier: 1,
    }),
  )
  placeRun(store, runId, { phase: 'threat_model', status: 'running' })
  if (recovery === 'fails') store.client.exec(REFUSE)
  store.close()
  const env = {
    ...process.env,
    KOVO_DATA_DIR: dataDir,
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_NODE_LOCKS_DIR: join(root, 'node-locks'),
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_OFFLINE: '1',
  }
  const read = <T>(sql: string): T[] => {
    const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'), { readOnly: true })
    try {
      return db.prepare(sql).all(runId) as T[]
    } finally {
      db.close()
    }
  }
  const status = () => read<{ status: string }>('SELECT status FROM runs WHERE id = ?')[0]!.status
  const kinds = () =>
    read<{ kind: string }>('SELECT kind FROM events WHERE run_id = ? ORDER BY id').map(e => e.kind)
  return { root, dataDir, env, runId, status, kinds, before: kinds() }
}

/** The server entry, then a wake as any settings request sends it, then a second request once the disk accepts writes. */
const boot = (runId: string) => `
  const { initialize } = await import(${JSON.stringify(join(ROOT, 'src/server.ts'))})
  const { execution } = await import(${JSON.stringify(join(ROOT, 'src/server/execution.ts'))})
  const { setTimeout: delay } = await import('node:timers/promises')
  const wake = () => { try { execution().wake(); return 'woken' } catch (error) { return error.message } }
  const runtime = initialize({ maintenance: false })
  const seen = async () => {
    const wakeSaid = wake()
    await delay(300)
    return { wakeSaid, status: runtime.store.run(${JSON.stringify(runId)}).status }
  }
  const first = await seen()
  runtime.store.client.exec('DROP TRIGGER IF EXISTS refuse_pause')
  initialize()
  const second = await seen()
  console.log(JSON.stringify({ first, second, started: execution().startup !== null }))
  await runtime.dispose()
  process.exit(0)`

for (const recovery of ['works', 'fails'] as const)
  test(`server entry: recovery ${recovery}`, async t => {
    const { env, runId, kinds, before } = await crashed(t, recovery)
    const r = await runNode(
      t,
      [...HARDENED_NODE_FLAGS, '--input-type=module', '-e', boot(runId)],
      env,
      ROOT,
    )
    assert.equal(r.code, 0, r.stderr)
    const { first, second, started } = JSON.parse(r.stdout.trim().split('\n').at(-1)!)
    assert.deepEqual(kinds().slice(before.length), ['interrupted'], 'the run was only paused')
    if (recovery === 'works') {
      assert.deepEqual(first, { wakeSaid: 'woken', status: 'paused' })
      assert.doesNotMatch(r.stderr, /Crash recovery/)
    } else {
      assert.equal(first.status, 'running', 'nothing touched the run')
      assert.match(first.wakeSaid, /no scan can run: .*simulated full disk/)
      assert.match(r.stderr, /Crash recovery of the store failed.*simulated full disk/s)
    }
    assert.deepEqual(second, { wakeSaid: 'woken', status: 'paused' })
    assert.equal(started, true)
  })

const built = existsSync(join(ROOT, 'build/server/server.js'))
for (const recovery of ['works', 'fails'] as const)
  test(
    `built server: recovery ${recovery}`,
    { skip: built ? false : 'build/server/server.js not built (run `npm run build`)' },
    async t => {
      const { dataDir, env, status, kinds, before } = await crashed(t, recovery)
      const server = await spawnKovoServer({
        dataDir,
        cwd: ROOT,
        env,
        teardown: { defer: fn => t.after(fn) },
      })
      const listening = new DatabaseSync(join(dataDir, 'kovo.sqlite'), { readOnly: true })
      // The way back from an update asks the database whether a server has listened with it.
      const counted = "SELECT value FROM store_settings WHERE key = 'servers_listened'"
      assert.equal(listening.prepare(counted).get()?.value, '1')
      listening.close()
      const session = readFileSync(join(dataDir, 'local-session'), 'utf8').trim()
      const openPage = async () => {
        const page = await fetch(server.origin, { headers: { Cookie: `kovo_local=${session}` } })
        return `${page.status} ${await page.text()}`
      }
      if (recovery === 'fails') {
        assert.match(await openPage(), /^500 .*no scan can run: simulated full disk/s)
        assert.match(server.output(), /Crash recovery of the store failed.*simulated full disk/s)
        assert.equal(status(), 'running')
        const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
        db.exec(ACCEPT)
        db.close()
      } else assert.doesNotMatch(server.output(), /Crash recovery/)
      assert.match(await openPage(), /^200 /)
      await server.stop('SIGTERM')
      assert.equal(status(), 'paused')
      assert.deepEqual(kinds().slice(before.length), ['interrupted'])
    },
  )

for (const recovery of ['works', 'fails'] as const)
  test(`kovo scan over the directory of a dead scan: recovery ${recovery}`, async t => {
    const { root, env, runId, status, kinds, before } = await crashed(t, recovery)
    const scanEnv = { ...env, HOME: join(root, 'home'), KOVO_DATA_DIR: join(root, 'operator') }
    admitTestRepos(scanEnv)
    // The dead run saved no checkpoint, so a scan that gets past recovery ends at once, and asks no model.
    const scan = ['scan', '--origin', 'http://127.0.0.1:9', '--resume-run', runId]
    const r = await runNode(
      t,
      [
        ...[...HARDENED_NODE_FLAGS, join(ROOT, 'scripts/cli.ts'), ...scan],
        ...['--repo', makeTestRepo(t), '--output-dir', join(root, 'out')],
      ],
      scanEnv,
      ROOT,
    )
    assert.equal(r.code, 1, r.stderr)
    const past = /saved no surface checkpoint/
    if (recovery === 'works') {
      assert.match(r.stderr, past)
      assert.equal(status(), 'paused')
      return
    }
    assert.match(r.stderr, /Scan failed: .*simulated full disk/)
    assert.doesNotMatch(r.stderr, past)
    assert.equal(status(), 'running')
    assert.deepEqual(kinds(), before)
  })
