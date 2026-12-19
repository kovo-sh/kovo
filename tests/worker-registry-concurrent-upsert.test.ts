/**
 * worker-registry.json read-modify-write is serialized by an owner-checked `<registry>.lock`: N real
 * dispatch processes released through one barrier each register start -> several upserts -> exit against
 * the same KOVO_STATE_DIR, and every row survives with its final update (no lost writes). A lock left by a
 * dead holder, or a token-less lock stale by mtime, is reclaimed; a live fresh lock fails closed after the
 * timeout with a coded error, and the lock is always released when the critical section throws.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { withFileLockSync } from '../scripts/lib/file-lock.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const REGISTRY_URL = pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'worker-registry.mjs')).href
const WORKERS = 10
const ROUNDS = 4

interface Row {
  status?: string
  round?: number
  exitCode?: number | null
}
interface RegistryModule {
  upsertWorkerRegistry(path: string, key: string, patch: Record<string, unknown>): Row | null
}
const registry = (await import(REGISTRY_URL)) as RegistryModule

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-registry-lock-'))
  dirs.push(d)
  return d
}

function makeCheckout(): string {
  const wt = tmp()
  const id = [
    '-c',
    'user.name=t',
    '-c',
    'user.email=t@example.invalid',
    '-c',
    'commit.gpgsign=false',
  ]
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['commit', '-q', '--allow-empty', '-m', 'init'],
  ]) {
    const r = spawnSync('git', ['-C', wt, ...id, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  return wt
}

/** A PID that has exited (reaped), so `kill(pid, 0)` reports ESRCH. */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  return Number(r.stdout)
}

// One real dispatch lifecycle per child: start -> ROUNDS upserts -> exit, all against the shared registry.
const CHILD = `
import { existsSync, writeFileSync } from 'node:fs'
const reg = await import(process.env.REG_URL)
const sleep = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
const errors = { write: t => process.stderr.write(t) }
writeFileSync(process.env.READY_FILE, '')
const barrierDeadline = Date.now() + 5000
while (!existsSync(process.env.GO_FILE)) {
  if (Date.now() > barrierDeadline) process.exit(5)
  sleep(1)
}
const handle = reg.registerWorkerStart(
  { worktree: process.env.WT, opts: { mode: 'ops', tier: 'local' }, model: 'm' },
  { env: process.env, stderr: errors, spawnImpl: () => ({}) },
)
if (!handle) process.exit(3)
for (let round = 0; round < ${ROUNDS}; round++) {
  if (!reg.upsertWorkerRegistry(handle.path, handle.stream, { round })) process.exit(4)
}
reg.registerWorkerExit(handle, 0, { stderr: errors, spawnSyncImpl: () => ({}) })
`

/** One child per call; its process group is killed in `t.after` if the test fails before it exits. */
function runChild(
  t: TestContext,
  env: NodeJS.ProcessEnv,
): Promise<{ code: number | null; stderr: string }> {
  return new Promise(res => {
    const { child } = spawnDisposable(t, process.execPath, ['--input-type=module', '-e', CHILD], {
      env,
      stdio: ['ignore', 'ignore', 'pipe'],
    })
    let stderr = ''
    child.stderr?.on('data', d => (stderr += String(d)))
    child.on('close', code => res({ code, stderr }))
  })
}

describe('worker registry lock', () => {
  it(`${WORKERS} concurrent dispatch processes lose no registry rows or updates`, async t => {
    const state = tmp()
    const barrier = tmp()
    const wt = makeCheckout()
    const go = join(barrier, 'go')
    const runs = Array.from({ length: WORKERS }, (_, i) =>
      runChild(t, {
        ...process.env,
        KOVO_STATE_DIR: state,
        KOVO_JOB_STREAM: `s${i}`,
        REG_URL: REGISTRY_URL,
        WT: wt,
        READY_FILE: join(barrier, `ready-${i}`),
        GO_FILE: go,
      }),
    )
    const deadline = Date.now() + 4000
    while (readdirSync(barrier).length < WORKERS && Date.now() < deadline)
      await new Promise(r => setTimeout(r, 5))
    writeFileSync(go, '')
    const results = await Promise.all(runs)
    for (const r of results) assert.deepEqual(r, { code: 0, stderr: '' })

    const path = join(state, 'worker-registry.json')
    const rows = Object.entries(
      (JSON.parse(readFileSync(path, 'utf8')) as { workers: Record<string, Row> }).workers,
    )
    assert.equal(rows.length, WORKERS, `rows: ${rows.map(([k]) => k).join(', ')}`)
    for (let i = 0; i < WORKERS; i++) {
      const row = rows.find(([k]) => k.startsWith(`ops:s${i}:`))?.[1]
      assert.ok(row, `row for s${i} lost`)
      assert.equal(row.status, 'done')
      assert.equal(row.exitCode, 0)
      assert.equal(row.round, ROUNDS - 1)
    }
    assert.ok(!existsSync(`${path}.lock`), 'lock released')
  })

  it('reclaims a lock held by a dead PID at once, and a token-less lock only once stale', () => {
    const path = join(tmp(), 'worker-registry.json')
    writeFileSync(`${path}.lock`, `${deadPid()}:abc`)
    const t0 = Date.now()
    assert.equal(registry.upsertWorkerRegistry(path, 'a', { status: 'done' })?.status, 'done')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'reclaims-a-lock-held-by-a',
      ms: Date.now() - t0,
      budgetMs: 1000,
    })
    assert.ok(!existsSync(`${path}.lock`))

    writeFileSync(`${path}.lock`, '')
    const old = new Date(Date.now() - 60_000)
    utimesSync(`${path}.lock`, old, old)
    assert.equal(registry.upsertWorkerRegistry(path, 'b', { status: 'done' })?.status, 'done')
    assert.ok(!existsSync(`${path}.lock`))
    const workers = (JSON.parse(readFileSync(path, 'utf8')) as { workers: Record<string, Row> })
      .workers
    assert.deepEqual(Object.keys(workers).sort(), ['a', 'b'])
  })

  it('a live fresh lock fails closed with the busy code; a throwing section still releases', () => {
    const path = join(tmp(), 'state.json')
    const opts = { staleMs: 10_000, timeoutMs: 40, retryMs: 2, label: 't', busyCode: 'EBUSYTEST' }
    writeFileSync(`${path}.lock`, `${process.pid}:live`)
    assert.throws(() => withFileLockSync(path, () => 1, opts), { code: 'EBUSYTEST' })
    assert.equal(readFileSync(`${path}.lock`, 'utf8'), `${process.pid}:live`, 'foreign lock kept')
    rmSync(`${path}.lock`)

    assert.throws(
      () =>
        withFileLockSync(
          path,
          () => {
            throw new Error('boom')
          },
          opts,
        ),
      /boom/,
    )
    assert.ok(!existsSync(`${path}.lock`), 'lock released after a throwing critical section')
    assert.equal(
      withFileLockSync(path, () => 7, opts),
      7,
    )
  })
})
