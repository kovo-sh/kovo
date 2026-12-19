// Regression: concurrent `pool-scheduler.mjs remote-exec` jobs all run in `$REMOTE_TMP/wt`. The worker
// registry must key them distinctly and a finishing job must never mark another live job's row `done`.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { after, describe, it } from 'node:test'

type Handle = { path: string; stream: string; pid: number } | null
type Deps = {
  env: Record<string, string | undefined>
  spawnImpl: () => { on(): void; unref(): void }
  pid?: number
}
const reg = (await import(
  pathToFileURL(join(import.meta.dirname, '..', 'scripts', 'dispatch-worker.mjs')).href
)) as unknown as {
  registerWorkerStart(info: { worktree: string; opts: Record<string, string> }, deps: Deps): Handle
  registerWorkerExit(
    handle: Handle,
    exitCode: number,
    deps?: { stderr?: NodeJS.WritableStream },
  ): void
  registerWorkerModel(handle: Handle, model: string): void
  workerRegistryKey(
    worktree: string,
    branch: string | null,
    env: Record<string, string | undefined>,
  ): string
}

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = (prefix: string) => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}
const remoteWt = (jobBranch: string): string => {
  const wt = join(tmp('kovo-remote-'), 'wt')
  mkdirSync(wt)
  const git = (...args: string[]) => spawnSync('git', ['-C', wt, ...args], { encoding: 'utf8' })
  assert.equal(git('init', '-q', '-b', jobBranch).status, 0)
  const id = [
    '-c',
    'user.name=t',
    '-c',
    'user.email=t@example.invalid',
    '-c',
    'commit.gpgsign=false',
  ]
  assert.equal(git(...id, 'commit', '-q', '--allow-empty', '-m', 'i').status, 0)
  return wt
}
const spawnImpl = () => ({ on() {}, unref() {} })
const quiet = { write: () => true } as unknown as NodeJS.WritableStream
const opts = {
  tier: 'standard',
  mode: 'implement',
  fallback: 'handoff',
  expectedModel: 'claude-opus-5-5',
}
const workers = (path: string) =>
  (JSON.parse(readFileSync(path, 'utf8')) as { workers: Record<string, Record<string, unknown>> })
    .workers

describe('worker registry: concurrent remote `wt` worktrees', () => {
  it('keys remote jobs by stream/job branch while local worktree basenames stay unchanged', () => {
    assert.equal(reg.workerRegistryKey('/w/worktrees/fix-x', 'agents/fix-x', {}), 'fix-x')
    assert.equal(
      reg.workerRegistryKey('/r/kovo-remote-a/wt', 'kovo-job-1', {
        KOVO_REMOTE_BRANCH: 'agents/fix-a',
      }),
      'fix-a',
    )
    assert.equal(reg.workerRegistryKey('/r/kovo-remote-a/wt', 'kovo-job-1', {}), 'kovo-job-1')
    assert.equal(reg.workerRegistryKey('/r/kovo-remote-a/wt', 'HEAD', {}), 'kovo-remote-a/wt')
  })

  it('two concurrent jobs get distinct rows and job A exiting never marks job B done', () => {
    const state = tmp('kovo-reg-state-')
    const base = { PATH: process.env.PATH, KOVO_STATE_DIR: state }
    const a = reg.registerWorkerStart(
      { worktree: remoteWt('kovo-job-a'), opts },
      { env: { ...base, KOVO_REMOTE_BRANCH: 'agents/stream-a' }, spawnImpl, pid: 70001 },
    )
    const b = reg.registerWorkerStart(
      { worktree: remoteWt('kovo-job-b'), opts },
      { env: { ...base, KOVO_REMOTE_BRANCH: 'agents/stream-b' }, spawnImpl, pid: 70002 },
    )
    assert.ok(a && b)
    assert.equal(a.stream, 'stream-a')
    assert.equal(b.stream, 'stream-b')
    assert.equal(workers(a.path).wt, undefined)
    reg.registerWorkerExit(a, 0, { stderr: quiet })
    const rows = workers(a.path)
    assert.equal(rows['stream-a'].status, 'done')
    assert.equal(rows['stream-b'].finishedAt, null)
    assert.equal(rows['stream-b'].pid, 70002)
    // reconcileRegistry may relabel B (fake pid) as a stale exit, but never as A's `done`.
    assert.notEqual(rows['stream-b'].status, 'done')
  })

  it('a row re-claimed by another pid is never patched by the previous owner', () => {
    const state = tmp('kovo-reg-state-')
    const env = { PATH: process.env.PATH, KOVO_STATE_DIR: state, KOVO_REMOTE_BRANCH: 'agents/same' }
    const live = { ...env }
    const a = reg.registerWorkerStart(
      { worktree: remoteWt('kovo-job-a'), opts },
      { env, spawnImpl, pid: 70011 },
    )
    const b = reg.registerWorkerStart(
      { worktree: remoteWt('kovo-job-b'), opts },
      { env: live, spawnImpl, pid: process.pid },
    )
    assert.ok(a && b)
    assert.equal(a.stream, b.stream)
    reg.registerWorkerModel(a, 'other-model')
    reg.registerWorkerExit(a, 0, { stderr: quiet })
    const row = workers(b.path)[b.stream]
    assert.equal(row.pid, process.pid)
    assert.equal(row.status, 'running')
    assert.equal(row.finishedAt, null)
    assert.equal(row.model, 'claude-opus-5-5')
    reg.registerWorkerExit(b, 0, { stderr: quiet })
    assert.equal(workers(b.path)[b.stream].status, 'done')
  })
})
