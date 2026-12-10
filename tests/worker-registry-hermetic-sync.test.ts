/**
 * Worker-registry background `sync-priorities` refresh is hermetic under the test runner: with a temp
 * KOVO_STATE_DIR it spawns nothing (the script's default repo is this checkout, whose `git worktree list`
 * from a gate/worker worktree is every real worktree), an explicit KOVO_SYNC_PRIORITIES_REPO is passed
 * through as `--repo`, and outside a test context the refresh still fires.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const REGISTRY = join(REPO_ROOT, 'scripts', 'lib', 'worker-registry.mjs')
const SYNC = join(REPO_ROOT, 'scripts', 'sync-priorities.mjs')

interface Handle {
  path: string
}
interface RegistryModule {
  registerWorkerStart(
    info: { worktree: string; opts: Record<string, string> },
    deps: { env: NodeJS.ProcessEnv; spawnImpl: (cmd: string, args: string[]) => unknown },
  ): Handle | null
  registerWorkerExit(
    handle: Handle | null,
    exitCode: number,
    deps: { spawnSyncImpl: (cmd: string, args: string[]) => unknown },
  ): void
}
const registry = (await import(pathToFileURL(REGISTRY).href)) as RegistryModule

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-registry-hermetic-'))
  dirs.push(d)
  return d
}

const GIT_ENV = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
}
function makeWorktree(): string {
  const wt = tmp()
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', wt, '-c', 'commit.gpgsign=false', ...args], {
      env: { ...process.env, ...GIT_ENV },
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
  }
  git('init', '-q', '-b', 'agents/hermetic')
  git('commit', '-q', '--allow-empty', '-m', 'init')
  return wt
}

const OPTS = { tier: 'standard', mode: 'implement', expectedModel: 'm' }

/** Start + exit one worker; returns every sync argv the registry tried to spawn (start, then exit). */
function registerAndExit(env: NodeJS.ProcessEnv): string[][] {
  const spawned: string[][] = []
  const record = (_cmd: string, args: string[]) => {
    spawned.push(args)
    return { on() {}, unref() {}, status: 0 }
  }
  const handle = registry.registerWorkerStart(
    { worktree: makeWorktree(), opts: OPTS },
    { env, spawnImpl: record },
  )
  assert.ok(handle, 'registry row still written under the test runner')
  registry.registerWorkerExit(handle, 0, { spawnSyncImpl: record })
  return spawned
}

describe('worker registry: hermetic sync-priorities fan-out', () => {
  it('a temp KOVO_STATE_DIR in a test context spawns no sync, even with a hand-built env', () => {
    assert.deepEqual(registerAndExit({ ...process.env, KOVO_STATE_DIR: tmp() }), [])
    const bare = { PATH: process.env.PATH, KOVO_STATE_DIR: tmp() }
    assert.deepEqual(registerAndExit(bare), [], 'this process being a test is enough')
  })

  it('an explicit KOVO_SYNC_PRIORITIES_REPO opts in and is passed through as --repo', () => {
    const repo = tmp()
    const spawned = registerAndExit({
      ...process.env,
      KOVO_STATE_DIR: tmp(),
      KOVO_SYNC_PRIORITIES_REPO: repo,
    })
    assert.equal(spawned.length, 2, 'start (background) + exit (sync)')
    for (const args of spawned) {
      assert.equal(args[0], SYNC)
      assert.deepEqual(args.slice(-2), ['--repo', repo])
    }
  })

  it('outside a test context the start + exit refresh still fires without --repo', () => {
    const state = tmp()
    const wt = makeWorktree()
    const script = `
      const reg = await import(${JSON.stringify(pathToFileURL(REGISTRY).href)})
      const spawned = []
      const record = (_cmd, args) => (spawned.push(args), { on() {}, unref() {}, status: 0 })
      const env = { PATH: process.env.PATH, KOVO_STATE_DIR: ${JSON.stringify(state)} }
      const h = reg.registerWorkerStart({ worktree: ${JSON.stringify(wt)}, opts: ${JSON.stringify(OPTS)} }, { env, spawnImpl: record })
      reg.registerWorkerExit(h, 0, { spawnSyncImpl: record })
      process.stdout.write(JSON.stringify(spawned))
    `
    const childEnv: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: state }
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      env: childEnv,
      encoding: 'utf8',
      timeout: 10_000,
    })
    assert.equal(r.status, 0, r.stderr)
    const spawned = JSON.parse(r.stdout) as string[][]
    assert.equal(spawned.length, 2)
    for (const args of spawned) {
      assert.equal(args[0], SYNC)
      assert.ok(!args.includes('--repo'), 'default repo unchanged outside tests')
    }
  })

  it('the sync CLI itself refuses its default repo under the test runner', () => {
    const state = tmp()
    const r = spawnSync(
      process.execPath,
      [SYNC, '--registry', join(state, 'worker-registry.json')],
      {
        env: {
          PATH: process.env.PATH,
          HOME: state,
          KOVO_STATE_DIR: state,
          NODE_TEST_CONTEXT: 'child',
        },
        encoding: 'utf8',
        timeout: 10_000,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout, '', 'returned before syncing')
  })
})
