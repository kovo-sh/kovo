/**
 * Post-job placement is remote only for the repo the pool serves (its object store holds POOL_REPO_GENESIS): a
 * temp fixture repo places local with `repo-not-pool-served` before any `pick`, whatever env it was handed (a
 * spawned CLI with a scratch env has no NODE_TEST_CONTEXT) and even with an injected scheduler transport.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PJP = join(REPO_ROOT, 'scripts/lib/post-job-placement.mts')
const pjp = await import(pathToFileURL(PJP).href)
const KINDS = ['kernel-review', 'preflight-review', 'pre-enqueue-check'] as const
const PLACED = { action: 'place', node: 'kovo-worker-1', host: 'kovo-worker-1', leaseId: null }
type Res = { status: number | null; stdout?: string; stderr?: string }

/** Env with no test-runner marker and no pool-off switch, as a spawned CLI with a hand-built env sees. */
function bareEnv(): Record<string, string | undefined> {
  const env: Record<string, string | undefined> = { ...process.env, KOVO_POOL_OFF: '', CI: '' }
  for (const k of ['NODE_TEST_CONTEXT', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k]
  return env
}

/** A one-commit temp repo with its own history (no POOL_REPO_GENESIS). */
function fixtureRepo(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'pjp-repo-guard-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const env = { ...bareEnv(), GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'fixture\n')
  git('add', '-A')
  git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-qm', 'init')
  return repo
}

/** Injected scheduler spy: records every pool-scheduler subcommand and places on a remote node. */
function schedulerSpy() {
  const calls: string[] = []
  const spawn = (cmd: string, args: string[], _opts: SpawnSyncOptions): Res => {
    calls.push(`${cmd === process.execPath ? 'scheduler' : cmd} ${String(args[1])}`)
    return { status: 0, stdout: `${JSON.stringify(PLACED)}\n` }
  }
  return { calls, spawn }
}

const place = (repoRoot: string, kind: string, deps: object) => {
  const lines: string[] = []
  const job = { stream: 'feat', branch: 'agents/feat', localWorktree: repoRoot }
  const say = (l: string) => lines.push(l)
  const p = pjp.withPostJobPlacement(job, kind, { repoRoot, say, ...deps }, (x: unknown) => x)
  return { p, lines }
}

describe('post-job placement repo guard', () => {
  for (const kind of KINDS) {
    test(`${kind}: a fixture repo never calls pick, even with no test-context env`, t => {
      const repo = fixtureRepo(t)
      const spy = schedulerSpy()
      const { p, lines } = place(repo, kind, { env: bareEnv(), spawnSync: spy.spawn })
      assert.deepEqual(p, { where: 'local', why: 'repo-not-pool-served' })
      assert.deepEqual(spy.calls, [])
      assert.deepEqual(lines, [
        `[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=${kind} host=local reason=no_remote_eligible (repo-not-pool-served)`,
      ])
    })
  }

  test('inherited GIT_DIR pointing at the real repo does not lend the fixture its identity', t => {
    const repo = fixtureRepo(t)
    const spy = schedulerSpy()
    const env = { ...bareEnv(), GIT_DIR: join(REPO_ROOT, '.git') }
    const { p } = place(repo, 'pre-enqueue-check', { env, spawnSync: spy.spawn })
    assert.deepEqual(p, { where: 'local', why: 'repo-not-pool-served' })
    assert.deepEqual(spy.calls, [])
  })

  test('the real repo identity still places remote through the injected scheduler', () => {
    const spy = schedulerSpy()
    const { p } = place(REPO_ROOT, 'kernel-review', { env: bareEnv(), spawnSync: spy.spawn })
    assert.deepEqual(p, { where: 'remote', node: PLACED.node, host: PLACED.host, leaseId: null })
    assert.deepEqual(spy.calls, ['scheduler pick'])
  })
})

describe('real process: a CLI spawned with a scratch env for a fixture repo never reaches the pool', () => {
  test('ssh/scp shims + pool registry configured, no NODE_TEST_CONTEXT: no ssh, no lease', t => {
    const repo = fixtureRepo(t)
    const dir = mkdtempSync(join(tmpdir(), 'pjp-repo-guard-shim-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const log = join(dir, 'ssh-calls.log')
    for (const bin of ['ssh', 'scp']) {
      writeFileSync(join(dir, bin), `#!/bin/sh\necho "${bin} $*" >> '${log}'\nexit 255\n`)
      chmodSync(join(dir, bin), 0o755)
    }
    const leases = join(dir, 'pool-leases.json')
    const env = {
      PATH: `${dir}:${process.env.PATH ?? ''}`,
      HOME: process.env.HOME ?? dir,
      KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
      KOVO_SSH_BIN: join(dir, 'ssh'),
      KOVO_SCP_BIN: join(dir, 'scp'),
      KOVO_POOL_LEASES_PATH: leases,
    }
    const code = [
      `const pjp = await import(${JSON.stringify(pathToFileURL(PJP).href)})`,
      `const job = ${JSON.stringify({ stream: 'feat', branch: 'agents/feat', localWorktree: repo })}`,
      `for (const kind of ${JSON.stringify(KINDS)})`,
      `  pjp.withPostJobPlacement(job, kind, { repoRoot: ${JSON.stringify(repo)}, say: l => console.log(l) }, () => null)`,
    ].join('\n')
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(
      r.stdout.trim().split('\n'),
      KINDS.map(
        k =>
          `[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=${k} host=local reason=no_remote_eligible (repo-not-pool-served)`,
      ),
    )
    assert.equal(existsSync(log) ? readFileSync(log, 'utf8') : '', '')
    assert.equal(existsSync(leases), false, 'no placement lease recorded')
  })
})
