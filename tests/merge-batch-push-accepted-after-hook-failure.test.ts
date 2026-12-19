/**
 * Landing push whose child reports failure (timeout / non-zero exit) AFTER origin already accepted the ref update:
 * the follow-up fetch shows origin's <base> tip === the landing sha. The landing is on origin, so pushLanding must
 * report `pushed` and the publisher must settle it as `landed` (onLanded runs, no LANDING_PUSH_BLOCKED incident).
 * Real git processes against a local bare origin; only the push hook's reported status is overridden.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const pub = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-batch-publish.mts')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'accepted-test',
  GIT_AUTHOR_EMAIL: 'accepted@test.local',
  GIT_COMMITTER_NAME: 'accepted-test',
  GIT_COMMITTER_EMAIL: 'accepted@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function repoWithBareOrigin(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-accepted-push-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const origin = join(root, 'origin.git')
  const stateDir = join(root, 'state')
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    return { status: r.status, stdout: r.stdout.trim(), stderr: r.stderr }
  }
  const ok = (...args: string[]) => {
    const r = git(repo, ...args)
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout
  }
  spawnSync('git', ['init', '-q', '--bare', '-b', 'main', origin], { env: GIT_ENV })
  spawnSync('git', ['init', '-q', '-b', 'main', repo], { env: GIT_ENV })
  spawnSync('mkdir', ['-p', stateDir])
  ok('config', 'maintenance.auto', 'false')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  ok('add', '-A')
  ok('commit', '-q', '-m', 'base')
  ok('remote', 'add', 'origin', origin)
  ok('push', '-q', 'origin', 'main')
  writeFileSync(join(repo, 'landing.txt'), 'landing\n')
  ok('add', '-A')
  ok('commit', '-q', '-m', 'landing')
  const sha = ok('rev-parse', 'HEAD')
  ok('reset', '-q', '--hard', 'HEAD~1')
  const io = {
    timeoutMs: 10_000,
    revParse: (ref: string) => {
      const r = git(repo, 'rev-parse', '--verify', '--quiet', ref)
      return r.status === 0 ? r.stdout : ''
    },
    isAncestor: (a: string, b: string) =>
      git(repo, 'merge-base', '--is-ancestor', a, b).status === 0,
    /** Real child processes; the push really lands on origin but its child then reports a timeout. */
    run: (cmd: string, args: readonly string[], o: { cwd: string; timeoutMs: number }) => {
      const real = pub.defaultRunHook(cmd, args, o)
      if (args[0] !== 'push') return real
      assert.equal(real.status, 0, `real push must reach origin: ${real.stderr}`)
      const error = Object.assign(new Error('spawnSync git ETIMEDOUT'), { code: 'ETIMEDOUT' })
      return { status: null, stdout: '', stderr: '', error }
    },
  }
  const originTip = () => git(origin, 'rev-parse', 'refs/heads/main').stdout
  return { repo, stateDir, sha, io, originTip }
}

describe('landing push accepted by origin before the push child failed', () => {
  test('pushLanding reports pushed when the fetched origin tip equals the landing sha', t => {
    const env = repoWithBareOrigin(t)
    const r = pub.pushLanding(env.repo, 'main', env.sha, env.io)
    assert.equal(env.originTip(), env.sha, 'precondition: origin main already holds the landing')
    assert.equal(r.kind, 'pushed', `landing is live on origin but classified ${JSON.stringify(r)}`)
  })

  test('the publisher settles the landing as landed, not a transport incident', t => {
    const env = repoWithBareOrigin(t)
    const said: string[] = []
    const landedCalls: string[] = []
    const publisher = pub.createLandingPublisher({
      ...env.io,
      repo: env.repo,
      stateDir: env.stateDir,
      base: 'main',
      push: true,
      now: () => 1_000,
      say: (l: string) => said.push(l),
      warn: (m: string) => said.push(`warn: ${m}`),
      startSync: () => {},
      onLanded: (l: { sha: string }) => landedCalls.push(l.sha),
    })
    const out = publisher.land({ group: 1, sha: env.sha, branches: ['b1'], passedAt: 0 }, () => ({
      ok: true,
    }))
    assert.equal(env.originTip(), env.sha, 'precondition: origin main already holds the landing')
    assert.equal(out.kind, 'landed', `live-on-origin landing reported ${JSON.stringify(out)}`)
    assert.deepEqual(landedCalls, [env.sha], 'tickets settled with the landed sha')
    assert.ok(!said.some(l => l.startsWith('LANDING_PUSH_BLOCKED')), said.join('\n'))
  })

  test('clean twin: a push that really failed with origin unchanged stays failed', t => {
    const env = repoWithBareOrigin(t)
    const before = env.originTip()
    const r = pub.pushLanding(env.repo, 'main', env.sha, {
      ...env.io,
      run: (cmd: string, args: readonly string[], o: { cwd: string; timeoutMs: number }) =>
        args[0] === 'push'
          ? { status: 1, stdout: '', stderr: 'fatal: unable to access origin' }
          : pub.defaultRunHook(cmd, args, o),
    })
    assert.equal(env.originTip(), before)
    assert.equal(r.kind, 'failed')
  })
})
