/**
 * SWEEP-CADENCE a: a landing only ledgers its owed post-merge full sweep; it never spawns a runner. The hourly
 * `kovo-merge-hourly-sweep.timer` runs `post-merge-full-sweep.mts run`, which sweeps the newest owed base head once and
 * settles every older owed landing it contains. Real process: real `fastForward` on a temp repo, the real runner CLI
 * with a `true` sweep command.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { fastForward } from '../scripts/lib/merge-batch-landing.mts'
import { SCOPED_GATE_LANE, writeSweepMark } from '../scripts/lib/post-merge-full-sweep-mark.mts'

const RUNNER = fileURLToPath(new URL('../scripts/lib/post-merge-full-sweep.mts', import.meta.url))
const ENV_KEYS = [
  'KOVO_STATE_DIR',
  'KOVO_GATE_STATE_DIR',
  'KOVO_TMPDIR',
  'KOVO_POST_MERGE_SWEEP_CMD',
] as const

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'sweep-hourly-'))
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(repo, { recursive: true })
  mkdirSync(stateDir, { recursive: true })
  const saved = Object.fromEntries(ENV_KEYS.map(k => [k, process.env[k]]))
  process.env.KOVO_STATE_DIR = stateDir
  process.env.KOVO_GATE_STATE_DIR = stateDir
  process.env.KOVO_TMPDIR = join(dir, 'tmp')
  process.env.KOVO_POST_MERGE_SWEEP_CMD = 'true'
  t.after(() => {
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k]
      else process.env[k] = saved[k]
    }
    rmSync(dir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 't')
  git('config', 'user.email', 't@t')
  git('config', 'commit.gpgsign', 'false')
  const commit = (file: string, baseSha: string) => {
    writeFileSync(join(repo, file), `${file}\n`)
    git('add', '-A')
    git('commit', '-qm', file)
    const sha = git('rev-parse', 'HEAD')
    if (baseSha) {
      const mark = { lane: SCOPED_GATE_LANE, stateDir, baseSha, fastLane: 'graph' } as const
      assert.deepEqual(writeSweepMark(repo, sha, mark), { ok: true })
    }
    return sha
  }
  const base = commit('README.md', '')
  const tip1 = commit('a.txt', base)
  const tip2 = commit('b.txt', tip1)
  git('checkout', '-q', '--detach', tip2)
  git('update-ref', 'refs/heads/main', base)
  const ledger = () => {
    const file = join(stateDir, 'post-merge-full-sweep.jsonl')
    if (!existsSync(file)) return []
    return readFileSync(file, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as { event: string; sha: string })
  }
  const run = () =>
    spawnSync(
      process.execPath,
      [RUNNER, 'run', '--repo', repo, '--base', 'main', '--state-dir', stateDir],
      {
        cwd: repo,
        encoding: 'utf8',
        env: process.env,
      },
    )
  return { repo, stateDir, base, tip1, tip2, ledger, run }
}

test('two landings ledger two scheduled rows and spawn no runner; one timer run sweeps the newest head only', t => {
  const fx = fixture(t)
  assert.deepEqual(fastForward(fx.repo, 'main', fx.base, fx.tip1, 'l1'), { ok: true })
  assert.deepEqual(fastForward(fx.repo, 'main', fx.tip1, fx.tip2, 'l2'), { ok: true })
  assert.deepEqual(
    fx.ledger().map(r => [r.event, r.sha]),
    [
      ['scheduled', fx.tip1],
      ['scheduled', fx.tip2],
    ],
  )
  assert.ok(!existsSync(join(fx.stateDir, 'merge-logs')), 'no per-landing runner log')
  assert.ok(
    !existsSync(join(fx.stateDir, 'post-merge-full-sweep.lock')),
    'no runner holds the lock',
  )

  const ran = fx.run()
  assert.equal(ran.status, 0, ran.stderr)
  const swept = fx.ledger().filter(r => r.event === 'started' || r.event === 'passed')
  assert.deepEqual(
    swept.map(r => [r.event, r.sha]),
    [['passed', fx.tip2]],
    'only the newest owed head is swept (its settled `started` row is compacted away)',
  )
  const idle = fx.run()
  assert.equal(idle.status, 0, idle.stderr)
  assert.equal(
    fx.ledger().filter(r => r.event === 'passed').length,
    1,
    'the newest head settled both landings: the next timer run is idle',
  )
})
