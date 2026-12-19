/**
 * FAST_IMPACT_P0 sweep custody across a split --push landing (merge-batch-publish `createLandingPublisher.land`).
 *
 * With --push a landing runs ff('prepare') (stamp only, never schedules), pushes to origin, then ff('follow'). When
 * origin accepted the FAST_IMPACT_P0 tip but the local follow fails (another writer moved local <base>: BASE_MOVED),
 * the landing still settles `landed` with `localLag`, so the tip is on main. Its async full-suite sweep must still be
 * scheduled (`post-merge-full-sweep.jsonl` `scheduled` row), or suites outside the closure stay unverified on main.
 * Clean twin: the same landing whose follow succeeds schedules. No landing spawns a runner; the hourly timer's `run`
 * (the real runner CLI here) sweeps the newest owed head, origin's included, and records `passed`.
 * Hermetic: real temp repo + real bare origin, real `fastForward` / `pushLanding` / sweep runner (`true` sweep cmd).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { type LandingStage, fastForward } from '../scripts/lib/merge-batch-landing.mts'
import { createLandingPublisher, defaultRunHook } from '../scripts/lib/merge-batch-publish.mts'
import { FAST_IMPACT_P0_LANE } from '../scripts/lib/post-merge-full-sweep.mts'

const ENV_KEYS = ['KOVO_STATE_DIR', 'KOVO_TMPDIR', 'KOVO_POST_MERGE_SWEEP_CMD'] as const

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'fast-impact-push-'))
  const repo = join(dir, 'repo')
  const origin = join(dir, 'origin.git')
  const stateDir = join(dir, 'state')
  mkdirSync(repo, { recursive: true })
  mkdirSync(stateDir, { recursive: true })
  const saved = Object.fromEntries(ENV_KEYS.map(k => [k, process.env[k]]))
  process.env.KOVO_STATE_DIR = stateDir
  process.env.KOVO_TMPDIR = join(dir, 'tmp')
  process.env.KOVO_POST_MERGE_SWEEP_CMD = 'true'
  t.after(() => {
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k]
      else process.env[k] = saved[k]
    }
    rmSync(dir, { recursive: true, force: true })
  })
  const gitIn =
    (cwd: string) =>
    (...args: string[]) => {
      const r = spawnSync('git', args, { cwd, encoding: 'utf8' })
      assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
      return r.stdout.trim()
    }
  const git = gitIn(repo)
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 't')
  git('config', 'user.email', 't@t')
  git('config', 'commit.gpgsign', 'false')
  const commit = (file: string) => {
    writeFileSync(join(repo, file), `${file}\n`)
    git('add', '-A')
    git('commit', '-qm', file)
    return git('rev-parse', 'HEAD')
  }
  const base = commit('README.md')
  assert.equal(spawnSync('git', ['init', '-q', '--bare', origin]).status, 0)
  git('remote', 'add', 'origin', origin)
  git('push', '-q', 'origin', 'main')
  const tip = commit('leaf.txt')
  git('checkout', '-q', '--detach', base)
  const otherWriter = commit('other.txt') // a local landing by another writer, not on origin
  git('checkout', '-q', '--detach', tip)
  git('update-ref', 'refs/heads/main', base)
  // admitFastImpactGate's mark: the tip gated on its closure only and owes a full sweep once it lands.
  const mark = { lane: FAST_IMPACT_P0_LANE, stateDir, baseSha: base, suites: 1 }
  git('notes', '--ref=refs/notes/fast-impact-p0', 'add', '-f', '-m', JSON.stringify(mark), tip)
  const publisher = createLandingPublisher({
    repo,
    stateDir,
    base: 'main',
    push: true,
    now: () => 0,
    say: () => {},
    warn: () => {},
    run: defaultRunHook,
    timeoutMs: 20_000,
    revParse: ref =>
      spawnSync('git', ['rev-parse', '--verify', '--quiet', ref], {
        cwd: repo,
        encoding: 'utf8',
      }).stdout.trim(),
    isAncestor: (a, b) =>
      spawnSync('git', ['merge-base', '--is-ancestor', a, b], { cwd: repo }).status === 0,
    startSync: () => {},
    onLanded: () => {},
  })
  return {
    repo,
    stateDir,
    base,
    tip,
    otherWriter,
    git,
    originMain: () => gitIn(origin)('rev-parse', 'main'),
    publisher,
  }
}

const ledger = (stateDir: string) => {
  const file = join(stateDir, 'post-merge-full-sweep.jsonl')
  if (!existsSync(file)) return []
  return readFileSync(file, 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as { event: string; sha: string })
}
const RUNNER = fileURLToPath(new URL('../scripts/lib/post-merge-full-sweep.mts', import.meta.url))
/** The landing spawned no runner; the hourly timer's `run` then sweeps `tip` (passed) and settles it. */
function timerRunSweeps(fx: { repo: string; stateDir: string }, tip: string) {
  assert.deepEqual(
    ledger(fx.stateDir).filter(r => r.event !== 'scheduled'),
    [],
    'no runner spawned by the landing',
  )
  const r = spawnSync(
    process.execPath,
    [RUNNER, 'run', '--repo', fx.repo, '--base', 'main', '--state-dir', fx.stateDir],
    { cwd: fx.repo, encoding: 'utf8', env: process.env },
  )
  assert.equal(r.status, 0, r.stderr)
  assert.ok(
    ledger(fx.stateDir).some(row => row.event === 'passed' && row.sha === tip),
    `tip ${tip.slice(0, 8)} not swept: ${JSON.stringify(ledger(fx.stateDir))}`,
  )
}

const landing = (sha: string) => ({ group: 1, sha, branches: ['agents/p0-fix'], passedAt: 0 })

test('clean twin: a published FAST_IMPACT_P0 landing whose local follow succeeds schedules its full sweep', async t => {
  const fx = fixture(t)
  const out = fx.publisher.land(landing(fx.tip), (stage: LandingStage) =>
    fastForward(fx.repo, 'main', fx.base, fx.tip, 'p0', '', null, stage),
  )
  assert.deepEqual(out, { kind: 'landed', localLag: '' })
  assert.equal(fx.originMain(), fx.tip)
  assert.equal(fx.git('rev-parse', 'refs/heads/main'), fx.tip)
  assert.ok(ledger(fx.stateDir).some(r => r.event === 'scheduled' && r.sha === fx.tip))
  timerRunSweeps(fx, fx.tip)
})

test('a FAST_IMPACT_P0 landing origin accepted keeps its full sweep when the local follow hits BASE_MOVED', async t => {
  const fx = fixture(t)
  const stages: string[] = []
  const out = fx.publisher.land(landing(fx.tip), (stage: LandingStage) => {
    stages.push(stage)
    if (stage === 'follow') fx.git('update-ref', 'refs/heads/main', fx.otherWriter, fx.base)
    return fastForward(fx.repo, 'main', fx.base, fx.tip, 'p0', '', null, stage)
  })
  assert.deepEqual(stages, ['prepare', 'follow'])
  assert.equal(out.kind, 'landed')
  assert.equal(out.kind === 'landed' && out.localLag, `main moved to ${fx.otherWriter}`)
  assert.equal(fx.originMain(), fx.tip, 'the FAST_IMPACT_P0 tip is published on origin main')
  const scheduled = ledger(fx.stateDir)
    .filter(r => r.event === 'scheduled')
    .map(r => r.sha)
  assert.ok(
    scheduled.includes(fx.tip),
    `published FAST_IMPACT_P0 tip ${fx.tip.slice(0, 8)} has no scheduled full sweep: ${JSON.stringify(ledger(fx.stateDir))}`,
  )
  timerRunSweeps(fx, fx.tip)
})
