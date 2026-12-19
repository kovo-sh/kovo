// @isolated: runCliInProcess changes cwd for each invocation.
/**
 * ACCELERATE-WAVE2: b — a P0 (critical) batch fills its spare slots with tickets enqueued `high`
 * (merge-train-priority.mts selectPriorityBatch), composes the criticals first, and on a red gate ejects the
 * piggybacked highs (merge-batch-piggyback.mts): the criticals re-gate alone at once, the highs settle solo in
 * parallel. Hermetic: temp git repos + injected gate, plus one queue-daemon drain with real consume children.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  fastLaneOrder,
  formatClaimLine,
  selectPriorityBatch,
} from '../scripts/lib/merge-train-priority.mts'
import { leadsFirst, splitPiggybacked } from '../scripts/lib/merge-batch-piggyback.mts'
import { fastImportRepo, fixtureCommit, runFixtureDaemon } from './helpers/git-fixture-template.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const queue = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')).href)
const daemon = await import(pathToFileURL(join(REPO_ROOT, 'scripts/merge-queue-daemon.mjs')).href)
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const MIN = 60_000
const NOW = Date.parse('2026-12-15T10:00:00Z')
const at = (minAgo: number) => new Date(NOW - minAgo * MIN).toISOString()
const AGING = { boostMs: 20 * MIN, nowMs: NOW }
const sha = (i: number) => i.toString(16).padStart(40, 'a')

describe('claim: P0 batch spare slots go to enqueued highs', () => {
  const ready = [
    { branch: 'n-old', sha: sha(1), priority: 'normal', enqueuedAt: at(50) }, // age-boosted to critical
    { branch: 'h1', sha: sha(2), priority: 'high', enqueuedAt: at(9) },
    { branch: 'h2', sha: sha(3), priority: 'high', enqueuedAt: at(8) },
    { branch: 'n1', sha: sha(4), priority: 'normal', enqueuedAt: at(7) },
    { branch: 'h3', sha: sha(5), priority: 'high', enqueuedAt: at(6) },
    { branch: 'h4', sha: sha(6), priority: 'high', enqueuedAt: at(5) },
    { branch: 'c1', sha: sha(7), priority: 'critical', enqueuedAt: at(4) },
    { branch: 'h5', sha: sha(8), priority: 'high', enqueuedAt: at(3) },
    { branch: 'n2', sha: sha(9), priority: 'normal', enqueuedAt: at(2) },
  ]

  test('1 critical + 5 high + normals, max 6 -> critical, the oldest-normal rider, then highs', () => {
    const sel = selectPriorityBatch(ready, 'critical', 6, AGING, null)
    assert.equal(sel.lane, 'critical')
    assert.deepEqual(
      sel.picked.map(e => e.branch),
      ['c1', 'n-old', 'h1', 'h2', 'h3', 'h4'],
    )
    assert.deepEqual(
      sel.piggybacked.map(e => e.branch),
      ['n-old', 'h1', 'h2', 'h3', 'h4'],
    )
    // Fast-lane ordering never moves a piggybacked kernel ticket ahead of a non-kernel critical.
    const mixed = sel.picked.map(e => ({ ...e, nonKernel: e.branch === 'c1' }))
    assert.deepEqual(
      fastLaneOrder(mixed, 5).map(e => e.branch),
      ['c1', 'n-old', 'h1', 'h2', 'h3', 'h4'],
    )
    const line = formatClaimLine(sel.picked.slice(0, 5), sel, 0)
    assert.match(
      line,
      /^claimed c1@a{12} priority=critical n-old@a{12} h1@a{12} priority=high .* lane=critical n=5 \(\+3 high \+1 normal\) rider=n-old$/,
    )
    assert.doesNotMatch(line, /age-boosted/)
  })

  test('1 critical + 3 high, max 1 -> critical only', () => {
    const sel = selectPriorityBatch(
      ready.filter(e => e.branch !== 'n-old'),
      null,
      1,
      AGING,
      null,
    )
    assert.deepEqual(
      sel.picked.map(e => e.branch),
      ['c1'],
    )
    assert.deepEqual(sel.piggybacked, [])
  })

  test('no critical ready -> the highs lead; the spare slot goes to the oldest normal (E2L-BACKLOG a)', () => {
    const noP0 = ready.filter(e => e.priority !== 'critical' && e.branch !== 'n-old')
    const sel = selectPriorityBatch(noP0, null, 6, AGING, null)
    assert.equal(sel.lane, 'high')
    assert.deepEqual(
      sel.picked.map(e => e.branch),
      ['h1', 'h2', 'h3', 'h4', 'h5', 'n1'],
    )
    assert.deepEqual(
      sel.piggybacked.map(e => e.branch),
      ['n1'],
    )
  })

  test('merge-batch derives piggybacked members from per-ticket priorities', () => {
    const p = { priorities: { c1: 'critical', h1: 'high', h2: 'high' }, drumLeads: [] }
    const members = [{ name: 'h1' }, { name: 'c1' }, { name: 'h2' }]
    assert.deepEqual(
      leadsFirst(members, p).map(b => b.name),
      ['c1', 'h1', 'h2'],
    )
    const split = splitPiggybacked([{ name: 'origin/main', carry: true }, ...members], p)
    assert.equal(split.kind, 'eject')
    if (split.kind !== 'eject') return
    assert.deepEqual(
      split.lead.map(b => b.name),
      ['origin/main', 'c1'],
    )
    assert.deepEqual(
      split.piggybacked.map(b => b.name),
      ['h1', 'h2'],
    )
    assert.equal(splitPiggybacked([{ name: 'h1' }, { name: 'h2' }], p).kind, 'none')
    assert.equal(
      splitPiggybacked([{ name: 'c1' }, { name: 'c2' }], {
        priorities: { c1: 'critical', c2: 'critical' },
        drumLeads: [],
      }).kind,
      'none',
    )
  })
})

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pb-test',
  GIT_AUTHOR_EMAIL: 'pb@test.local',
  GIT_COMMITTER_NAME: 'pb-test',
  GIT_COMMITTER_EMAIL: 'pb@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function setup(
  t: TestContext,
  branches: Record<string, Record<string, string>>,
  mainUpdate?: string,
) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-pb-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-pb-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const base = fixtureCommit(
    'main',
    'base',
    { 'README.md': 'base\n', 'shared.txt': 'one\ntwo\nthree\n' },
    { mark: 1 },
  )
  const work = Object.entries(branches).map(([name, files]) =>
    fixtureCommit(name, `work on ${name}`, files, { from: ':1' }),
  )
  // Only main gets the trusted manifest, after the ticket branches fork.
  const manifest =
    mainUpdate === undefined
      ? ''
      : fixtureCommit(
          'main',
          'install trusted kernel manifest',
          {
            'scripts/kernel-manifest.json': mainUpdate,
          },
          { from: ':1' },
        )
  fastImportRepo(base + work.join('') + manifest + 'done\n', repo)
  const hasFile = (ref: string, file: string) =>
    spawnSync('git', ['cat-file', '-e', `${ref}:${file}`], { cwd: repo, env: GIT_ENV }).status === 0
  return { repo, stateDir, git, hasFile }
}

type Env = ReturnType<typeof setup>
interface GateReq {
  readonly tipSha: string
  readonly branches: readonly string[]
}
interface Row {
  readonly branch: string
  readonly status: string
}
const run = (
  env: Env,
  branches: string[],
  priorities: Record<string, string>,
  gate: (r: GateReq) => Promise<unknown>,
) =>
  mb.runMergeBatch(
    {
      repo: env.repo,
      branches,
      base: 'main',
      remoteGate: 'off',
      stateDir: env.stateDir,
      priorities,
    },
    { kernelReview: () => ({ ok: true }), skipSync: true, gate },
  )
const statusOf = (s: { results: Row[] }, b: string) => s.results.find(r => r.branch === b)?.status

describe('merge-batch: piggybacked highs never hold a critical back', () => {
  test('1 critical + 2 high, one high breaks the gate -> critical lands first, bad high fails, good high lands', async t => {
    const env = setup(t, {
      c1: { 'c1.txt': '1' },
      hGood: { 'good.txt': '1' },
      hBad: { 'bad.txt': '1' },
    })
    let highWaitSawCritical = false
    const gate = async ({ tipSha, branches }: GateReq) => {
      // A solo high gate holds until the critical is on main: the critical's landing never waits on it.
      if (branches.length === 1 && branches[0] !== 'c1') {
        for (let i = 0; i < 200 && !env.hasFile('main', 'c1.txt'); i++)
          await new Promise(r => setTimeout(r, 10))
        highWaitSawCritical ||= env.hasFile('main', 'c1.txt')
      }
      return env.hasFile(tipSha, 'bad.txt')
        ? { ok: false, logPath: '/tmp/pb-mock-gate.log' }
        : { ok: true }
    }
    const s = await run(
      env,
      ['hGood', 'c1', 'hBad'],
      { c1: 'critical', hGood: 'high', hBad: 'high' },
      gate,
    )
    assert.equal(statusOf(s, 'c1'), 'MERGED')
    assert.equal(statusOf(s, 'hGood'), 'MERGED')
    assert.equal(statusOf(s, 'hBad'), 'GATE_FAILED')
    assert.ok(
      highWaitSawCritical,
      'the critical landed while the highs were still in their solo gates',
    )
    const firstLanding = env.git('rev-list', '--first-parent', '--reverse', 'main').split('\n')[1]!
    assert.ok(
      env.hasFile(firstLanding, 'c1.txt') && !env.hasFile(firstLanding, 'good.txt'),
      'critical lands first',
    )
    assert.ok(!env.hasFile('main', 'bad.txt'))
  })

  test('a high that conflicts with a critical member -> only the high is CONFLICT_DEFERRED', async t => {
    const env = setup(t, {
      h1: { 'shared.txt': 'one\nTWO-from-high\nthree\n' },
      c1: { 'shared.txt': 'one\nTWO-from-critical\nthree\n' },
    })
    const s = await run(env, ['h1', 'c1'], { c1: 'critical', h1: 'high' }, async () => ({
      ok: true,
    }))
    assert.equal(statusOf(s, 'c1'), 'MERGED', JSON.stringify(s.results))
    assert.equal(statusOf(s, 'h1'), 'CONFLICT_DEFERRED')
    assert.match(env.git('show', 'main:shared.txt'), /TWO-from-critical/)
  })

  test('2 criticals failing together still split between themselves as today', async t => {
    const env = setup(t, { c1: { 'c1.txt': '1' }, c2: { 'c2.txt': '2' } })
    let calls = 0
    const gate = async ({ tipSha }: GateReq) => {
      calls += 1
      return {
        ok: !(env.hasFile(tipSha, 'c1.txt') && env.hasFile(tipSha, 'c2.txt')),
        logPath: '/tmp/pb-mock-gate.log',
      }
    }
    const s = await run(env, ['c1', 'c2'], { c1: 'critical', c2: 'critical' }, gate)
    assert.ok(calls >= 3, `batch + per-critical solo gates: ${calls}`)
    assert.equal(statusOf(s, 'c1'), 'MERGED')
    assert.equal(statusOf(s, 'c2'), 'GATE_FAILED')
  })
})

test('real-process consumer: queue daemon claims the critical with its rider and piggybacked highs in one cycle', async t => {
  const env = setup(
    t,
    {
      c1: { 'c1.txt': '1' },
      h1: { 'h1.txt': '1' },
      h2: { 'h2.txt': '1' },
      n1: { 'n1.txt': '1' },
    },
    readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8'),
  )
  const cliEnv = {
    ...GIT_ENV,
    KOVO_TMPDIR: env.stateDir,
    KOVO_GATE_STATE_DIR: env.stateDir,
    KOVO_STATE_DIR: seedThisHostTrainRecord(env.stateDir),
    KOVO_GATE_CACHE_BYPASS: '1',
    KOVO_MERGE_BATCH_GATE_CMD: 'true',
    KOVO_NO_OPUS_REVIEW: '1',
    KOVO_MERGE_AUTO_PUSH: '0',
    KOVO_MERGE_AUTO_SYNC_FARM: '0',
    KOVO_POOL_OFF: '1',
  }
  const enqueue = async (b: string, ...extra: string[]) => {
    const r = await runCliInProcess(
      queue.cli,
      ['enqueue', '--branch', b, '--preflight-verified', ...extra],
      {
        cwd: env.repo,
        env: cliEnv,
      },
    )
    assert.equal(r.status, 0, r.stderr)
  }
  await enqueue('n1', '--priority', 'normal')
  await enqueue('h1', '--priority', 'high')
  await enqueue('h2', '--priority', 'p1')
  await enqueue('c1', '--priority', 'p0', '--critical-reason', 'merge-infra')
  const train = await runFixtureDaemon(
    daemon.main,
    ['--drain', '--branches', 'c1,h1,h2,n1', '--json'],
    env.repo,
    cliEnv,
    t.signal,
  )
  assert.equal(train.status, 0, train.stderr)
  const summary = JSON.parse(train.stdout) as { status: string; cycles: { merged: string[] }[] }
  assert.equal(summary.status, 'DRAINED')
  assert.deepEqual(summary.cycles[0]!.merged, ['c1', 'n1', 'h1', 'h2'])
  assert.match(train.stderr, /lane=critical n=4 \(\+2 high \+1 normal\) rider=n1/)
  for (const f of ['c1.txt', 'h1.txt', 'h2.txt', 'n1.txt']) assert.ok(env.hasFile('main', f), f)
})
