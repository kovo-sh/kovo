/**
 * systemic-cbbb688870 P2-2: a pre-enqueue FAIL is ledgered against the main the check TESTED, never the train main
 * read at write time. Real git over a throwaway repo through the job-done entry point (`preEnqueueCheckJob`): the
 * head conflicts with main M1; while the check runs (its `git merge-tree`), the train lands M2 on top of M1. The FAIL
 * row names M1, so admission against M2 re-arms the head (it re-checks) instead of refusing it as failed against M2.
 * Control: an unmoved main keeps the FAIL standing.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { preEnqueueCheckJob, type PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  preEnqueueStanding,
  recordFlakeRecheckOutcome,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'pre-enqueue-tested-main-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const queueDir = join(dir, 'state')
  mkdirSync(repo, { recursive: true })
  mkdirSync(queueDir, { recursive: true })
  const run = (args: readonly string[]) =>
    spawnSync('git', ['-C', repo, ...args], {
      encoding: 'utf8',
      env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null' },
    })
  const git = (...args: string[]) => {
    const r = run(args)
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git(
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@t',
      '-c',
      'commit.gpgsign=false',
      'commit',
      '-qm',
      file,
    )
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit('a.txt', 'base\n')
  git('checkout', '-qb', 'feature')
  const head = commit('a.txt', 'branch edit\n')
  git('checkout', '-q', 'main')
  const m1 = commit('a.txt', 'main edit\n')
  const m2 = git(
    '-c',
    'user.name=t',
    '-c',
    'user.email=t@t',
    'commit-tree',
    `${m1}^{tree}`,
    '-p',
    m1,
    '-m',
    'm2',
  )
  // This host's train record names the fixture repo: writer and reader resolve the train main from it.
  writeFileSync(join(queueDir, 'merge-train-host.json'), JSON.stringify({ host: hostname(), repo }))
  const check = (landDuringCheck: boolean) => {
    // The process edge: real git; the train lands M2 the moment the check builds its merged tree.
    const gitPort = (cwd: string, args: string[]) => {
      if (landDuringCheck && args.includes('merge-tree'))
        git('update-ref', 'refs/heads/main', m2, m1)
      const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
      return {
        code: r.status ?? 1,
        stdout: (r.stdout ?? '').trim(),
        stderr: (r.stderr ?? '').trim(),
      }
    }
    const env = { ...process.env, KOVO_STATE_DIR: queueDir }
    const job = { stream: 's1', branch: 'feature' }
    return preEnqueueCheckJob(job, { repoRoot: repo, git: gitPort, say: () => {}, env, sha: head })
  }
  const row = () => {
    const rows = join(queueDir, 'pre-enqueue-verdicts')
    const [file] = readdirSync(rows)
    return JSON.parse(readFileSync(join(rows, file!), 'utf8')) as {
      main: { kind: string; sha?: string }
      verdict: { kind: string; reason?: string }
    }
  }
  return {
    queueDir,
    head,
    m1,
    m2,
    check,
    row,
    mainNow: () => git('rev-parse', 'refs/heads/main'),
    land: () => git('update-ref', 'refs/heads/main', m2, m1),
  }
}

test('a FAIL computed while main moved is anchored to the tested main and re-arms on the new main', t => {
  const fx = fixture(t)
  const r = fx.check(true)
  assert.equal(r.ok, false)
  assert.equal(fx.mainNow(), fx.m2, 'the train landed M2 during the check')
  const row = fx.row()
  assert.equal(row.verdict.kind, 'failed')
  assert.deepEqual(
    row.main,
    { kind: 'main', sha: fx.m1 },
    'ledgered against the main the check merged with',
  )
  assert.deepEqual(preEnqueueStanding(fx.queueDir, 'feature', fx.head), {
    kind: 'admitted',
    fact: { kind: 'unchecked' },
  })
})

test('control: a FAIL against an unmoved main stands', t => {
  const fx = fixture(t)
  assert.equal(fx.check(false).ok, false)
  assert.deepEqual(fx.row().main, { kind: 'main', sha: fx.m1 })
  const standing = preEnqueueStanding(fx.queueDir, 'feature', fx.head)
  assert.equal(standing.kind, 'refused')
  assert.equal(standing.kind === 'refused' && standing.cause, 'failed')
})

/**
 * systemic-883fe5cd5a P2-2: the $0 flake recheck of a first-try `fast-test` FAIL (anchored to tested main M1) is
 * compared against that row's tested main, never the live train main: the train landing M2 during the minutes-long
 * recheck no longer discards the recovered / load-flake outcome, which is ledgered against M1.
 */
const FLAKY = 'tests/flaky.test.ts'
const fastTestFail = (testedMain: string): PreEnqueueResult => ({
  ok: false,
  reason: 'fast-test',
  detail: `FAIL ${FLAKY}`,
  failedFiles: [FLAKY],
  firstError: `FAIL ${FLAKY}`,
  elapsedMs: 1,
  selected: 1,
  deferredBuild: 0,
  selection: 'scoped: 1 file(s)',
  testedMain,
})

for (const [label, final, fact] of [
  ['recovered', { kind: 'passed' }, { kind: 'verified' }],
  [
    'load-flake',
    { kind: 'inconclusive', diagnostic: 'load flake' },
    { kind: 'unverified', diagnostic: 'load flake' },
  ],
] as const)
  test(`a ${label} flake recheck is ledgered against the tested main after main moved`, t => {
    const fx = fixture(t)
    const head = { branch: 'feature', sha: fx.head }
    recordPreEnqueueVerdict(fx.queueDir, {
      ...head,
      result: fastTestFail(fx.m1),
      askedAt: new Date().toISOString(),
    })
    assert.equal(preEnqueueStanding(fx.queueDir, head.branch, head.sha).kind, 'refused')
    fx.land()
    assert.equal(fx.mainNow(), fx.m2, 'the train landed M2 during the recheck')
    assert.deepEqual(recordFlakeRecheckOutcome(fx.queueDir, head, { files: [FLAKY] }, final), {
      kind: 'ledgered',
    })
    assert.deepEqual(fx.row().main, { kind: 'main', sha: fx.m1 })
    assert.equal(fx.row().verdict.kind, final.kind)
    assert.deepEqual(preEnqueueStanding(fx.queueDir, head.branch, head.sha), {
      kind: 'admitted',
      fact,
    })
  })
