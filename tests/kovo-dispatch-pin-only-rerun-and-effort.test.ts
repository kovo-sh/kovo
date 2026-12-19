/**
 * KERNEL-WAVE-SPEEDUP b + c contract for kovo-dispatch's R3-05 lane:
 *  b) a reviewer-attested head whose delta is ONLY pin/test files (parity corpus / pin signatures, top-level
 *     tests) re-checks with the pinned parity + contract suites and the touched tests
 *     (`KERNEL_REVIEW_OVERLAP_PIN_ONLY_FAST`) once the concurrent pre-enqueue check PASSED on the pre-review head;
 *     any src/** / scripts/** / package*.json delta, or a non-passing pre-review check, re-runs the full check;
 *  c) `--review-effort <level>` / DAG "reviewEffort" (per job wins) validate with the Claude effort levels and
 *     reach the independent reviewer's dispatch-worker argv as `--effort` with the Opus pin unchanged.
 * Hermetic: temp git repos, a scripted review / pre-enqueue pair, a spawn shim for the reviewer, and real
 * `kovo-dispatch.mjs --dry-run --json` processes.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { PreEnqueueResult as Pre } from '../scripts/lib/pre-enqueue-check.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const ov = await load('scripts/lib/kovo-dispatch-kernel-overlap.mts')
const krv = await load('scripts/lib/kovo-dispatch-kernel-review.mjs')
const kd = await load('scripts/kovo-dispatch.mjs')

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pin-test',
  GIT_AUTHOR_EMAIL: 'pin@test.local',
  GIT_COMMITTER_NAME: 'pin-test',
  GIT_COMMITTER_EMAIL: 'pin@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const BRANCH = 'agents/feat'
const PASS: Pre = {
  ok: true,
  tsc: 'ok',
  elapsedMs: 1,
  selected: 3,
  deferredBuild: 0,
  selection: 'scoped',
}
const TSC_FAIL: Pre = {
  ok: false,
  reason: 'tsc',
  detail: 'a.ts(1,1): error TS2322: nope',
  failedFiles: ['a.ts'],
  firstError: 'a.ts(1,1): error TS2322: nope',
  elapsedMs: 1,
  selected: 0,
  deferredBuild: 0,
  selection: 'typecheck',
}
/** The corpus / pin-signature data route (test-impact `dataFileRoute`), never a hand-written pin-only list. */
const FIXED = [
  'tests/kernel-parity-pin.test.ts',
  'tests/kernel-parity-pin-per-file-directory.test.ts',
  'tests/check-contract-change-history.test.ts',
]
const PIN_DELTA = {
  'tests/parity/corpus/r305-x.json': '{}\n',
  'tests/parity/pin-signatures/r305-x.json': '{}\n',
  'tests/foo.test.ts': "import { test } from 'node:test'\ntest('x', () => {})\n",
}

function tmp(t: TestContext, prefix: string) {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main + agents/feat (checked out) one commit ahead; `commit(files)` adds a commit on the branch. */
function repo(t: TestContext) {
  const dir = tmp(t, 'kovo-pin-repo-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: dir, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg = 'review: pin fp case') => {
    for (const [rel, body] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true })
      writeFileSync(join(dir, rel), body)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit({ 'README.md': 'base\n' }, 'base')
  git('checkout', '-q', '-b', BRANCH)
  commit({ 'src/server/kernel/k.ts': 'export const k = 1\n' }, 'feat')
  return { dir, git, commit }
}

/** `runKernelReviewOverlap` with a reviewer that commits `delta`; records every check it starts. */
async function overlap(
  t: TestContext,
  { delta, first = PASS }: { delta: Record<string, string>; first?: Pre },
) {
  const r = repo(t)
  const log: string[] = []
  const full: (string | null)[] = []
  const pinned: { tests: readonly string[]; head: string | null }[] = []
  const head = () => ov.branchHead(ov.defaultGit, r.dir, BRANCH)
  const run = (pre: Pre) => {
    const h = head()
    return { pre, headStart: h, headEnd: h, startedAt: 0, finishedAt: 1 }
  }
  let reviewed = ''
  const out = await ov.runKernelReviewOverlap(
    { stream: 'feat', branch: BRANCH, localWorktree: r.dir, postJobPool: 'local' },
    {
      runReview: () => {
        reviewed = r.commit(delta)
        return { ok: true, head: reviewed }
      },
      startPreEnqueue: async () => (full.push(head()), run(full.length === 1 ? first : PASS)),
      startPinOnlyCheck: async (_say: unknown, tests: readonly string[]) => {
        pinned.push({ tests, head: head() })
        return run(PASS)
      },
      recheckFlake: () => assert.fail('no pre-review guard failure'),
      reviewFailureDetail: 'kernel-review-failed',
      git: ov.defaultGit,
      repoRoot: r.dir,
      say: (l: string) => log.push(l),
    },
  )
  return { out, full, pinned, reviewed, log: log.join('\n') }
}

describe('KERNEL-WAVE-SPEEDUP b: pin/test-only R3-05 review delta fast check', () => {
  test('pin-only delta classifies to the pinned suites + touched tests; deleted tests are not run', () => {
    const entry = (path: string, deleted = false) => ({ path, deleted })
    assert.deepEqual(ov.pinOnlyReviewDelta(Object.keys(PIN_DELTA).map(p => entry(p))), [
      ...FIXED,
      'tests/foo.test.ts',
    ])
    const onlyDeleted = [entry('tests/gone.test.ts', true)]
    assert.equal(ov.pinOnlyReviewDelta(onlyDeleted), null, 'no routed test selected: full re-run')
    const withPin = [entry('tests/parity/pin-signatures/r305-x.json', true), entry(FIXED[0]!)]
    assert.deepEqual(
      ov.pinOnlyReviewDelta(withPin),
      FIXED,
      'deleted pin still routes; no duplicates',
    )
  })

  for (const path of [
    'plans/c60.md',
    'src/server/kernel/oracle.ts',
    'scripts/check-kernel-review.ts',
    'package.json',
    'package-lock.json',
    'tests/sub/nested.test.ts',
    'tests/helpers.ts',
    'tests/parity/golden-oss-transcripts/x.json',
  ]) {
    test(`a review delta touching ${path} is never pin-only (fail closed)`, () => {
      const delta = [
        { path: 'tests/parity/corpus/r305-x.json', deleted: false },
        { path, deleted: false },
      ]
      assert.equal(ov.pinOnlyReviewDelta(delta), null)
    })
  }

  test('an empty or unreadable delta is never pin-only', () => {
    assert.equal(ov.pinOnlyReviewDelta([]), null)
    assert.equal(ov.pinOnlyReviewDelta(null), null)
  })

  test('reviewer pins only -> PIN_ONLY_FAST on the reviewed head, no full re-run, enqueue verdict kept', async t => {
    const h = await overlap(t, { delta: PIN_DELTA })
    assert.equal(h.out.review.ok, true, h.log)
    assert.equal(h.out.pre.ok, true)
    assert.deepEqual(h.full.length, 1, 'only the concurrent check ran the full selection')
    const pins = h.pinned.map(p => ({ ...p, tests: [...p.tests].sort() }))
    assert.deepEqual(pins, [{ tests: [...FIXED, 'tests/foo.test.ts'].sort(), head: h.reviewed }])
    assert.match(
      h.log,
      /KERNEL_REVIEW_OVERLAP_PIN_ONLY_FAST job=feat review_head=[0-9a-f]{12} tests=/,
    )
    assert.doesNotMatch(h.log, /_RERUN/)
  })

  test('a review delta touching src/server/kernel/** still runs the full KERNEL_REVIEW_OVERLAP_RERUN', async t => {
    const h = await overlap(t, {
      delta: { ...PIN_DELTA, 'src/server/kernel/k.ts': 'export const k = 2\n' },
    })
    assert.equal(h.out.review.ok, true, h.log)
    assert.deepEqual(h.full, [h.full[0], h.reviewed], 'full check re-ran on the reviewed head')
    assert.deepEqual(h.pinned, [])
    assert.match(h.log, /KERNEL_REVIEW_OVERLAP_RERUN job=feat mode=pre-enqueue review_head=/)
    assert.doesNotMatch(h.log, /PIN_ONLY_FAST/)
  })

  test('a pin-only delta after a FAILED pre-review check still runs the full re-run', async t => {
    const h = await overlap(t, { delta: PIN_DELTA, first: TSC_FAIL })
    assert.equal(h.full.length, 2, h.log)
    assert.deepEqual(h.pinned, [])
    assert.doesNotMatch(h.log, /PIN_ONLY_FAST/)
  })
})

test('production pin-only runner: the pinned list replaces the graph selection in the scratch merge', t => {
  const r = repo(t)
  const tip = r.commit(PIN_DELTA)
  const ran: string[] = []
  // Only the gate plan + fast-test runner are shimmed; git, the scratch merge and its checks are real.
  const shim = (cmd: string, args: string[], opts: SpawnSyncOptions & { cwd: string }) => {
    if (cmd === 'bash' && args[0] === 'scripts/run-fast-tests.sh') {
      ran.push(...readFileSync(join(opts.cwd, '.kovo/pre-enqueue-tests.txt'), 'utf8').split('\n'))
      return { status: 0, stdout: '', stderr: '' }
    }
    if (cmd === 'bash') return { status: 1, stdout: '', stderr: '' } // no worker-gate plan here
    return spawnSync(cmd, args, opts)
  }
  const tests = [...FIXED, 'tests/foo.test.ts']
  const job = { stream: 'feat', branch: BRANCH, localWorktree: r.dir, postJobPool: 'local' }
  const log: string[] = []
  const run = ov.preEnqueueWithHeads(
    { ...job, pinnedTests: tests },
    {
      repoRoot: r.dir,
      git: ov.defaultGit,
      say: (l: string) => log.push(l),
      env: GIT_ENV,
      spawnSync: shim,
    },
  )
  assert.deepEqual([run.headStart, run.headEnd], [tip, tip])
  assert.equal(run.pre.ok, true, log.join('\n'))
  assert.equal(run.pre.selection, 'pin-only: 4 file(s)')
  assert.deepEqual(ran.filter(Boolean), tests)
  assert.doesNotMatch(
    log.join('\n'),
    /POST_JOB_PLACEMENT/,
    'a pinned list never ships to a pool node',
  )
})

describe('KERNEL-WAVE-SPEEDUP c: --review-effort / "reviewEffort" reach the Opus reviewer', () => {
  test('buildReviewerArgv forwards --effort beside the unchanged Opus pin; omitted keeps the default argv', () => {
    const at = { worktree: '/wt', promptFile: '/p.md' }
    const argv: string[] = krv.buildReviewerArgv({ ...at, effort: 'high' })
    assert.equal(argv[argv.indexOf('--effort') + 1], 'high')
    assert.equal(argv[argv.indexOf('--expected-model') + 1], 'claude-opus-5-5')
    assert.ok(!argv.includes('--model'), 'never a model override')
    assert.ok(!krv.buildReviewerArgv(at).includes('--effort'))
  })

  test('the review chain spawns the reviewer with the job reviewEffort', t => {
    const r = repo(t)
    r.commit(
      { 'scripts/kernel-manifest.json': JSON.stringify({ files: ['src/k.ts'] }) },
      'manifest',
    )
    r.commit({ 'src/k.ts': 'export const k = 1\n' }, 'kernel')
    const env = { ...GIT_ENV, KOVO_GATE_STATE_DIR: tmp(t, 'kovo-pin-state-') }
    const reviewers: string[][] = []
    const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
      const line = [cmd, ...args].join(' ')
      if (cmd === 'git') return spawnSync(cmd, args, { ...opts, env })
      if (line.includes('kernel-format-equivalence.ts'))
        return { status: 1, stdout: '', stderr: '' }
      if (line.includes('scripts/dispatch-worker.mjs')) reviewers.push(args)
      return { status: 0, stdout: '', stderr: '' }
    }
    krv.runKernelReviewChain(
      {
        stream: 'feat',
        branch: BRANCH,
        localWorktree: r.dir,
        postJobPool: 'local',
        reviewEffort: 'high',
      },
      { repoRoot: r.dir, env, say: () => {}, spawnSync: spawn, exists: () => true },
    )
    assert.ok(reviewers.length >= 1, 'the reviewer was spawned')
    const argv = reviewers[0]!
    assert.equal(argv[argv.indexOf('--effort') + 1], 'high')
    assert.equal(argv[argv.indexOf('--expected-model') + 1], 'claude-opus-5-5')
  })

  test('parseDispatchArgs validates --review-effort and DAG "reviewEffort"', t => {
    const dir = tmp(t, 'kovo-pin-args-')
    const brief = join(dir, 'brief.md')
    writeFileSync(brief, 'Map the module graph and report the seams.\n')
    const single = ['--stream', 's1', '--prompt-file', brief, '--pool', 'local']
    assert.equal(kd.parseDispatchArgs([...single, '--review-effort', 'high']).reviewEffort, 'high')
    assert.throws(
      () => kd.parseDispatchArgs([...single, '--review-effort', 'extreme']),
      /--review-effort must be one of low\|medium\|high\|max/,
    )
    const dag = join(dir, 'dag.json')
    writeFileSync(dag, JSON.stringify([{ stream: 'd1', promptFile: brief, reviewEffort: 'high' }]))
    assert.equal(kd.parseDispatchArgs(['--dag', dag]).jobs[0].reviewEffort, 'high')
    writeFileSync(dag, JSON.stringify([{ stream: 'd1', promptFile: brief, reviewEffort: 'turbo' }]))
    assert.throws(() => kd.parseDispatchArgs(['--dag', dag]), /reviewEffort must be one of/)
  })

  test('real process: per-job "reviewEffort" wins over --review-effort; invalid level exits 2', t => {
    const root = tmp(t, 'kovo-pin-cli-')
    const dir = join(root, 'repo')
    mkdirSync(join(dir, 'scripts'), { recursive: true })
    const git = (...args: string[]) =>
      execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args])
    git('init', '-q', '-b', 'main')
    writeFileSync(join(dir, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'init')
    const brief = join(root, 'brief.md')
    writeFileSync(brief, 'Map the module graph and report the seams.\n')
    const dag = join(root, 'dag.json')
    const jobs = [
      { stream: 'dflt', promptFile: brief },
      { stream: 'own', promptFile: brief, reviewEffort: 'max' },
    ]
    writeFileSync(dag, JSON.stringify(jobs))
    const cli = (args: string[]) =>
      spawnSync(process.execPath, [SCRIPT, '--dag', dag, '--pool', 'local', ...args], {
        cwd: dir,
        encoding: 'utf8',
        env: { ...process.env, KOVO_POOL_OFF: '1', CI: '' },
      })
    const r = cli(['--review-effort', 'high', '--dry-run', '--json'])
    assert.equal(r.status, 0, r.stderr)
    const plan = JSON.parse(r.stdout) as { jobs: { stream: string; reviewEffort?: string }[] }
    const byStream = Object.fromEntries(plan.jobs.map(j => [j.stream, j.reviewEffort]))
    assert.deepEqual(byStream, { dflt: 'high', own: 'max' })
    const bad = cli(['--review-effort', 'extreme', '--dry-run'])
    assert.equal(bad.status, 2, bad.stderr)
    assert.match(bad.stderr, /--review-effort must be one of/)
  })
})
