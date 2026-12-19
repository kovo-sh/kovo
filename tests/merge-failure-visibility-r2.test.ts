/**
 * Merge-train failure visibility, round 2:
 *   1. a pre-enqueue fast-test failure names its failing files + first error on the PRE_ENQUEUE_FAIL line and in
 *      the merge-failed row's summary;
 *   2. a pre-enqueue bounce classifies from its structured reason (a fixture `FAILED_PHASES=static:
 *      confirmation-kernel review` / `Reviewed-by` line inside a test tail never reads as kernel-review), and a
 *      branch whose own diff touches no kernel-manifest file is never classified kernel-review;
 *   3. a `JOB_DONE_HOOK_FAILED` (real `kovo-dispatch` run) shows up in the real `merge-queue-daemon --status`
 *      silent-failure list with its branch and sha.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { preEnqueueRepo, REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'
// These cases pin the opt-in impacted-suite runner path (the check is static-only by default).
process.env.KOVO_PRE_ENQUEUE_RUN_TESTS = '1'

type Rec = Record<string, any>
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const pre = await load('scripts/lib/pre-enqueue-check.mts')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const guard = await load('scripts/lib/kovo-dispatch-kernel-guard.mjs')
const cli = await load('scripts/kovo-dispatch.mjs')

const tempDir = (t: { after: (fn: () => void) => void }) => {
  const dir = mkdtempSync(join(tmpdir(), 'mfv-r2-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** run-fast-tests.sh failure output whose tail ALSO prints gate-shaped / kernel-review fixture text. */
const RUNNER_OUT = [
  '[affected-first] FAIL tests/alpha.test.ts at +1.2s — TEST_FAIL',
  'Failing test files (unlisted failures):',
  '  FAIL tests/alpha.test.ts (1 unlisted / 3 cases, 120ms) — TEST_FAIL',
  '    - [unlisted] alpha rejects a stale lease (tests/alpha.test.ts:12:3)',
  '      AssertionError: expected 1 to equal 2',
  '  FAIL [kovo-worker-2] tests/beta.test.ts (2 unlisted / 4 cases, 80ms) — TEST_FAIL',
  'worker-gate: FAILED_PHASES=static: confirmation-kernel review',
  'Reviewed-by: fixture R3-05 kernel review lane',
  'run-fast-tests: FAIL',
].join('\n')

const spawned = (status: number, stdout = ''): SpawnSyncReturns<string> => ({
  pid: 1,
  output: [null, stdout, ''],
  stdout,
  stderr: '',
  status,
  signal: null,
})

describe('pre-enqueue fast-test failure names its failing files', () => {
  test('result, PRE_ENQUEUE_FAIL line, and merge-failed summary carry failed= + first_error', t => {
    const repo = preEnqueueRepo()
    t.after(() => repo.dispose())
    repo.git('checkout', '-q', '-b', 'agents/vis', 'main')
    repo.commit({ 'src/m.ts': 'export const m = 2\n' })
    repo.git('checkout', '-q', 'main')
    // tsc passes; the runner (the only `bash` spawn) fails with the fixture output.
    const fake = (cmd: string) => (cmd === 'bash' ? spawned(1, RUNNER_OUT) : spawned(0))
    const r = pre.runPreEnqueueCheck(
      { repoRoot: repo.repo, branch: 'agents/vis', skip: false },
      { spawnSync: fake },
    )
    assert.equal(r.ok, false)
    assert.equal(r.reason, 'fast-test')
    assert.deepEqual(r.failedFiles, ['tests/alpha.test.ts', 'tests/beta.test.ts'])
    assert.match(r.firstError, /^- \[unlisted\] alpha rejects a stale lease/)
    assert.deepEqual(pre.parseTreeResult(JSON.stringify(r)), r, 'tree-mode round trip')
    const line = pre.formatPreEnqueueLine('job=vis', r)
    assert.match(
      line,
      /^PRE_ENQUEUE_FAIL job=vis reason=fast-test selected=\d+ elapsed_ms=\d+ failed=tests\/alpha\.test\.ts,tests\/beta\.test\.ts first_error="- \[unlisted\] alpha rejects/,
    )
    const many = { ...r, failedFiles: Array.from({ length: 9 }, (_, i) => `tests/t${i}.test.ts`) }
    assert.match(
      pre.formatPreEnqueueLine('job=vis', many),
      /failed=(?:tests\/t\d\.test\.ts,){6}\+3 /,
    )
    // tree-mode results without the structured failure fields are off-contract (fail closed).
    const { failedFiles: _f, ...legacy } = r
    assert.equal(pre.parseTreeResult(JSON.stringify(legacy)), null)
  })
})

describe('pre-enqueue / non-kernel bounces never classify as kernel-review', () => {
  const tail = pre.formatPreEnqueueFailure('vis', {
    ok: false,
    reason: 'fast-test',
    detail: RUNNER_OUT,
    failedFiles: ['tests/alpha.test.ts'],
    firstError: 'AssertionError',
    elapsedMs: 1,
    selected: 1,
    deferredBuild: 0,
    selection: 'scoped',
  })

  test('structured pre-enqueue reason wins over fixture text in the tail', () => {
    // The fixture text alone would trip the R3-05 hard stop: the structured reason must not.
    assert.equal(results.classifyMergeFailure(tail).reason, 'kernel-review')
    const merge = {
      exit: 1,
      line: 'pre-enqueue: FAIL',
      summary: tail,
      preEnqueueReason: 'fast-test',
    }
    assert.deepEqual(results.classifyMergeResult(merge, { touchesKernel: true }), {
      repairable: true,
      reason: 'fast-test',
    })
    assert.equal(results.classifyMergeResult({ preEnqueueReason: 'bogus' }).repairable, false)
  })

  test('a gate kernel-review phase on a non-kernel branch is not kernel-review', () => {
    const gate = [
      'worker-gate: FAILED_PHASES=static: confirmation-kernel review',
      '-- FAIL static: confirmation-kernel review (last 1 log lines)',
      '   | boom',
    ].join('\n')
    assert.equal(
      results.classifyMergeFailure(gate, { touchesKernel: true }).reason,
      'kernel-review',
    )
    const v = results.classifyMergeFailure(gate, { touchesKernel: false })
    assert.notEqual(v.reason, 'kernel-review')
    assert.equal(v.repairable, true)
    assert.notEqual(
      results.classifyMergeFailure(tail, { touchesKernel: false }).reason,
      'kernel-review',
    )
  })

  test('auto-repair resumes a pre-enqueue fast-test bounce instead of stopping on kernel-review', async () => {
    const said: string[] = []
    const row = {
      stream: 'vis',
      branch: 'agents/vis',
      model: 'm',
      merge: {
        exit: 1,
        line: 'pre-enqueue: FAIL reason=fast-test',
        summary: tail,
        preEnqueueReason: 'fast-test',
      },
    }
    await dag.runAutoRepair(row, {
      attempts: 1,
      mainRedLocked: () => false,
      kernelScope: { touchesKernel: false },
      say: (l: string) => said.push(l),
      rebase: async () => ({ ok: true, conflict: false, note: 'rebased' }),
      reformat: () => assert.fail('not a format bounce'),
      remerge: () => assert.fail('fast-test needs a worker'),
      redispatch: async () => ({ exit: 0, detail: null }),
    })
    assert.ok(
      said.some(l => /AUTO_REPAIR job=vis attempt=1\/1 reason=fast-test/.test(l)),
      said.join('\n'),
    )
    assert.ok(!said.some(l => /AUTO_REPAIR_STOP/.test(l)))
  })

  test('branchKernelScope reads the branch own diff against the kernel manifest (unknown => kernel)', t => {
    const root = tempDir(t)
    const repo = join(root, 'repo')
    const g = (...a: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
        encoding: 'utf8',
      }).trim()
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    g('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), '{"files":["src/k.ts"]}')
    g('add', '-A')
    g('commit', '-q', '-m', 'base')
    const branch = (name: string, file: string) => {
      g('checkout', '-q', '-b', name, 'main')
      mkdirSync(join(repo, 'src'), { recursive: true })
      writeFileSync(join(repo, file), 'x\n')
      g('add', '-A')
      g('commit', '-q', '-m', name)
      g('checkout', '-q', 'main')
    }
    branch('agents/plain', 'src/plain.ts')
    branch('agents/kern', 'src/k.ts')
    const said: string[] = []
    const scope = (b: string, repoRoot = repo) =>
      guard.branchKernelScope({
        repoRoot,
        branch: b,
        baseSha: 'main',
        say: (l: string) => said.push(l),
      })
    assert.deepEqual(scope('agents/plain'), { touchesKernel: false })
    assert.deepEqual(scope('agents/kern'), { touchesKernel: true })
    assert.deepEqual(scope('agents/plain', join(root, 'missing')), { touchesKernel: true })
    assert.match(said.join('\n'), /KERNEL_SCOPE_UNKNOWN branch=agents\/plain/)
  })
})

describe('JOB_DONE_HOOK_FAILED is a --status silent failure', () => {
  test('real dispatch records it; real daemon --status lists branch + sha', async t => {
    const root = tempDir(t)
    const repo = join(root, 'repo')
    const state = join(root, 'state')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    const g = (...a: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
        encoding: 'utf8',
      }).trim()
    g('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
    g('add', '-A')
    g('commit', '-q', '-m', 'init')
    const brief = join(root, 'brief.md')
    writeFileSync(brief, 'do the thing\n')
    g('branch', 'agents/hook') // the finished job's branch (a resumed stream: dispatch reuses it)
    const env = {
      ...process.env,
      KOVO_POOL_OFF: '',
      CI: '',
      KOVO_STATE_DIR: state,
      KOVO_GATE_STATE_DIR: state,
    }
    let err = ''
    const code = await cli.runKovoDispatch(
      ['--stream', 'hook', '--prompt-file', brief, '--auto-merge', '--pool', 'local'],
      {
        cwd: repo,
        env,
        loadPoolConfig: () => [],
        runBatch: async (opts: Rec) => ({
          jobs: opts.jobs.map((j: Rec) => ({
            name: j.name,
            exit: 0,
            node: 'kovo-worker-3',
            logPath: join(root, 'none.log'),
            endedAt: 1,
          })),
        }),
        stdout: { write: () => true },
        stderr: { write: (c: string) => ((err += c), true) },
      },
    )
    assert.equal(code, 1, err)
    assert.match(err, /JOB_DONE_HOOK_FAILED job=hook/)
    const tip = g('rev-parse', 'refs/heads/agents/hook')
    const run = (...extra: string[]) =>
      spawnSync(
        process.execPath,
        [
          join(REPO_ROOT, 'scripts', 'merge-queue-daemon.mjs'),
          '--status',
          '--repo',
          repo,
          ...extra,
        ],
        { encoding: 'utf8', env, timeout: 20_000 },
      )
    const json = run('--json')
    assert.equal(json.status, 0, json.stderr)
    const s = JSON.parse(json.stdout.trim().split('\n').at(-1) ?? '{}')
    assert.deepEqual(
      s.jobDoneHookFailures.map((h: Rec) => [h.stream, h.branch, h.sha, h.node, h.skipped]),
      [['hook', 'agents/hook', tip, 'kovo-worker-3', 'merge']],
    )
    assert.ok(s.silentFailureCount >= 1)
    const text = run()
    assert.equal(text.status, 0, text.stderr)
    assert.match(
      text.stdout,
      new RegExp(
        `SILENT job_done_hook_failed\\(24h\\): agents/hook@${tip.slice(0, 12)} \\[stream=hook node=kovo-worker-3, merge did not run`,
      ),
    )
  })
})
