/**
 * KERNEL-REFACTOR-SPEED-AB (a + b): kernel-lane branches stop turning 1-case test breaks and reviewer-introduced
 * ratchet / secret hits into 15-minute R3-05 retries.
 *   b. The pre-enqueue check (real `pre-enqueue-check.mts tree` CLI) runs a kernel-lane branch's impacted kernel
 *      suites + the fast kernel guard suites (`kernel-guard:`) while a non-kernel branch stays `static-only`; the
 *      R3-05 overlap runs the kernel fast guard BEFORE the review and never starts the review when the merged-tree
 *      check agrees it is red.
 *   a. The reviewer brief carries the mandatory pre-exit checklist, and the host re-runs the same guard
 *      (`runKernelFastGuard`, real gate-registry checks + real `node --test` suites) on the reviewer's commits:
 *      a red guard gets ONE fix-up pass with the exact failure output, and fails closed when still red.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  FAILING_TEST,
  PASSING_TEST,
  preEnqueueRepo,
  REPO_ROOT,
} from './helpers/pre-enqueue-fixture.ts'
import {
  buildReviewerFixupPrompt,
  reviewerPostCheck,
  reviewerPreExitChecklist,
} from '../scripts/lib/kovo-dispatch-review-commit.mts'
import {
  KERNEL_GUARD_SUITES,
  kernelLaneOf,
  runKernelFastGuard,
} from '../scripts/lib/pre-enqueue-static-ratchets.mts'
import {
  defaultGit,
  preReviewKernelGuard,
  runKernelReviewOverlap,
  type PreEnqueueRun,
} from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'
import { type SchedulerSpawn, spawnPoolScheduler } from '../scripts/lib/post-job-remote-offload.mts'

type Rec = Record<string, any>
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const { MERGE_FAILED } = await load('scripts/lib/kovo-dispatch-results.mjs')
const { buildKernelReviewPrompt } = await load('scripts/lib/kovo-dispatch-kernel-review.mjs')

const CHECK = join(REPO_ROOT, 'scripts', 'lib', 'pre-enqueue-check.mts')
const { NODE_TEST_CONTEXT: _parent, KOVO_PRE_ENQUEUE_RUN_TESTS: _optIn, ...BASE_ENV } = process.env
const ENV = {
  ...BASE_ENV,
  KOVO_NO_FLAKE_RETRY: '1',
  KOVO_FAST_TEST_TIMINGS: '0',
  KOVO_PRE_ENQUEUE_STATIC_CHECKS: '0',
  KOVO_PRE_ENQUEUE_RUN_TESTS: '0', // pins the static-only opt-out (the impacted suites run by default)
}
const KERNEL_SRC = 'src/server/kernel/k.ts'
const kernelTest = (body: string) => `import '../${KERNEL_SRC}'\n${body}`

describe('b: pre-enqueue test scope of kernel-lane vs non-kernel branches (real tree CLI)', () => {
  const repo = preEnqueueRepo()
  after(() => repo.dispose())
  const main = repo.commit({
    [KERNEL_SRC]: 'export const k: number = 1\n',
    'tests/kernel-parity-pin.test.ts': PASSING_TEST,
  })
  /** Commit `files` on a fresh `agents/<name>` and run the real tree CLI on that checkout (tip contains main). */
  const treeCheck = (name: string, files: Record<string, string>) => {
    repo.git('checkout', '-q', '-b', `agents/${name}`, main)
    const tip = repo.commit(files)
    const r = spawnSync(process.execPath, [CHECK, 'tree', '--main', main, '--tip', tip], {
      cwd: repo.repo,
      env: ENV,
      encoding: 'utf8',
    })
    repo.git('checkout', '-q', 'main')
    const line = r.stdout.split('\n').findLast(l => l.startsWith('PRE_ENQUEUE_RESULT '))
    assert.ok(line, `${r.stdout}\n${r.stderr}`)
    return { status: r.status, result: JSON.parse(line.slice('PRE_ENQUEUE_RESULT '.length)) }
  }

  test('a kernel-lane branch runs its impacted kernel suites + the guard suites and bounces a 1-case break', () => {
    const red = treeCheck('kern-red', {
      [KERNEL_SRC]: 'export const k: number = 2\n',
      'tests/kernel-k.test.ts': kernelTest(FAILING_TEST),
    })
    assert.equal(red.status, 1, JSON.stringify(red.result))
    assert.equal(red.result.reason, 'fast-test')
    assert.deepEqual(red.result.failedFiles, ['tests/kernel-k.test.ts'])
    assert.ok(red.result.selection.startsWith('kernel-guard: 2 suite(s)'), red.result.selection)

    const green = treeCheck('kern-green', {
      [KERNEL_SRC]: 'export const k: number = 3\n',
      'tests/kernel-k.test.ts': kernelTest(PASSING_TEST),
    })
    assert.equal(green.status, 0, JSON.stringify(green.result))
    // The impacted kernel suite + the guard suite; never the unrelated or opaque-loader suites.
    assert.deepEqual(green.result.ran, [
      'tests/kernel-k.test.ts',
      'tests/kernel-parity-pin.test.ts',
    ])
  })

  test('a non-kernel branch keeps the static-only default (its failing impacted test never runs)', () => {
    const plain = treeCheck('plain', {
      'src/b.ts': 'export const b: string = "b"\n',
      'tests/b.test.ts': `import '../src/b.ts'\n${FAILING_TEST}`,
    })
    assert.equal(plain.status, 0, JSON.stringify(plain.result))
    assert.deepEqual([plain.result.selected, plain.result.selection], [0, 'static-only'])
    assert.equal(plain.result.ran, undefined)
  })

  test('the kernel lane is manifest members ∪ src/server/kernel/** ∪ the manifest itself', () => {
    const manifest = JSON.parse(
      readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8'),
    )
    const member = manifest.files.find((f: string) => !f.startsWith('src/server/kernel/'))
    assert.ok(member, 'the manifest lists a kernel file outside src/server/kernel/')
    assert.deepEqual(kernelLaneOf(REPO_ROOT, ['src/b.ts', 'tests/x.test.ts']), [])
    assert.deepEqual(kernelLaneOf(REPO_ROOT, [member, 'src/b.ts']), [member])
    assert.deepEqual(kernelLaneOf(REPO_ROOT, [KERNEL_SRC, 'scripts/kernel-manifest.json']), [
      'scripts/kernel-manifest.json',
      KERNEL_SRC,
    ])
  })
})

// --- a: the kernel fast guard + the reviewer post-check ------------------------------------------------------------
const PIN = 'tests/parity/corpus/c1.json'
/** worker-gate.sh stand-in: the registry print only (a guard check, the secret scan, and a NON-guard check). */
const GATE_STUB =
  '#!/usr/bin/env bash\n[[ "$1 $2" == "--print-static-checks --with-unwired" ]] || exit 2\n' +
  'printf "layer boundary DAG ratchet\\tnode\\tscripts/check-layer-boundaries.ts\\n"\n' +
  'printf "provider secret shapes\\tnode\\tscripts/check-provider-secrets.mts\\t--base\\t%s\\n" "$KOVO_GATE_BASE_REF"\n' +
  'printf "unwired-export ratchet\\tnode\\tscripts/check-unwired.ts\\n"\n'
/** bl-heuristic stand-in: wordlist Sets in src/server must not exceed the baseline count. */
const BL_STUB = `import { readFileSync } from 'node:fs'
const base = JSON.parse(readFileSync('scripts/bl-heuristic-baseline.json', 'utf8')).wordlistSets
const now = readFileSync('src/server/kernel/k.ts', 'utf8').split('new Set([').length - 1
if (now > base) { console.log('FAIL bl-heuristic ratchet: wordlistSets ' + now + '/' + base); process.exit(1) }
console.log('PASS bl-heuristic ratchet')
`
const PIN_TEST = `import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
test('pins reject', () => assert.equal(JSON.parse(readFileSync('${PIN}', 'utf8')).side, 'fp'))
`
const pinCase = (side: string, note = '') => `${JSON.stringify({ id: 'c1', side, note })}\n`
/** A provider-key-shaped literal built at runtime (this file never carries one). */
const SYNTHETIC_KEY = ['AK', 'IA', 'Q'.repeat(16)].join('')

function guardRepo() {
  const root = mkdtempSync(join(tmpdir(), 'kovo-kernel-guard-'))
  const wt = join(root, 'wt')
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', wt, '-c', 'user.name=t', '-c', 'user.email=t@localhost', ...args], {
      encoding: 'utf8',
    }).trim()
  const commit = (files: Record<string, string>) => {
    for (const [p, body] of Object.entries(files)) {
      mkdirSync(dirname(join(wt, p)), { recursive: true })
      writeFileSync(join(wt, p), body)
    }
    git('add', '-A')
    git('commit', '-q', '-m', 'review')
  }
  mkdirSync(join(wt, 'scripts'), { recursive: true })
  git('init', '-q', '-b', 'main')
  copyFileSync(
    join(REPO_ROOT, 'scripts/check-provider-secrets.mts'),
    join(wt, 'scripts/check-provider-secrets.mts'),
  )
  commit({
    'scripts/worker-gate.sh': GATE_STUB,
    'scripts/check-layer-boundaries.ts': "console.log('check-layer-boundaries PASS')\n",
    'scripts/check-unwired.ts': "console.log('never run by the guard'); process.exit(1)\n",
    'scripts/check-bl-heuristic-ratchet.mts': BL_STUB,
    'scripts/bl-heuristic-baseline.json': '{"wordlistSets":1}\n',
    'src/server/kernel/k.ts': 'export const ROLES = new Set(["a"])\n',
    'tests/kernel-parity-pin.test.ts': PIN_TEST,
    [PIN]: pinCase('fp'),
  })
  chmodSync(join(wt, 'scripts/worker-gate.sh'), 0o755)
  git('checkout', '-q', '-b', 'agents/kern')
  return { wt, git, commit, dispose: () => rmSync(root, { recursive: true, force: true }) }
}

describe('a: post-review kernel fast guard with one bounded fix-up pass', () => {
  const guard = (wt: string) => runKernelFastGuard(wt, 'main', ENV, spawnSync)
  const postCheck = (wt: string, fixup: (failure: string) => string | null) => {
    const lines: string[] = []
    const briefs: string[] = []
    const detail = reviewerPostCheck({
      stream: 'kern',
      check: () => guard(wt),
      fixup: failure => {
        briefs.push(failure)
        return fixup(failure)
      },
      say: l => lines.push(l),
    })
    return { detail, lines, briefs }
  }

  test('a green tree passes: guard checks + suites only (a non-guard registry check never runs)', t => {
    const r = guardRepo()
    t.after(r.dispose)
    // layer-boundaries + provider secrets + the bl-heuristic extra; one guard suite.
    assert.deepEqual(guard(r.wt), { kind: 'pass', checks: 3, suites: 1 })
    const run = postCheck(r.wt, () => assert.fail('no fix-up for a green guard'))
    assert.equal(run.detail, null)
    assert.deepEqual(run.briefs, [])
    assert.ok(/KERNEL_REVIEW_POSTCHECK job=kern ok=1 round=review/.test(run.lines.join('\n')))
  })

  test('a reviewer ratchet hit (+1 wordlist Set) triggers ONE fix-up pass that repairs it', t => {
    const r = guardRepo()
    t.after(r.dispose)
    r.commit({
      'src/server/kernel/k.ts':
        'export const ROLES = new Set(["a"])\nexport const X = new Set(["b"])\n',
    })
    const run = postCheck(r.wt, failure => {
      assert.ok(failure.includes('FAIL bl-heuristic ratchet: wordlistSets 2/1'), failure)
      r.commit({ 'src/server/kernel/k.ts': 'export const ROLES = new Set(["a", "b"])\n' })
      return null
    })
    assert.equal(run.detail, null, run.lines.join('\n'))
    assert.equal(run.briefs.length, 1)
    const log = run.lines.join('\n')
    assert.ok(/ok=0 round=review reason=static .*\(fix-up pass 1\/1\)/.test(log), log)
    assert.ok(/ok=1 round=fix-up/.test(log), log)
  })

  test('a reviewer-committed synthetic provider key fails closed when the fix-up pass leaves it', t => {
    const r = guardRepo()
    t.after(r.dispose)
    r.commit({ [PIN]: pinCase('fp', SYNTHETIC_KEY) })
    const run = postCheck(r.wt, () => null) // the session "fixed" nothing
    assert.equal(run.briefs.length, 1, 'exactly one fix-up pass')
    assert.ok(run.briefs[0]!.includes('aws-access-key-id'), run.briefs[0])
    assert.ok(!run.briefs[0]!.includes(SYNTHETIC_KEY), 'the matched value is never echoed')
    assert.ok(
      run.detail?.startsWith('post-review fast guard still failing after the fix-up pass'),
      run.detail ?? '',
    )
    assert.ok(/round=fix-up reason=provider-secret .*\(failing closed\)/.test(run.lines.join('\n')))
  })

  test('a broken guard suite names its file; a failing fix-up session fails closed without a re-check', t => {
    const r = guardRepo()
    t.after(r.dispose)
    r.commit({ [PIN]: pinCase('tp') })
    const v = guard(r.wt)
    assert.equal(v.kind, 'fail')
    if (v.kind === 'fail') {
      assert.equal(v.failure.reason, 'fast-test')
      assert.deepEqual(v.failure.failedFiles, ['tests/kernel-parity-pin.test.ts'])
    }
    const run = postCheck(r.wt, () => 'exit=1: session crashed')
    assert.equal(run.briefs.length, 1)
    assert.ok(run.detail?.includes('fix-up pass: exit=1: session crashed'), run.detail ?? '')
    assert.equal(run.lines.filter(l => l.includes('round=fix-up')).length, 0)
  })

  test('a guard suite that runs zero tests is no evidence: a fault left to the merge gate, never a pass', t => {
    const r = guardRepo()
    t.after(r.dispose)
    r.commit({ 'tests/kernel-parity-pin.test.ts': '// every case deleted\n' })
    const v = guard(r.wt)
    assert.equal(v.kind, 'fault')
    const run = postCheck(r.wt, () => assert.fail('a fault never blames the reviewer'))
    assert.equal(run.detail, null)
    assert.ok(
      /KERNEL_REVIEW_POSTCHECK_INCONCLUSIVE .*no test run/.test(run.lines.join('\n')),
      run.lines.join('\n'),
    )
  })

  test('a tree without the gate registry (fixture repos) has nothing to run and never fixes up', t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-kernel-guard-none-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    assert.deepEqual(guard(root), { kind: 'not-applicable' })
    const run = postCheck(root, () => assert.fail('no fix-up'))
    assert.deepEqual([run.detail, run.lines], [null, []])
  })

  test('the reviewer brief and the fix-up brief carry the mandatory pre-exit checklist', () => {
    const prompt: string = buildKernelReviewPrompt({
      stream: 'kern',
      branch: 'agents/kern',
      kernelFiles: [KERNEL_SRC],
      fixesTrailers: ['KERNEL-REFACTOR-SPEED-AB'],
    })
    for (const line of reviewerPreExitChecklist('main')) assert.ok(prompt.includes(line), line)
    for (const suite of KERNEL_GUARD_SUITES) assert.ok(prompt.includes(suite), suite)
    for (const cmd of [
      'check-bl-heuristic-ratchet.mts',
      'check-layer-boundaries.ts',
      'check-status-literals.ts',
    ])
      assert.ok(prompt.includes(`node scripts/${cmd}`), cmd)
    assert.ok(prompt.includes('node scripts/check-provider-secrets.mts --base main'))
    const fixup = buildReviewerFixupPrompt({
      stream: 'kern',
      branch: 'agents/kern',
      reviewerModel: 'claude-opus-5-5',
      base: 'main',
      failure: '== layer boundary DAG ratchet\nFAIL edge',
    })
    assert.ok(fixup.includes('== layer boundary DAG ratchet\nFAIL edge'))
    assert.ok(fixup.includes('`Author-model: claude-opus-5-5`'))
    assert.ok(fixup.includes('ONE fix-up pass'))
  })
})

describe('b: the R3-05 overlap aborts before the review when the pre-review guard is red', () => {
  const HEAD = 'a'.repeat(40)
  const git = () => ({ code: 0, stdout: HEAD, stderr: '' })
  const stats = {
    elapsedMs: 1,
    selected: 1,
    deferredBuild: 0,
    selection: 'kernel-guard: 1 suite(s)',
  }
  const red = {
    ok: false as const,
    reason: 'fast-test' as const,
    detail: '  FAIL tests/path-parity.test.ts (1 failed)',
    failedFiles: ['tests/path-parity.test.ts'],
    firstError: 'path-parity case drifted',
    ...stats,
  }
  const run = (pre: PreEnqueueRun['pre']): PreEnqueueRun => ({
    pre,
    headStart: HEAD,
    headEnd: HEAD,
    startedAt: 0,
    finishedAt: 1,
  })
  type Recheck = 'recovered' | 'still-failing' | 'ineligible'
  const overlap = (
    guardRed: boolean,
    concurrent: PreEnqueueRun['pre'],
    recheck: Recheck = 'still-failing',
  ) => {
    const lines: string[] = []
    const rechecked: unknown[] = []
    let reviews = 0
    const result = runKernelReviewOverlap(
      { stream: 'kern', branch: 'agents/kern' },
      {
        runReview: () => {
          reviews += 1
          return { ok: true }
        },
        startPreEnqueue: async say => {
          say('PRE_ENQUEUE_FAIL held line')
          return run(concurrent)
        },
        preReviewGuard: () =>
          guardRed ? { ...red, selection: 'kernel-fast-guard: pre-review' } : null,
        recheckFlake: failure => {
          rechecked.push(failure)
          const files = failure.failedFiles
          if (recheck === 'ineligible') return { kind: recheck, why: 'non-test-file' }
          return recheck === 'recovered'
            ? { kind: recheck, files }
            : { kind: recheck, files, detail: 'x' }
        },
        reviewFailureDetail: 'kernel-review-failed',
        git,
        repoRoot: '/unused',
        say: l => lines.push(l),
      },
    )
    return result.then(r => ({ ...r, lines, reviews, rechecked }))
  }

  test('a red guard the merged-tree check confirms never starts the review: an auto-repairable merge-failed row', async () => {
    const r = await overlap(true, red)
    assert.equal(r.reviews, 0)
    assert.deepEqual(r.review, { ok: false, detail: MERGE_FAILED })
    assert.equal(r.pre, red)
    assert.ok(r.lines.includes('PRE_ENQUEUE_FAIL held line'))
    assert.ok(
      r.lines.some(l => /KERNEL_REVIEW_OVERLAP_PRE_REVIEW_ABORT job=kern reason=fast-test/.test(l)),
    )
  })

  test('an agreed failure whose flake recheck recovers is reviewed like a first-try pass', async () => {
    const r = await overlap(true, red, 'recovered')
    assert.equal(r.reviews, 1, 'R3-05 still runs on the recovered branch')
    assert.deepEqual(r.rechecked, [red], 'the concurrent failure is rechecked once')
    assert.deepEqual(r.preReview, { kind: 'recovered-after-flake', files: red.failedFiles })
    assert.deepEqual(r.review, { ok: true })
    assert.ok(r.lines.some(l => l.includes('PRE_REVIEW_FLAKE_RECOVERED job=kern')))
    assert.ok(!r.lines.some(l => l.includes('PRE_REVIEW_ABORT')))
  })

  for (const recheck of ['still-failing', 'ineligible'] as const) {
    test(`a confirmed failure (${recheck}) aborts with the typed pre-enqueue cause`, async () => {
      const r = await overlap(true, red, recheck)
      assert.equal(r.reviews, 0)
      assert.deepEqual(r.preReview, { kind: 'failed', failure: red })
    })
  }

  test('a red guard the merged-tree check contradicts (a flake) still runs the review', async () => {
    const green = { ok: true as const, tsc: 'ok', ran: ['tests/path-parity.test.ts'], ...stats }
    const r = await overlap(true, green)
    assert.equal(r.reviews, 1)
    assert.deepEqual([r.review, r.pre], [{ ok: true }, green])
    assert.ok(r.lines.some(l => l.includes('PRE_REVIEW_GUARD_CONTRADICTED job=kern')))
    assert.deepEqual([r.preReview, r.rechecked], [{ kind: 'passed' }, []])
  })

  test('the default pre-review guard runs on the job worktree at the observed kernel-lane head only', t => {
    const r = guardRepo()
    t.after(r.dispose)
    r.commit({
      'src/server/kernel/k.ts':
        'export const A = new Set(["a"])\nexport const B = new Set(["b"])\n',
    })
    const head = r.git('rev-parse', 'HEAD')
    const lines: string[] = []
    const say = (l: string) => void lines.push(l)
    const deps = { git: defaultGit, repoRoot: r.wt, say, env: ENV, scheduler: spawnPoolScheduler }
    const job = { stream: 'kern', branch: 'agents/kern', localWorktree: r.wt }
    const failed = preReviewKernelGuard(job, deps, head)
    assert.equal(failed?.reason, 'static', JSON.stringify(failed))
    assert.ok(failed?.firstError.includes('bl-heuristic'), failed?.firstError)
    assert.ok(
      lines.some(l => /KERNEL_REVIEW_PRE_GUARD job=kern head=\w{12} ok=0 reason=static/.test(l)),
    )
    // Another head (the worktree is not at the reviewed bytes) or a missing worktree: nothing runs.
    assert.equal(preReviewKernelGuard(job, deps, HEAD), null)
    assert.equal(
      preReviewKernelGuard({ ...job, localWorktree: join(r.wt, 'absent') }, deps, head),
      null,
    )
    assert.equal(lines.length, 1)
  })

  test('a green guard keeps the concurrent overlap unchanged', async () => {
    const r = await overlap(false, red)
    assert.equal(r.reviews, 1)
    assert.deepEqual([r.review, r.pre], [{ ok: true }, red])
  })
})

// --- the remote kernel fast guard child (`--kernel-fast-guard-child`) -----------------------------------------------
const OVERLAP = join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-overlap.mts')
const KERNEL_EDIT = { 'src/server/kernel/k.ts': 'export const ROLES = new Set(["a", "b"])\n' }

/** A pool-scheduler stand-in: `pick` places kovo-worker-1, `remote-exec` runs `--cmd` in a worktree at the snapshot. */
function remoteScheduler(repo: string, scratch: string, seen: string[]): SchedulerSpawn {
  return (args, opts) => {
    seen.push(args[0]!)
    if (args[0] === 'pick') {
      const d = { action: 'place', node: 'kovo-worker-1', host: 'kovo-worker-1', leaseId: 'L1' }
      return { status: 0, stdout: `${JSON.stringify(d)}\n`, stderr: '' }
    }
    if (args[0] === 'release') return { status: 0, stdout: '{}\n', stderr: '' }
    assert.equal(args[0], 'remote-exec')
    const flag = (f: string) => args[args.indexOf(f) + 1]!
    const wt = join(scratch, `remote-wt-${seen.length}`)
    execFileSync('git', ['-C', repo, 'worktree', 'add', '-q', '--detach', wt, flag('--base-ref')])
    try {
      const r = spawnSync('sh', ['-c', flag('--cmd')], { cwd: wt, env: opts.env, encoding: 'utf8' })
      // remote-exec --json: the job's stdout + stderr go to the scheduler's stderr, the result JSON to stdout.
      const res = { ok: r.status === 0, exitCode: r.status, fallbackLocal: false }
      return {
        status: r.status,
        stdout: `${JSON.stringify(res)}\n`,
        stderr: `${r.stdout}${r.stderr}`,
      }
    } finally {
      execFileSync('git', ['-C', repo, 'worktree', 'remove', '--force', wt])
    }
  }
}

describe('the pre-review guard on a pool remote: the real child CLI, its stdout frame and verdict parse', () => {
  /** guardRepo whose `scripts/lib` is this checkout's (the remote snapshot runs the worktree's own child entry). */
  const remoteRepo = (t: { after: (fn: () => void) => void }, lib: 'real' | string) => {
    const r = guardRepo()
    t.after(r.dispose)
    if (lib !== 'real') r.commit({ 'scripts/lib/kovo-dispatch-kernel-overlap.mts': lib })
    else {
      symlinkSync(join(REPO_ROOT, 'scripts/lib'), join(r.wt, 'scripts/lib'))
      r.commit({})
    }
    return r
  }
  const guardRemote = (r: ReturnType<typeof guardRepo>) => {
    const state = join(r.wt, '..', 'state')
    mkdirSync(state, { recursive: true })
    // CI / KOVO_POOL_OFF would turn the pool off (local route): the remote route is under test.
    const env: Record<string, string | undefined> = {
      ...ENV,
      CI: undefined,
      KOVO_POOL_OFF: undefined,
      KOVO_COMPUTE_POOL: JSON.stringify({
        nodes: [{ name: 'local', disabled: true }, 'kovo-worker-1'],
      }),
      KOVO_STATE_DIR: state,
      KOVO_TMPDIR: state,
    }
    const head = r.git('rev-parse', 'HEAD')
    const lines: string[] = []
    const seen: string[] = []
    const scheduler = remoteScheduler(r.wt, state, seen)
    const deps = {
      git: defaultGit,
      repoRoot: r.wt,
      say: (l: string) => void lines.push(l),
      env,
      scheduler,
    }
    const job = { stream: 'kern', branch: 'agents/kern', localWorktree: r.wt }
    const failed = preReviewKernelGuard(job, deps, head)
    assert.deepEqual(seen, ['pick', 'remote-exec', 'release'], 'the guard ran on the remote only')
    return { failed, log: lines.join('\n') }
  }

  test('a red remote guard comes back as the typed failure (reason, files, firstError)', t => {
    const r = remoteRepo(t, 'real')
    r.commit({
      'src/server/kernel/k.ts':
        'export const A = new Set(["a"])\nexport const B = new Set(["b"])\n',
    })
    const { failed, log } = guardRemote(r)
    assert.equal(failed?.reason, 'static', JSON.stringify(failed))
    assert.ok(failed?.firstError.includes('bl-heuristic'), failed?.firstError)
    assert.deepEqual(failed?.failedFiles, [])
    assert.match(log, /KERNEL_REVIEW_PRE_GUARD job=kern head=\w{12} ok=0 reason=static/)
  })

  test('a green remote guard parses as pass with its check + suite counts', t => {
    const r = remoteRepo(t, 'real')
    r.commit(KERNEL_EDIT)
    const { failed, log } = guardRemote(r)
    assert.equal(failed, null)
    assert.match(log, /ok=1 checks=3 suites=1 /)
  })

  test('a remote fault (a guard suite that runs no test) stays inconclusive with its detail; no gate is not-applicable', t => {
    const r = remoteRepo(t, 'real')
    r.commit({ ...KERNEL_EDIT, 'tests/kernel-parity-pin.test.ts': '// registers no test\n' })
    const fault = guardRemote(r)
    assert.equal(fault.failed, null)
    assert.match(
      fault.log,
      /inconclusive elapsed_ms=\d+ kernel fast guard: .*exit 0 with no test run/,
    )
    r.git('rm', '-q', 'scripts/worker-gate.sh')
    r.commit({ 'src/server/kernel/k.ts': 'export const ROLES = new Set(["c"])\n' })
    const na = guardRemote(r)
    assert.deepEqual([na.failed, na.log], [null, ''], 'not-applicable: nothing ran, nothing logged')
  })

  for (const [name, out, why] of [
    ['no verdict line', 'not a verdict', 'no verdict'],
    [
      'a fail without its failure fields',
      '{"kind":"fail","failure":{"reason":"static"}}',
      'malformed failure',
    ],
    ['a pass without counts', '{"kind":"pass"}', 'malformed pass'],
    ['an unknown kind', '{"kind":"green"}', 'unknown verdict kind "green"'],
  ] as const) {
    test(`a remote child printing ${name} is a fault, never a pass or a failure`, t => {
      const r = remoteRepo(t, `process.stdout.write(${JSON.stringify(`${out}\n`)})\n`)
      r.commit(KERNEL_EDIT)
      const { failed, log } = guardRemote(r)
      assert.equal(failed, null)
      assert.ok(log.includes(`inconclusive elapsed_ms=`) && log.includes(`exit=0: ${why}`), log)
    })
  }

  test('the real child CLI: --base is required (exit 2); the verdict is its last stdout line', t => {
    const r = guardRepo()
    t.after(r.dispose)
    const run = (...args: string[]) =>
      spawnSync(process.execPath, [OVERLAP, '--kernel-fast-guard-child', ...args], {
        cwd: r.wt,
        env: ENV,
        encoding: 'utf8',
      })
    const bad = run()
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /--kernel-fast-guard-child: --base <ref> is required/)
    const ok = run('--base', 'main')
    assert.equal(ok.status, 0, ok.stderr)
    const verdict = JSON.parse(ok.stdout.trim().split('\n').pop()!) as unknown
    assert.deepEqual(verdict, { kind: 'pass', checks: 3, suites: 1 })
  })
})
