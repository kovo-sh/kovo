/**
 * scripts/lib/kovo-dispatch-preflight-review.mjs — worker-side pre-merge preflight + Opus seam review,
 * one self-repair turn, the tree+base-bound premerge note merge-batch.mjs verifies, and merge-train enqueue.
 * Hermetic: temp git repos + worktrees, injected gate / review / repair runners (one end-to-end case drives
 * the real job-done hook through a stub gate script and a KOVO_OPUS_REVIEW_CMD reviewer stub).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const pr = await load('scripts/lib/kovo-dispatch-preflight-review.mjs')
const q = await load('scripts/lib/merge-train-queue.mjs')
const sf = await load('scripts/lib/merge-queue-silent-failures.mts')
const DAEMON = join(REPO_ROOT, 'scripts', 'merge-queue-daemon.mjs')
const kd = await load('scripts/kovo-dispatch.mjs')

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pr-test',
  GIT_AUTHOR_EMAIL: 'pr@test.local',
  GIT_COMMITTER_NAME: 'pr-test',
  GIT_COMMITTER_EMAIL: 'pr@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const PASS = { verdict: 'PASS', findings: [] }
const finding = (ruleId: string, severity: string) => ({
  ruleId,
  severity,
  file: 'scripts/feature.mjs',
  line: 3,
  proof: `${ruleId} seam defect`,
  overridden: false,
})

type Review = { verdict: string; findings: ReturnType<typeof finding>[] }

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** main + agents/<stream> checked out in its own worktree, one production-file commit ahead. */
function setup(t: TestContext, stream = 'feat') {
  const repo = tmp(t, 'kovo-pr-repo-')
  const state = tmp(t, 'kovo-pr-state-')
  const wt = join(tmp(t, 'kovo-pr-wt-'), stream)
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (cwd: string, file: string, body: string) => {
    mkdirSync(dirname(join(cwd, file)), { recursive: true })
    writeFileSync(join(cwd, file), body)
    git(cwd, 'add', '-A')
    git(cwd, 'commit', '-q', '-m', `touch ${file}`)
    return git(cwd, 'rev-parse', 'HEAD')
  }
  git(repo, 'init', '-q', '-b', 'main')
  commit(repo, 'scripts/worker-gate.sh', '#!/usr/bin/env bash\nexit 0\n')
  // job-done's kernel-manifest guard fails closed without a manifest (scripts/lib/kovo-dispatch-kernel-guard.mjs).
  commit(
    repo,
    'scripts/kernel-manifest.json',
    JSON.stringify({ files: ['src/server/kernel/index.ts'] }),
  )
  const base = git(repo, 'rev-parse', 'HEAD')
  const branch = `agents/${stream}`
  git(repo, 'worktree', 'add', '-q', '-b', branch, wt, 'main')
  commit(wt, 'scripts/feature.mjs', 'export const x = 1\n')
  const job = { stream, mode: 'implement', branch, baseSha: base, localWorktree: wt }
  const lines: string[] = []
  // Fail paths append to <KOVO_GATE_STATE_DIR>/dispatch-rejections.jsonl: keep it in the temp state dir.
  const env = { ...GIT_ENV, KOVO_GATE_STATE_DIR: state }
  const deps = { repoRoot: repo, env, say: (l: string) => lines.push(l) }
  const head = () => git(repo, 'rev-parse', branch)
  const verify = (sha = head(), opusReviewSha: string | null = sha) =>
    q.verifyPremergeReview({ repo, branchSha: sha, baseSha: base, opusReviewSha })
  return { repo, state, wt, git, commit, base, branch, job, deps, lines, head, verify }
}

/** Scripted reviews (last one repeats) + a gate result + a repair that commits a fix. */
function runners(s: ReturnType<typeof setup>, reviews: Review[], { gateOk = [true] } = {}) {
  const calls = { gate: 0, review: 0, repair: [] as string[] }
  return {
    calls,
    runGate: () => ({
      ok: gateOk[Math.min(calls.gate++, gateOk.length - 1)],
      tail: 'tsc: TS2322 in scripts/feature.mjs',
    }),
    runReview: (r: { base: string; head: string }) => {
      assert.equal(r.base, s.base, 'reviews merge-base(main, branch)..head')
      return reviews[Math.min(calls.review++, reviews.length - 1)]
    },
    runRepair: ({ prompt }: { prompt: string }) => {
      calls.repair.push(prompt)
      s.commit(s.wt, 'scripts/feature.mjs', `export const x = ${calls.repair.length + 1}\n`)
      return { ok: true, exit: 0 }
    },
  }
}

describe('preflight review chain', () => {
  test('clean PASS writes the note merge-batch.mjs verifies, bound to the exact tree + base', t => {
    const s = setup(t)
    const r = runners(s, [PASS])
    const out = pr.runPreflightReviewChain(s.job, { ...s.deps, ...r })
    assert.equal(out.ok, true)
    assert.equal(out.noted, true)
    assert.equal(r.calls.repair.length, 0)
    assert.deepEqual(s.verify(), { ok: true, reason: 'premerge review claude-opus-5-5' })
    const raw = s.git(s.repo, 'notes', `--ref=${q.PREMERGE_NOTES_REF}`, 'show', s.head())
    const tree = s.git(s.repo, 'rev-parse', `${s.head()}^{tree}`)
    assert.equal(
      `${raw}\n`,
      q.formatPremergeReviewNote({ tree, base: s.base, reviewer: 'claude-opus-5-5' }),
    )
    // A later commit moves the tree: the old note no longer clears the new head (fail closed).
    s.commit(s.wt, 'scripts/feature.mjs', 'export const x = 9\n')
    assert.equal(s.verify().ok, false)
  })

  test('an R1 finding triggers exactly one self-repair, then the repaired head is noted', t => {
    const s = setup(t)
    const r = runners(s, [{ verdict: 'PASS', findings: [finding('R1', 'P1')] }, PASS])
    const before = s.head()
    const out = pr.runPreflightReviewChain(s.job, { ...s.deps, ...r })
    assert.equal(out.ok, true)
    assert.equal(out.repaired, 1)
    assert.equal(r.calls.repair.length, 1)
    assert.match(r.calls.repair[0], /P1 R1 `scripts\/feature\.mjs:3`/)
    assert.notEqual(out.head, before)
    assert.equal(s.verify(out.head).ok, true)
    assert.equal(s.verify(before).ok, false, 'pre-repair head never got a PASS note')
  })

  test('still dirty after the single repair fails closed with no note', t => {
    const s = setup(t)
    const r = runners(s, [{ verdict: 'BLOCK', findings: [finding('R1', 'P0')] }])
    const out = pr.runPreflightReviewChain(s.job, { ...s.deps, ...r })
    assert.equal(out.ok, false)
    assert.equal(out.detail, pr.PREFLIGHT_REVIEW_FAILED)
    assert.equal(r.calls.repair.length, pr.MAX_SELF_REPAIR)
    assert.equal(r.calls.review, pr.MAX_SELF_REPAIR + 1)
    assert.equal(s.verify().ok, false)
    assert.ok(s.lines.some(l => l.includes('PREFLIGHT_REVIEW_FAILED')))
  })

  test('dirty after max self-repairs: one PREFLIGHT_FINDING line per finding + a ledger record --status reports', t => {
    const s = setup(t)
    const multiline = {
      ...finding('R3', 'P0'),
      proof: `unregistered cap\n  in walk ${'x'.repeat(400)}`,
    }
    const r = runners(s, [{ verdict: 'BLOCK', findings: [finding('R1', 'P1'), multiline] }])
    const out = pr.runPreflightReviewChain(s.job, { ...s.deps, ...r })
    assert.equal(out.detail, pr.PREFLIGHT_REVIEW_FAILED)
    const found = s.lines.filter(l => l.includes('PREFLIGHT_FINDING'))
    assert.equal(found.length, 2 * (pr.MAX_SELF_REPAIR + 1), s.lines.join('\n'))
    const lastRound = pr.MAX_SELF_REPAIR + 1
    assert.ok(
      found.includes(
        `[kovo-dispatch] PREFLIGHT_FINDING job=feat round=${lastRound} sev=P1 rule=R1 file=scripts/feature.mjs:3 R1 seam defect`,
      ),
      found.join('\n'),
    )
    const r3 = found.find(l => l.includes(`round=${lastRound} sev=P0 rule=R3`)) ?? ''
    assert.match(r3, / file=scripts\/feature\.mjs:3 unregistered cap in walk x+$/)
    assert.ok(r3.length < 400 && !r3.includes('\n'))
    const ledger = readFileSync(join(s.state, sf.DISPATCH_REJECTIONS_FILE), 'utf8')
      .trim()
      .split('\n')
    assert.equal(ledger.length, 1)
    const rec = JSON.parse(ledger[0])
    assert.equal(rec.stream, 'feat')
    assert.equal(rec.reason, pr.PREFLIGHT_REVIEW_FAILED)
    assert.equal(rec.branch, s.branch)
    assert.equal(rec.head, s.head())
    assert.equal(rec.verdict, 'BLOCK')
    assert.deepEqual(
      rec.findings.map((f: { severity: string; ruleId: string; file: string; line: number }) =>
        [f.severity, f.ruleId, `${f.file}:${f.line}`].join(' '),
      ),
      ['P1 R1 scripts/feature.mjs:3', 'P0 R3 scripts/feature.mjs:3'],
    )
    assert.equal(rec.findings[1].summary, multiline.proof)
    assert.ok(!Number.isNaN(Date.parse(rec.ts)))
    // The real `merge-queue-daemon --status` process surfaces the record from the same state dir.
    const st = spawnSync(process.execPath, [DAEMON, '--status', '--repo', s.repo, '--json'], {
      encoding: 'utf8',
      env: { ...GIT_ENV, KOVO_GATE_STATE_DIR: s.state, KOVO_STATE_DIR: s.state },
      timeout: 20_000,
    })
    assert.equal(st.status, 0, st.stderr)
    const status = JSON.parse(st.stdout.trim().split('\n').at(-1) ?? '{}')
    assert.deepEqual(
      status.dispatchRejections.map(
        (x: { record: { stream: string; reason: string; findings: unknown[] } }) =>
          `${x.record.stream}:${x.record.reason}:${x.record.findings.length}`,
      ),
      [`feat:${pr.PREFLIGHT_REVIEW_FAILED}:2`],
    )
    const text = sf.silentFailureLines(status)
    assert.match(
      text.join('\n'),
      /SILENT dispatch_rejections\(24h\): 1 — feat:preflight-review-failed@\S+ findings=2/,
    )
  })

  test('preflight rejections go through THE dispatch-rejection writer (0700 dir, shared shape, never throws)', t => {
    const s = setup(t)
    // Worktree re-attach fails without spawning anything: the cheapest fail-closed path.
    const noWorktree = { exists: () => false, spawnSync: () => ({ status: 1 }) }
    const fresh = join(s.state, 'fresh', 'gate')
    const env = { ...s.deps.env, KOVO_GATE_STATE_DIR: fresh }
    const out = pr.runPreflightReviewChain(s.job, { ...s.deps, ...noWorktree, env })
    assert.equal(out.detail, pr.PREFLIGHT_REVIEW_FAILED)
    assert.equal(statSync(fresh).mode & 0o777, 0o700, 'state dir created 0700 like every rejection')
    const file = join(fresh, sf.DISPATCH_REJECTIONS_FILE)
    assert.equal(statSync(file).mode & 0o777, 0o600)
    const rec = JSON.parse(readFileSync(file, 'utf8').trim())
    assert.equal(rec.reason, pr.PREFLIGHT_REVIEW_FAILED)
    assert.equal(rec.detail, 'worktree re-attach failed')
    assert.equal(rec.branch, s.branch)
    assert.deepEqual([rec.pid, rec.argvSummary, rec.streams], [process.pid, '', ['feat']])
    assert.ok(
      s.lines.includes(`[kovo-dispatch] DISPATCH_REJECTED stream=feat reason=${rec.reason}`),
    )
    assert.equal(sf.appendDispatchRejection, undefined, 'no second dispatch-rejections writer')
    // An unwritable ledger is reported on the shared diagnostic line, never thrown to the caller.
    const blocked = join(s.state, 'not-a-dir')
    writeFileSync(blocked, '')
    const blockedEnv = { ...s.deps.env, KOVO_GATE_STATE_DIR: blocked }
    const again = pr.runPreflightReviewChain(s.job, { ...s.deps, ...noWorktree, env: blockedEnv })
    assert.equal(again.ok, false)
    assert.ok(
      s.lines.some(l => l.includes('DISPATCH_REJECTION_LEDGER_WRITE_FAILED')),
      s.lines.join('\n'),
    )
  })

  test('a failing static preflight repairs with the gate tail; advisory R8 P1 never triggers repair', t => {
    const s = setup(t)
    const r = runners(s, [{ verdict: 'PASS', findings: [finding('R8', 'P1')] }], {
      gateOk: [false, true],
    })
    const out = pr.runPreflightReviewChain(s.job, { ...s.deps, ...r })
    assert.equal(out.ok, true)
    assert.equal(r.calls.repair.length, 1)
    assert.match(r.calls.repair[0], /worker-gate\.sh --preflight` failed[\s\S]*TS2322/)
    assert.doesNotMatch(r.calls.repair[0], /R8/)
  })

  test('overridden findings and R7 P1 are not repair triggers; any un-overridden P0 is', () => {
    const over = { ...finding('R2', 'P0'), overridden: true }
    assert.deepEqual(pr.repairFindings({ findings: [over, finding('R7', 'P1')] }), [])
    assert.equal(pr.repairFindings({ findings: [finding('R7', 'P0')] }).length, 1)
  })
})

describe('kovo-dispatch wiring', () => {
  const parse = (...flags: string[]) =>
    kd.parseDispatchArgs(['--stream', 's', '--prompt-file', 'p.md', ...flags], {
      readFile: () => 'x',
      cwd: '/r',
    })

  test('flags: --preflight-review parses; the deleted --enqueue-merge dual path is an unknown flag', () => {
    assert.equal(parse('--preflight-review').preflightReview, true)
    assert.equal(parse('--preflight-review', '--auto-merge').autoMerge, true)
    assert.throws(() => parse('--enqueue-merge'), /--enqueue-merge/)
    assert.doesNotMatch(kd.USAGE, /enqueue-merge/)
    assert.equal(
      parse('--dry-run', '--promote-main', '--target-branch', 'agents/int', '--auto-merge')
        .promoteMain,
      true,
    )
  })

  test('job ctx keeps the R3-05 lane distinct and only implement jobs get the preflight', () => {
    const plan = pr.premergePlan({ preflightReview: true })
    assert.deepEqual(pr.premergeJobCtx({ mode: 'implement', kernelReview: false }, plan), {
      kernelReview: true,
      kernelLane: false,
      preflightReview: true,
      reviewBase: 'main',
    })
    assert.equal(pr.premergeJobCtx({ mode: 'review' }, plan).preflightReview, false)
    assert.equal(pr.premergePlan({}), null)
  })

  test('runPreMergeChain: kernel lane first, a kernel failure short-circuits the preflight', () => {
    const seen: string[] = []
    const H1 = '1'.repeat(40)
    const chains = (kernelOk: boolean) => ({
      kernel: () => (seen.push('kernel'), { ok: kernelOk, detail: 'kernel-review-failed' }),
      preflight: () => (seen.push('preflight'), { ok: true, head: H1 }),
      head: () => H1,
    })
    const job = { kernelLane: true, preflightReview: true }
    assert.deepEqual(pr.runPreMergeChain(job, {}, chains(true)), { kind: 'ok', ok: true, head: H1 })
    assert.deepEqual(seen.splice(0), ['kernel', 'preflight'])
    const failed = pr.runPreMergeChain(job, {}, chains(false))
    assert.deepEqual([failed.kind, failed.detail], ['failed', 'kernel-review-failed'])
    assert.deepEqual(seen.splice(0), ['kernel'])
    assert.equal(
      pr.runPreMergeChain({ kernelLane: false, preflightReview: true }, {}, chains(true)).kind,
      'ok',
    )
    assert.deepEqual(seen, ['preflight'])
    assert.deepEqual(pr.runPreMergeChain({ kernelLane: false }, {}, chains(true)), {
      kind: 'skipped',
      ok: true,
    })
  })

  test('runPreMergeChain: a passing chain always names the one head every lane ran on (never ok without it)', () => {
    const [H0, H1, H2] = ['a', 'b', 'c'].map(c => c.repeat(40))
    /** `tips[i]` = the branch tip after the i-th lane run; `kernelRuns` script the R3-05 lane per run. */
    const run = (tips: string[], kernelRuns: boolean[] = [true, true], laneHead?: string) => {
      const seen: string[] = []
      let i = 0
      let k = 0
      const chains = {
        kernel: () => (
          seen.push('kernel'),
          { ok: kernelRuns[k++], detail: 'kernel-review-failed' }
        ),
        preflight: () => (seen.push('preflight'), { ok: true, head: laneHead ?? tips[1] }),
        head: () => tips[Math.min(i++, tips.length - 1)],
      }
      const out = pr.runPreMergeChain(
        { stream: 's', kernelLane: true, preflightReview: true },
        {},
        chains,
      )
      return { out, seen }
    }
    assert.deepEqual(run([H0, H0]).out, { kind: 'ok', ok: true, head: H0 })
    // Preflight self-repair moved H0 -> H1: the R3-05 lane re-runs on H1, which is then the attested head.
    const moved = run([H0, H1, H1])
    assert.deepEqual(moved.seen, ['kernel', 'preflight', 'kernel'])
    assert.deepEqual([moved.out.kind, moved.out.head], ['ok', H1])
    // ...a rejecting re-review fails closed; a re-review that moves the head again is needs-review.
    assert.equal(run([H0, H1, H1], [true, false]).out.kind, 'failed')
    const again = run([H0, H1, H2])
    assert.deepEqual(
      [again.out.kind, again.out.ok, again.out.head, again.out.reviewedHead],
      ['needs-review', false, H2, H1],
    )
    assert.equal(again.out.detail, pr.PREMERGE_HEAD_UNATTESTED)
    // A lane whose own head is not the branch tip (a foreign commit after the gates) is needs-review.
    assert.equal(run([H0, H1], [true], H0).out.kind, 'needs-review')
    assert.equal(run(['not-a-sha']).out.kind, 'failed')
  })

  test('preMergeSeamResult: only an ok outcome hands job-done a head; unknown kinds throw', () => {
    const H = 'd'.repeat(40)
    assert.deepEqual(pr.preMergeSeamResult({ kind: 'ok', ok: true, head: H, noted: true }), {
      ok: true,
      head: H,
    })
    assert.deepEqual(pr.preMergeSeamResult({ kind: 'skipped', ok: true }), { ok: true })
    const stale = {
      kind: 'needs-review',
      ok: false,
      detail: 'd',
      reason: 'r',
      head: H,
      reviewedHead: H,
    }
    assert.deepEqual(pr.preMergeSeamResult(stale), { ok: false, detail: 'd', reason: 'r' })
    assert.throws(() => pr.preMergeSeamResult({ ok: true, head: null }), /unhandled variant/)
  })

  test('end to end: the job-done hook runs the branch gate + real opus-diff-review CLI and notes the head', async t => {
    const s = setup(t)
    chmodSync(join(s.wt, 'scripts', 'worker-gate.sh'), 0o755)
    const stub = join(s.state, 'reviewer.sh')
    writeFileSync(
      stub,
      `#!/usr/bin/env bash\ncat >/dev/null\necho '{"verdict":"PASS","findings":[]}'\n`,
    )
    chmodSync(stub, 0o755)
    const resultsDir = join(s.state, 'results')
    mkdirSync(resultsDir)
    const ctxJob = { ...s.job, out: null, autoMerge: false, deferMerge: false }
    const job = {
      ...ctxJob,
      ...pr.premergeJobCtx(ctxJob, pr.premergePlan({ preflightReview: true })),
    }
    const ctxFile = join(s.state, 'ctx.json')
    writeFileSync(
      ctxFile,
      JSON.stringify({ repoRoot: s.repo, resultsDir, jobs: { [s.job.stream]: job } }),
    )
    const env = {
      ...s.deps.env,
      JOB_NAME: s.job.stream,
      JOB_EXIT: '0',
      KOVO_POOL_OFF: '1',
      KOVO_STATE_DIR: s.state,
      KOVO_OPUS_REVIEW_CMD: stub,
      KOVO_REVIEW_QUEUE_FILE: join(s.state, 'review-queue.json'),
    }
    const err: string[] = []
    const code = await kd.runJobDoneWithResume(['--ctx', ctxFile], {
      env,
      stderr: { write: (l: string) => err.push(l) },
    })
    assert.equal(code, 0)
    const result = JSON.parse(readFileSync(join(resultsDir, `${s.job.stream}.json`), 'utf8'))
    assert.equal(result.exit, 0, err.join(''))
    assert.ok(
      err.some(l => l.includes('PREFLIGHT_REVIEW_PASS')),
      err.join(''),
    )
    // Landing is --auto-merge's job (the ONE merge train in kovo-dispatch); the review never enqueues itself.
    assert.deepEqual(q.readQueue(q.queuePath(env)).entries, [])
    assert.equal(s.verify().ok, true)
  })
})
