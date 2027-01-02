/**
 * `--dag` early start on real git repos: a dependent starts once its upstream passed its pre-enqueue check, is enqueued
 * only after every upstream landed, and its enqueued branch is one ordinary change cut from main.
 * Fixture: helpers/dag-early-start-fixture.ts.
 */
import assert from 'node:assert/strict'
import { appendFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  earlyStartPlan,
  earlyStartRule,
  type EarlyStartNode,
} from '../scripts/lib/kovo-dispatch-dag-early-rule.mts'
import { replayOwnChange } from '../scripts/lib/kovo-dispatch-dag-early-replay.mts'
import { createEarlyStarts } from '../scripts/lib/kovo-dispatch-dag-early-start.mts'
import { runDag } from '../scripts/lib/kovo-dispatch-dag-run.mts'
import { branchKernelScope } from '../scripts/lib/kovo-dispatch-kernel-guard.mjs'
import { resolveMergeTrainQueueDir } from '../scripts/lib/kovo-state-dir.mts'
import { recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'
import {
  DOWN,
  fixture,
  gitPort,
  row,
  run,
  UP,
  whenLine,
  writes,
  type Rec,
} from './helpers/dag-early-start-fixture.ts'

describe('early start', { concurrency: true }, () => {
  it('starts on the checked head and enqueues only its own change after the landing', async () => {
    const f = fixture()
    const started = whenLine(/DAG_EARLY_START id=down/)
    const r = await run(f, {
      jobs: [UP, DOWN],
      work: {
        up: writes({ 'docs/up.md': 'up\n' }, 'up'),
        down: (wt, fx) => {
          assert.equal(
            existsSync(join(wt, 'docs/up.md')),
            true,
            'the worker sees the upstream code',
          )
          fx.put(wt, { 'docs/down.md': 'down\n' }, 'down')
          fx.put(wt, { 'docs/down2.md': 'down\n' }, 'down 2\n\nReviewed-by: x')
        },
      },
      landing: { up: { when: started.seen } },
      onLine: started.onLine,
    })
    assert.equal(r.code, 0, r.log)
    assert.ok(r.events.indexOf('landed:up') < r.events.indexOf('enqueue:down'), r.events.join())
    const down = r.enqueued.down!
    assert.deepEqual(down.files, ['docs/down.md', 'docs/down2.md'])
    assert.equal(down.commits.length, 1, down.commits.join())
    assert.equal(down.parent, down.main, 'cut from the main that holds the landed upstream')
    assert.match(
      f.git(f.repo, 'log', '-1', '--format=%(trailers)', 'agents/down'),
      /Reviewed-by: x/,
    )
    const sha = f.git(f.repo, 'rev-parse', 'agents/up')
    assert.match(r.log, new RegExp(`DAG_EARLY_START id=down upstreams=up@${sha} base=[0-9a-f]{40}`))
    assert.match(r.log, /DAG_EARLY_ENQUEUED id=down minutes_saved=\d+\.\d upstream_changed=none/)
  })

  it('an upstream repaired after the start: its old content never reads as the dependent diff', async () => {
    const f = fixture()
    const started = whenLine(/DAG_EARLY_START id=down/)
    const r = await run(f, {
      jobs: [UP, DOWN],
      work: {
        up: writes({ 'docs/up.md': 'draft\n', 'docs/dropped.md': 'x\n' }, 'up'),
        down: writes({ 'docs/down.md': 'down\n' }, 'down'),
      },
      landing: {
        up: {
          when: started.seen,
          before: (fx, branch) => {
            // a repair rewrote the branch: one file changed, one dropped
            const wt = join(fx.root, 'wt/up')
            fx.git(wt, 'reset', '-q', '--hard', 'main')
            fx.put(wt, { 'docs/up.md': 'final\n' }, `repaired ${branch}`)
          },
        },
      },
      onLine: started.onLine,
    })
    assert.equal(r.code, 0, r.log)
    assert.deepEqual(r.enqueued.down!.files, ['docs/down.md'])
    assert.equal(f.git(f.repo, 'show', 'main:docs/up.md'), 'final')
    assert.throws(() => f.git(f.repo, 'cat-file', '-e', 'main:docs/dropped.md'))
    assert.match(r.log, /DAG_EARLY_ENQUEUED id=down .*upstream_changed=up/)
  })

  it('a conflict with the landed upstream goes through auto-repair, then lands only its own change', async () => {
    const f = fixture()
    const started = whenLine(/DAG_EARLY_START id=down/)
    const r = await run(f, {
      jobs: [UP, DOWN],
      work: {
        up: writes({ 'docs/up.md': 'draft\n' }, 'up'),
        down: [
          writes({ 'docs/up.md': 'draft edited\n', 'docs/down.md': 'down\n' }, 'down'),
          (wt, fx) => {
            assert.throws(() => fx.git(wt, 'merge', '-q', 'main'))
            fx.put(wt, { 'docs/up.md': 'final edited\n' }, 'resolve')
          },
        ],
      },
      landing: {
        up: {
          when: started.seen,
          before: fx => {
            const wt = join(fx.root, 'wt/up')
            fx.git(wt, 'reset', '-q', '--hard', 'main')
            fx.put(wt, { 'docs/up.md': 'final\n' }, 'repaired')
          },
        },
      },
      onLine: started.onLine,
    })
    assert.equal(r.code, 0, r.log)
    assert.match(r.log, /DAG_EARLY_REPLAY_BLOCKED id=down conflict: docs\/up\.md/)
    assert.match(r.log, /AUTO_REPAIR job=down attempt=1\/\d+ reason=conflict/)
    assert.equal(r.events.filter(e => e === 'enqueue:down').length, 1, 'never enqueued unresolved')
    assert.deepEqual(r.enqueued.down!.files, ['docs/down.md', 'docs/up.md'])
    assert.equal(r.enqueued.down!.parent, r.enqueued.down!.main)
    assert.equal(f.git(f.repo, 'show', 'main:docs/up.md'), 'final edited')
  })

  it('an upstream that fails for good: skipped, branch kept, nothing enqueued', async () => {
    const f = fixture()
    const started = whenLine(/DAG_EARLY_START id=down/)
    const fail = { exit: 1, status: 'DROPPED', line: 'merge-train: DROPPED agents/up' }
    const r = await run(f, {
      jobs: [UP, DOWN],
      work: {
        up: writes({ 'docs/up.md': 'up\n' }, 'up'),
        down: writes({ 'docs/down.md': 'down\n' }, 'down'),
      },
      landing: { up: { when: started.seen, fail } },
      onLine: started.onLine,
    })
    assert.notEqual(r.code, 0)
    assert.match(row(r, 'down'), /skipped-upstream-failed .*upstream up/)
    assert.equal(r.enqueued.down, undefined)
    assert.equal(f.git(f.repo, 'log', '-1', '--format=%s', 'agents/down'), 'down')
  })

  it('two upstreams, one landed: starts on main plus the checked one', async () => {
    const f = fixture()
    const started = whenLine(/DAG_EARLY_START id=down/)
    const firstDone = whenLine(/DAG_DONE id=first exit=0/)
    const r = await run(f, {
      jobs: [{ stream: 'first' }, UP, { stream: 'down', dependsOn: ['first', 'up'] }],
      work: {
        first: writes({ 'docs/first.md': 'first\n' }, 'first'),
        up: async (wt, fx) => {
          await firstDone.seen // so exactly one upstream landed when `up` passes its check
          fx.put(wt, { 'docs/up.md': 'up\n' }, 'up')
        },
        down: (wt, fx) => {
          assert.equal(existsSync(join(wt, 'docs/first.md')), true)
          assert.equal(existsSync(join(wt, 'docs/up.md')), true)
          fx.put(wt, { 'docs/down.md': 'down\n' }, 'down')
        },
      },
      landing: { up: { when: started.seen } },
      onLine: l => (started.onLine(l), firstDone.onLine(l)),
    })
    assert.equal(r.code, 0, r.log)
    assert.match(r.log, /DAG_EARLY_START id=down upstreams=up@[0-9a-f]{40} /)
    assert.deepEqual(r.enqueued.down!.files, ['docs/down.md'])
    assert.ok(r.events.indexOf('landed:up') < r.events.indexOf('enqueue:down'))
    assert.ok(r.events.indexOf('landed:first') < r.events.indexOf('enqueue:down'))
  })

  it('one unlanded generation: a job that started early releases nobody early', async () => {
    const f = fixture()
    const started = whenLine(/DAG_EARLY_START id=down/)
    const r = await run(f, {
      jobs: [UP, DOWN, { stream: 'last', dependsOn: ['down'] }],
      work: {
        up: writes({ 'docs/up.md': 'up\n' }, 'up'),
        down: writes({ 'docs/down.md': 'down\n' }, 'down'),
        last: writes({ 'docs/last.md': 'last\n' }, 'last'),
      },
      landing: { up: { when: started.seen } },
      onLine: started.onLine,
    })
    assert.equal(r.code, 0, r.log)
    assert.doesNotMatch(r.log, /DAG_EARLY_START id=last/)
    assert.ok(r.events.indexOf('landed:down') < r.events.indexOf('work:last'), r.events.join())
  })

  it('only a ledgered PASS of a non-kernel diff releases dependents, and a bounce withdraws it', async () => {
    const f = fixture()
    const sha = 'a'.repeat(40)
    const result = (skipped?: string) => ({
      ok: true as const,
      tsc: 'ok',
      elapsedMs: 1,
      selected: 0,
      deferredBuild: 0,
      selection: 'fixture',
      ...(skipped ? { skipped } : {}),
    })
    const published = async (
      branch: string,
      checked: ReturnType<typeof result> | null,
      touchesKernel: boolean,
      exit: number,
    ) => {
      if (checked)
        recordPreEnqueueVerdict(resolveMergeTrainQueueDir(f.env), {
          branch,
          sha,
          result: checked,
          askedAt: new Date().toISOString(),
        })
      const tips: Array<string | null> = []
      const starts = createEarlyStarts({
        repoRoot: f.repo,
        git: gitPort(f),
        say: () => {},
        kernelScope: () => ({ touchesKernel }),
        env: f.env,
        now: Date.now,
      })
      const opened = await starts.open('up', 'up', {
        unlanded: [],
        upstreams: Promise.resolve({ kind: 'landed' }),
        setChecked: tip => void tips.push(tip?.sha ?? null),
      })
      assert.ok(opened.kind === 'run')
      await opened.nodeStart.land({ branch, sha }, { baseSha: f.base }, async () => ({ exit }))
      return tips
    }
    assert.deepEqual(await published('agents/pass', result(), false, 0), [sha])
    assert.deepEqual(await published('agents/bounce', result(), false, 1), [sha, null])
    assert.deepEqual(await published('agents/kernel', result(), true, 0), [])
    const deferred = result('infra-inconclusive:timeout no verdict')
    assert.deepEqual(await published('agents/deferred', deferred, false, 0), [])
    assert.deepEqual(await published('agents/unchecked', null, false, 0), [])
  })

  it('run-wide kernel switches, no kernel file in either change: starts early', async () => {
    const f = fixture()
    const r = await run(f, {
      jobs: [
        { ...UP, lease: ['docs/up.md'] },
        { ...DOWN, lease: ['docs/down.md'] },
      ],
      work: {
        up: writes({ 'docs/up.md': 'up\n' }, 'up'),
        down: writes({ 'docs/down.md': 'down\n' }, 'down'),
      },
      argv: ['--kernel-review', '--allow-kernel'],
    })
    assert.equal(r.code, 0, r.log)
    // No gate on the landing: a job that waits for it fails here instead of hanging.
    assert.match(r.log, /DAG_EARLY_START id=down upstreams=up@/)
    assert.ok(r.events.indexOf('landed:up') < r.events.indexOf('enqueue:down'), r.events.join())
    assert.deepEqual(r.enqueued.down!.files, ['docs/down.md'])
    // The guards and the kernel review of the early job judge its replayed change, after the landing.
    const lineOf = (hit: RegExp) => r.lines.findIndex(l => hit.test(l))
    const review = lineOf(/KERNEL_REVIEW_SKIP .*down/)
    assert.ok(review > lineOf(/DAG_DONE id=up exit=0/), r.log)
  })

  /** `agents/up` with one changed file and a passed check; once per file, as no start below changes the repository. */
  const checkedUp = (upFile: string) => {
    const f = fixture()
    const wt = join(f.root, 'wt/up')
    f.git(f.repo, 'worktree', 'add', '-q', '-b', 'agents/up', wt, f.base)
    const sha = f.put(wt, { [upFile]: 'changed\n' }, 'up')
    recordPreEnqueueVerdict(resolveMergeTrainQueueDir(f.env), {
      branch: 'agents/up',
      sha,
      result: {
        ok: true,
        tsc: 'ok',
        elapsedMs: 1,
        selected: 0,
        deferredBuild: 0,
        selection: 'fixture',
      },
      askedAt: new Date().toISOString(),
    })
    return { f, sha }
  }
  const ups = new Map<string, ReturnType<typeof checkedUp>>()
  /** The real rule, scheduler and diff reader: did `down` start before `up` landed? */
  const startsAhead = async (o: {
    upFile: string
    down: Rec
    job?: Rec
    unreadableDiff?: boolean
  }) => {
    const { f, sha } = ups.get(o.upFile) ?? checkedUp(o.upFile)
    ups.set(o.upFile, { f, sha })
    const starts = createEarlyStarts({
      repoRoot: f.repo,
      git: gitPort(f),
      say: () => {},
      kernelScope: branchKernelScope,
      env: f.env,
      now: Date.now,
    })
    const job = { mode: 'implement', ...o.job }
    const nodes: EarlyStartNode[] = [
      { id: 'up', kind: 'job', dependsOn: [], job },
      { id: 'down', kind: 'job', dependsOn: ['up'], job, ...o.down },
    ]
    let ahead = false
    const results = await runDag(nodes, {
      runNode: async (n, start) => {
        if (n.id === 'down') {
          ahead = start.unlanded.length > 0
          return { exit: 0 }
        }
        const opened = await starts.open('up', 'up', start)
        assert.ok(opened.kind === 'run')
        const baseSha = o.unreadableDiff ? 'f'.repeat(40) : f.base
        const row = { branch: 'agents/up', sha }
        return opened.nodeStart.land(row, { baseSha }, async () => ({ exit: 0 }))
      },
      earlyStart: earlyStartRule(
        { autoMerge: true, allowKernel: true, kernelReview: true },
        f.repo,
      ),
    })
    assert.equal(results.get('down')?.status, 'ok')
    return ahead
  }
  const docs = { lease: ['docs/**'] }
  const KERNEL_FILE = 'src/kernel.md' // the one file of the fixture's manifest

  it('the diff of the first job decides: a kernel file or an unreadable diff makes the second wait', async () => {
    assert.equal(await startsAhead({ upFile: 'docs/up.md', down: docs }), true)
    assert.equal(await startsAhead({ upFile: KERNEL_FILE, down: docs }), false)
    assert.equal(
      await startsAhead({ upFile: 'docs/up.md', down: docs, unreadableDiff: true }),
      false,
    )
  })

  it('a second job that may change the kernel waits: a kernel lease, or a switch and no lease', async () => {
    for (const lease of [[KERNEL_FILE], ['docs/**', 'src/*.md'], ['src/']])
      assert.equal(
        await startsAhead({ upFile: 'docs/up.md', down: { lease } }),
        false,
        lease.join(),
      )
    assert.equal(await startsAhead({ upFile: 'docs/up.md', down: {} }), false)
    const off = { allowKernel: false, kernelReview: false } // a job's own value wins over the run's
    assert.equal(await startsAhead({ upFile: 'docs/up.md', down: {}, job: off }), true)
  })

  it('a landed retry of the failed upstream restarts the skipped early job', async () => {
    let retried = false
    let failUp = () => {}
    const upFails = new Promise<void>(r => (failUp = r))
    const downRuns: number[] = []
    const lines: string[] = []
    const results = await runDag(
      [
        { id: 'up', kind: 'job', dependsOn: [] },
        { id: 'down', kind: 'job', dependsOn: ['up'] },
        { id: 'slow', kind: 'job', dependsOn: [] },
      ],
      {
        say: l => {
          lines.push(l)
          if (/DAG_SKIP id=down .*started_early=1/.test(l)) retried = true
        },
        runNode: async (n, start) => {
          if (n.id === 'up') {
            start.setChecked({ branch: 'agents/up', sha: 'a'.repeat(40) })
            await upFails
            return { exit: 1, detail: 'merge-failed' }
          }
          if (n.id === 'slow') {
            while (downRuns.length < 2) await new Promise(r => setTimeout(r, 5))
            return { exit: 0 }
          }
          downRuns.push(start.unlanded.length)
          failUp()
          const o = await start.upstreams
          return { exit: o.kind === 'landed' ? 0 : 1 }
        },
        retryLanded: () => (retried ? 'agents/up-r2' : null),
        retryPollMs: 5,
        earlyStart: { mayStart: () => true, mayRelease: () => true },
      },
    )
    assert.deepEqual(downRuns, [1, 0], lines.join('\n'))
    assert.equal(results.get('down')?.status, 'ok')
  })

  it('a dependent whose branch already exists waits for the landing', async () => {
    const f = fixture()
    f.git(f.repo, 'branch', 'agents/down')
    const waits = whenLine(/DAG_EARLY_START_WAITS id=down reason="branch-exists"/)
    const r = await run(f, {
      jobs: [UP, DOWN],
      work: {
        up: writes({ 'docs/up.md': 'up\n' }, 'up'),
        down: writes({ 'docs/down.md': 'down\n' }, 'down'),
      },
      landing: { up: { when: waits.seen } },
      onLine: waits.onLine,
    })
    assert.equal(r.code, 0, r.log)
    assert.ok(r.events.indexOf('landed:up') < r.events.indexOf('work:down'))
  })
})

describe('excluded edges keep the landed-only rule', () => {
  const job = (over: Rec = {}): EarlyStartNode => {
    const { mode = 'implement', allowKernel, kernelReview, ...node } = over
    const j = {
      mode,
      ...(allowKernel ? { allowKernel } : {}),
      ...(kernelReview ? { kernelReview } : {}),
    }
    return { id: 'x', kind: 'job', dependsOn: [], job: j, ...node }
  }
  const RUN = { autoMerge: true }
  const down = (over: Rec = {}) => job({ id: 'down', dependsOn: ['up'], ...over })
  const { repo } = fixture()
  const starts = (up: EarlyStartNode, d: EarlyStartNode, runOpts: Rec = RUN, root = repo) =>
    earlyStartPlan([up, d], runOpts, root).find(r => r.id === 'down')!.aheadOf.length > 0
  const cases: Array<[string, Rec]> = [
    ['targetBranch', { targetBranch: 'agents/int' }],
    ['hold', { autoMerge: false }],
    ['exclusive', { exclusive: true }],
    ['leaseWait', { leaseWait: ['other'] }],
    ['research', { mode: 'research' }],
  ]
  it('plain jobs start early', () => assert.equal(starts(job({ id: 'up' }), down()), true))
  for (const [name, over] of cases)
    it(`${name}, on either side`, () => {
      assert.equal(starts(job({ id: 'up', ...over }), down()), false)
      assert.equal(starts(job({ id: 'up' }), down(over)), false)
    })
  for (const over of [{ allowKernel: true }, { kernelReview: true }])
    it(`${Object.keys(over)[0]}: only a second job that may change the kernel waits`, () => {
      const docs = { ...over, lease: ['docs/**'] }
      assert.equal(
        starts(job({ id: 'up', ...over }), down()),
        true,
        'the diff of the first decides',
      )
      assert.equal(starts(job({ id: 'up' }), down(over)), false, 'no lease')
      assert.equal(starts(job({ id: 'up' }), down({ ...over, lease: ['src/**'] })), false)
      assert.equal(starts(job({ id: 'up' }), down(docs)), true)
      assert.equal(
        starts(job({ id: 'up' }), down(docs), RUN, join(repo, 'none')),
        false,
        'manifest',
      )
    })
  it('cmd nodes, on either side', () => {
    const cmd = (id: string, dependsOn: string[]) => ({ id, kind: 'cmd', dependsOn })
    assert.equal(starts(cmd('up', []), down()), false)
    assert.equal(starts(job({ id: 'up' }), cmd('down', ['up'])), false)
  })
  it('the per-job opt-out binds the dependent only', () => {
    assert.equal(starts(job({ id: 'up' }), down({ earlyStart: false })), false)
    assert.equal(starts(job({ id: 'up', earlyStart: false }), down()), true)
  })
  it('run-wide kernel, target and unchecked runs', () => {
    for (const over of [
      { kernelReview: true },
      { targetBranch: 'agents/int' },
      { noPreEnqueueCheck: true },
    ])
      assert.equal(starts(job({ id: 'up' }), down(), { ...RUN, ...over }), false)
  })

  it('the dispatcher honours an opt-out: the job waits for the landed SHA', async () => {
    const f = fixture()
    const r = await run(f, {
      jobs: [UP, { ...DOWN, earlyStart: false }],
      work: {
        up: writes({ 'docs/up.md': 'up\n' }, 'up'),
        down: writes({ 'docs/down.md': 'down\n' }, 'down'),
      },
    })
    assert.equal(r.code, 0, r.log)
    assert.doesNotMatch(r.log, /DAG_EARLY_START/)
    assert.ok(r.events.indexOf('landed:up') < r.events.indexOf('work:down'))
  })

  it('--dry-run names the jobs that could start early', async () => {
    const f = fixture()
    const jobs = [
      UP,
      DOWN,
      { stream: 'last', dependsOn: ['down'] },
      { ...DOWN, stream: 'kept', hold: true },
    ]
    const r = await run(f, { jobs, work: {}, argv: ['--dry-run'] })
    assert.equal(r.code, 0, r.log)
    assert.match(r.summary, /down: could start once up passed the pre-enqueue check/)
    assert.match(r.summary, /last: waits for landing \(upstream down: may start early itself\)/)
    assert.match(r.summary, /kept: waits for landing \(hold\)/)
  })

  it('--dry-run with kernel switches: the change of the first job decides', async t => {
    const f = fixture()
    // A literal file in a lease makes the dispatcher read every test of the repository it stands in.
    const cwd = process.cwd()
    t.after(() => process.chdir(cwd))
    process.chdir(f.repo)
    const lease = ['docs/**']
    const jobs = [
      { ...UP, lease },
      { ...DOWN, lease },
      { stream: 'last', dependsOn: ['down'], lease },
      { ...DOWN, stream: 'kernel', lease: ['src/kernel.md'] },
    ]
    const r = await run(f, { jobs, work: {}, argv: ['--dry-run', '--kernel-review'] })
    assert.equal(r.code, 0, r.log)
    assert.match(
      r.summary,
      /down: could start once up passed the pre-enqueue check, unless the change of up touches the kernel/,
    )
    assert.match(r.summary, /last: waits for landing \(upstream down: may start early itself\)/)
    assert.match(r.summary, /kernel: waits for landing \(kernel file in the lease\)/)
  })
})

describe('replayOwnChange', () => {
  it('a conflict or a dirty worktree leaves the branch untouched', () => {
    const f = fixture()
    const git = gitPort(f)
    const wt = join(f.root, 'wt/s')
    f.git(f.repo, 'worktree', 'add', '-q', '-b', 'agents/s', wt, f.base)
    const tip = f.put(wt, { 'docs/shared.md': 'one\nmine\nthree\n' }, 'mine')
    const main = f.put(f.repo, { 'docs/shared.md': 'one\ntheirs\nthree\n' }, 'theirs')
    const at = {
      repoRoot: f.repo,
      branch: 'agents/s',
      worktree: wt,
      startBase: f.base,
      landedMain: main,
      ownBase: null,
      env: f.env,
    }
    assert.deepEqual(replayOwnChange(git, at), {
      kind: 'conflict',
      base: main,
      files: ['docs/shared.md'],
      unresolved: null,
    })
    f.put(f.repo, { 'docs/shared.md': 'one\ntwo\nthree\nfour\n' }, 'moved on')
    appendFileSync(join(wt, 'docs/shared.md'), 'uncommitted\n')
    assert.equal(replayOwnChange(git, at).kind, 'fault')
    assert.equal(f.git(f.repo, 'rev-parse', 'agents/s'), tip)
  })
})
