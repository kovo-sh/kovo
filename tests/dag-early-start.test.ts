/**
 * `--dag` early start on real git repos: a dependent starts once its upstream passed its pre-enqueue check, is enqueued
 * only after every upstream landed, and its enqueued branch is one ordinary change cut from main.
 *
 * Each case runs the real dispatcher (`runKovoDispatch`), the real `job-done` hook child and the real pre-enqueue check.
 * Only the LLM worker (a scripted commit in a worktree of the planned base) and the merge train (a scripted
 * `git merge --no-ff`) are replaced. The fixture's gate plan names the docs lane, so a check costs git only.
 */
import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { promisify } from 'node:util'
import {
  earlyStartPlan,
  type EarlyStartNode,
} from '../scripts/lib/kovo-dispatch-dag-early-rule.mts'
import { replayOwnChange, type Git } from '../scripts/lib/kovo-dispatch-dag-early-replay.mts'
import { createEarlyStarts } from '../scripts/lib/kovo-dispatch-dag-early-start.mts'
import { runDag } from '../scripts/lib/kovo-dispatch-dag-run.mts'
import { resolveMergeTrainQueueDir } from '../scripts/lib/kovo-state-dir.mts'
import { recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'
import { jobDoneEnv } from '../scripts/run-batch-report.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

type Rec = Record<string, any>
const { runKovoDispatch } = (await import(
  new URL('../scripts/kovo-dispatch.mjs', import.meta.url).href
)) as { runKovoDispatch: (argv: string[], deps: Rec) => Promise<number> }

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

const GATE = `#!/usr/bin/env bash
echo '{"mode":"docs-only","reason":"fixture","fastTestMode":"none","runStrictScope":false}'
`

function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dag-early-')))
  roots.push(root)
  const env = hermeticHostEnv(join(root, 'host'), {
    KOVO_POOL_OFF: '1',
    KOVO_WORKTREES_DIR: join(root, 'wt'),
  })
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env, stdio: 'pipe' }).trim()
  const put = (cwd: string, files: Record<string, string | null>, msg: string) => {
    for (const [rel, body] of Object.entries(files)) {
      const path = join(cwd, rel)
      mkdirSync(dirname(path), { recursive: true })
      if (body === null) rmSync(path)
      else writeFileSync(path, body)
    }
    git(cwd, 'add', '-A')
    git(cwd, 'commit', '-q', '-m', msg)
    return git(cwd, 'rev-parse', 'HEAD')
  }
  git(repo, 'init', '-q', '-b', 'main')
  const base = put(
    repo,
    {
      'docs/shared.md': 'one\ntwo\nthree\n',
      'scripts/kovo-dispatch.mjs': '// fixture\n',
      'scripts/worker-gate.sh': GATE,
      'scripts/kernel-manifest.json': '{"files":["src/kernel.md"]}\n',
    },
    'init',
  )
  return { root, env, repo, base, git, put }
}
type Fixture = ReturnType<typeof fixture>

/** The fixture's git as the dispatcher's `{ code, stdout, stderr }` port. */
const gitPort =
  (f: Fixture): Git =>
  (cwd, args) => {
    try {
      return { code: 0, stdout: f.git(cwd, ...args), stderr: '' }
    } catch (err) {
      const e = err as { status: number; stdout: string; stderr: string }
      return { code: e.status, stdout: e.stdout.trim(), stderr: e.stderr.trim() }
    }
  }

/** One scripted worker commit (or a function of the worktree). */
type Work = (wt: string, f: Fixture) => void | Promise<unknown>
interface Landing {
  /** Resolves when the train may land this ticket. */
  readonly when?: Promise<unknown>
  /** Runs right before the merge (a repair of the branch, another landing, ...). */
  readonly before?: (f: Fixture, branch: string) => void
  /** The train's refusal instead of a landing. */
  readonly fail?: Rec
}
interface Scenario {
  readonly jobs: Rec[]
  readonly work: Record<string, Work | Work[]>
  readonly landing?: Record<string, Landing>
  readonly argv?: string[]
  readonly onLine?: (line: string) => void
}

const writes =
  (files: Record<string, string | null>, msg: string): Work =>
  (wt, f) =>
    void f.put(wt, files, msg)

async function run(f: Fixture, s: Scenario) {
  const brief = join(f.root, 'brief.md')
  writeFileSync(brief, 'Write the fixture note under docs/.\n')
  const manifest = join(f.root, 'jobs.json')
  const jobs = s.jobs.map(j => (j.cmd ? j : { promptFile: brief, model: 'opus', ...j }))
  writeFileSync(manifest, JSON.stringify({ allowDeepDagReason: 'early-start fixture', jobs }))
  const lines: string[] = []
  const events: string[] = []
  const enqueued: Record<
    string,
    { files: string[]; commits: string[]; parent: string; main: string }
  > = {}
  const bases: Record<string, string[]> = {}
  const passes: Record<string, number> = {}
  const stderr = {
    write: (c: string) => {
      for (const l of String(c).split('\n').filter(Boolean)) {
        lines.push(l)
        s.onLine?.(l)
      }
      return true
    },
  }
  const runBatch = async (opts: Rec) => {
    const out = []
    for (const job of opts.jobs as Rec[]) {
      const stream = job.name as string
      const branch = `agents/${stream}`
      const planned = /--base'? '?([0-9a-f]{40})/.exec(job.cmd)![1]!
      ;(bases[stream] ??= []).push(planned)
      events.push(`work:${stream}`)
      const wt = join(f.root, 'wt', stream)
      if (!existsSync(wt)) {
        const exists = f.git(f.repo, 'branch', '--list', branch) !== ''
        f.git(
          f.repo,
          'worktree',
          'add',
          '-q',
          ...(exists ? [wt, branch] : ['-b', branch, wt, planned]),
        )
      }
      const pass = (passes[stream] = (passes[stream] ?? 0) + 1)
      const work = s.work[stream]!
      const step = Array.isArray(work) ? work[pass - 1] : work
      assert.ok(step, `unexpected worker pass ${pass} of ${stream}\n${lines.join('\n')}`)
      await step(wt, f)
      const logPath = join(f.root, `${stream}-${pass}.log`)
      writeFileSync(logPath, `[kovo-dispatch] DONE status=clean exit=0 stream=${stream}\n`)
      const at = Date.now()
      const done = {
        name: stream,
        exit: 0,
        node: 'local',
        logPath,
        startedAt: at,
        endedAt: at,
        tail: '',
      }
      if (opts.onJobDone) {
        const hook = promisify(execFile)
        const r = await hook('sh', ['-c', opts.onJobDone], {
          cwd: f.repo,
          env: jobDoneEnv(done, f.env),
        })
        stderr.write(r.stderr)
      }
      out.push(done)
    }
    return { exitCode: 0, jobs: out }
  }
  const land = async (branch: string) => {
    const stream = branch.slice('agents/'.length)
    const main = f.git(f.repo, 'rev-parse', 'main')
    enqueued[stream] = {
      files: f.git(f.repo, 'diff', '--name-only', `main...${branch}`).split('\n').filter(Boolean),
      commits: f.git(f.repo, 'log', '--format=%s', `main..${branch}`).split('\n').filter(Boolean),
      parent: f.git(f.repo, 'rev-parse', `${branch}^`),
      main,
    }
    events.push(`enqueue:${stream}`)
    const l = s.landing?.[stream] ?? {}
    await l.when
    l.before?.(f, branch)
    if (l.fail) return l.fail
    f.git(f.repo, 'merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    events.push(`landed:${stream}`)
    return { exit: 0, status: 'MERGED', line: `merge-train: MERGED ${branch}` }
  }
  const mergeTrain = { enqueue: land, remerge: land, flakeRetry: land }
  let summary = ''
  const code = await runKovoDispatch(
    ['--dag', manifest, '--pool', 'local', '--append-window-sec', '0', ...(s.argv ?? [])],
    {
      env: f.env,
      cwd: f.repo,
      stdout: { write: (c: string) => ((summary += c), true) },
      stderr,
      runBatch,
      mergeTrain,
      signalTarget: {},
    },
  )
  const log = `${lines.join('\n')}\n${summary}`
  return { code, log, lines, events, enqueued, bases, summary }
}

/** A promise resolved the first time `hit` matches a dispatcher log line. */
function whenLine(hit: RegExp) {
  let release = () => {}
  const seen = new Promise<void>(r => (release = r))
  return { seen, onLine: (l: string) => void (hit.test(l) && release()) }
}

const UP = { stream: 'up' }
const DOWN = { stream: 'down', dependsOn: ['up'] }
const row = (r: { summary: string }, id: string) =>
  r.summary.split('\n').findLast(l => l.startsWith(`${id} | `)) ?? ''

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
        recordPreEnqueueVerdict(resolveMergeTrainQueueDir(f.env), { branch, sha, result: checked })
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
  const starts = (up: EarlyStartNode, d: EarlyStartNode, runOpts: Rec = RUN) =>
    earlyStartPlan([up, d], runOpts).find(r => r.id === 'down')!.aheadOf.length > 0
  const cases: Array<[string, Rec]> = [
    ['allowKernel', { allowKernel: true }],
    ['kernelReview', { kernelReview: true }],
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
    }
    assert.deepEqual(replayOwnChange(git, at), {
      kind: 'conflict',
      base: main,
      files: ['docs/shared.md'],
    })
    f.put(f.repo, { 'docs/shared.md': 'one\ntwo\nthree\nfour\n' }, 'moved on')
    appendFileSync(join(wt, 'docs/shared.md'), 'uncommitted\n')
    assert.equal(replayOwnChange(git, at).kind, 'fault')
    assert.equal(f.git(f.repo, 'rev-parse', 'agents/s'), tip)
  })
})
