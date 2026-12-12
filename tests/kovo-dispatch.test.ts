/**
 * kovo-dispatch.mjs: one declarative cluster dispatcher (single job + --dag) composing run-batch
 * (pool-scheduler placement for EVERY job), pool-scheduler remote-exec (git bundle transport), and
 * dispatch-worker (pinned-model watchdog). Hermetic: temp git repos, a fake `claude`, no SSH.
 */
import { describe, it, after, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const DISPATCH_WORKER = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const RUN_BATCH = join(REPO_ROOT, 'scripts', 'run-batch.mjs')
const BATCH_NOTICE = '[kovo-dispatch] notice: --batch is deprecated; use --dag (same engine, immediate merge)'

type Fn = (...args: any[]) => any
const mod = (await import(pathToFileURL(SCRIPT).href)) as Record<string, any> & {
  parseDispatchArgs: Fn
  buildJobPlan: Fn
  rewriteClaudeModelArgs: Fn
  extractFinalResult: Fn
  parseJobLog: Fn
  resolveJobExit: Fn
  finalExitCode: Fn
  withMergeLock: Fn
  runJobDone: Fn
  runKovoDispatch: Fn
  runWorkerExec: Fn
  buildRunBatchOptions: Fn
}
const mergeResults = (await import(new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href)) as Record<string, Fn>
const dw = (await import(pathToFileURL(DISPATCH_WORKER).href)) as Record<string, any>
const rb = (await import(pathToFileURL(RUN_BATCH).href)) as { runBatch: Fn }
const { createDagMergeTrain } = (await import(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href)) as {
  createDagMergeTrain: Fn
}
/** Test-scale re-probe / re-sweep pauses (product defaults: 5s pool re-probe, 2s merge-lock re-sweep). */
const TEST_POLL_MS = 50

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
function tmp(prefix = 'kovo-dispatch-test-'): string {
  // realpath: git/kovo-dispatch resolve symlinks (e.g. a symlinked TMPDIR), so expectations must too.
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  tmpRoots.push(d)
  return d
}

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { encoding: 'utf8' }).trim()

/** Temp repo `<root>/repo` (+ `<root>/worktrees`); `selfCommitted` puts scripts/kovo-dispatch.mjs in HEAD. */
function makeRepo({ selfCommitted = true, linkScripts = false, workerGate = '' } = {}) {
  const root = tmp()
  const repo = join(root, 'repo')
  mkdirSync(repo)
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  if (workerGate) {
    mkdirSync(join(repo, 'scripts'))
    symlinkSync(SCRIPT, join(repo, 'scripts/kovo-dispatch.mjs'))
    symlinkSync(join(REPO_ROOT, 'scripts/wt-new.sh'), join(repo, 'scripts/wt-new.sh'))
    writeFileSync(join(repo, 'scripts/kernel-manifest.json'), JSON.stringify({ version: 1, files: ['src/server/kernel/oracle.ts'] }))
    writeFileSync(join(repo, 'scripts/worker-gate.sh'), workerGate)
  } else if (linkScripts) symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
  else if (selfCommitted) {
    mkdirSync(join(repo, 'scripts'))
    writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  }
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Map the module graph and report the seams.\n')
  return { root, repo, head: git(repo, 'rev-parse', 'HEAD'), brief: join(root, 'brief.md') }
}

/** Real CLI child (async, so the concurrent describes overlap their spawns). */
async function cli(t: TestContext, args: string[], { cwd = REPO_ROOT, env = {} }: { cwd?: string; env?: Record<string, string> } = {}) {
  const childEnv = { ...process.env, KOVO_POOL_OFF: '', CI: '', ...env }
  const r = await spawnAsync(t, process.execPath, [SCRIPT, ...args], { cwd, timeout: 60_000, env: childEnv })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

async function dryRun(t: TestContext, args: string[], cwd: string) {
  const r = await cli(t, [...args, '--dry-run', '--json'], { cwd })
  assert.equal(r.code, 0, r.stderr)
  return JSON.parse(r.stdout)
}

describe('kovo-dispatch CLI', { concurrency: true }, () => {
  it('--help prints usage and exits 0', async t => {
    const r = await cli(t, ['--help'])
    assert.equal(r.code, 0)
    assert.match(r.stdout, /node scripts\/kovo-dispatch\.mjs --dag <dag\.json>/)
    assert.match(r.stdout, /--batch <jobs\.json> +Deprecated alias for --dag/)
    assert.match(r.stdout, /--model opus\|fable/)
  })

  it('--batch --dry-run preserves the canonical JSON plan and adds one notice', async t => {
    const { root, repo } = makeRepo()
    const manifest = join(root, 'jobs.json')
    writeFileSync(manifest, JSON.stringify([{ stream: 'legacy', promptFile: 'brief.md' }]))
    const dag = await cli(t, ['--dag', manifest, '--dry-run', '--json'], { cwd: repo })
    const alias = await cli(t, ['--batch', manifest, '--dry-run'], { cwd: repo })
    assert.equal(dag.code, 0, dag.stderr)
    assert.equal(alias.code, dag.code)
    assert.equal(alias.stdout, dag.stdout)
    assert.equal(alias.stderr, `${BATCH_NOTICE}\n${dag.stderr}`)
    // A titled-object manifest plans the same jobs as the bare array (plus waveTitle) under --dag and --batch alike.
    const titled = join(root, 'titled.json')
    writeFileSync(titled, JSON.stringify({ title: 'Eager landing', jobs: [{ stream: 'legacy', promptFile: 'brief.md' }] }))
    const [dagTitled, aliasTitled] = await Promise.all([
      cli(t, ['--dag', titled, '--dry-run', '--json'], { cwd: repo }),
      cli(t, ['--batch', titled, '--dry-run'], { cwd: repo }),
    ])
    assert.equal(dagTitled.code, 0, dagTitled.stderr)
    assert.equal(aliasTitled.stdout, dagTitled.stdout)
    const { waveTitle, ...titledPlan } = JSON.parse(dagTitled.stdout)
    assert.equal(waveTitle, 'Eager landing')
    assert.deepEqual(titledPlan.jobs, JSON.parse(dag.stdout).jobs)
  })

  it('usage errors exit 2', async t => {
    const { repo, brief } = makeRepo()
    const [bare, haiku, badName, out] = await Promise.all([
      cli(t, ['--stream', 's'], { cwd: repo }),
      cli(t, ['--stream', 's', '--prompt-file', brief, '--model', 'haiku'], { cwd: repo }),
      cli(t, ['--stream', 'bad name', '--prompt-file', brief], { cwd: repo }),
      cli(t, ['--stream', 's', '--prompt-file', brief, '--out', 'x.md'], { cwd: repo }),
    ])
    assert.equal(bare.code, 2)
    assert.equal(haiku.code, 2)
    assert.equal(badName.code, 2)
    assert.equal(out.code, 2, '--out is research/review only')
  })
})

describe('kovo-dispatch --dry-run plans', { concurrency: true }, () => {
  it('single implement job (opus): branch, worktree, remote bundle + forced pull-back, pool placement', async t => {
    const { root, repo, head, brief } = makeRepo()
    const plan = await dryRun(t, ['--stream', 'feat-x', '--prompt-file', brief], repo)
    assert.equal(plan.baseSha, head)
    assert.equal(plan.pool, 'auto')
    assert.equal(plan.jobs.length, 1)
    const j = plan.jobs[0]
    assert.equal(j.mode, 'implement')
    assert.equal(j.model, 'opus')
    assert.equal(j.expectedModel, 'claude-opus-5-5')
    assert.deepEqual(j.worker.claudeArgs, ['-p', '--model', 'opus'])
    assert.equal(j.branch, 'agents/feat-x')
    assert.equal(j.local.worktree, join(root, 'worktrees', 'feat-x'))
    assert.deepEqual(j.local.setup, ['bash', 'scripts/wt-new.sh', '--reuse', 'agents/feat-x', join(root, 'worktrees', 'feat-x'), head])
    assert.deepEqual(j.placement.candidates, ['local', 'remote'], 'a single job still goes through pool-scheduler placement')
    assert.equal(j.placement.pinnedLocal, null)
    assert.equal(j.remote.pullBack.refspec, '+HEAD:refs/heads/agents/feat-x')
    assert.equal(j.remote.pullBack.forced, true)
    assert.deepEqual(j.remote.symlinks, ['node_modules', 'worker/node_modules'])
    assert.equal(j.remote.ship.sha, head)
    // run-batch job wiring: remote-exec bundle target + branch, exact base sha, coding-worker profile
    assert.equal(j.runBatchJob.remoteBundle, true)
    assert.equal(j.runBatchJob.remoteBranch, 'agents/feat-x')
    assert.equal(j.runBatchJob.remoteBaseRef, head)
    assert.equal(j.runBatchJob.kind, 'coding-worker')
    assert.match(j.runBatchJob.cmd, /exec node scripts\/kovo-dispatch\.mjs 'worker-exec'/)
    assert.match(j.runBatchJob.cmd, /anthropic-env\.sh/)
    assert.match(j.runBatchJob.cmd, /KOVO_DISPATCH_CLAUDE_BIN/)
    assert.ok(j.worker.argv.includes('--expected-model') && j.worker.argv.includes('claude-opus-5-5'))
    assert.deepEqual(j.worker.argv.slice(0, 6), ['--tier', 'standard', '--fallback', 'handoff', '--auto-fallback', 'none'])
    // AUTO-MERGE-DEFAULT: a plain implement job lands through the merge train without --auto-merge.
    assert.deepEqual(j.autoMerge.cmd, ['bash', 'scripts/merge-stream.sh', 'agents/feat-x', '--remote-gate', 'auto'])
  })

  it('single research job (fable): read-only, no branch, result relayed to --out', async t => {
    const { repo, brief } = makeRepo()
    const argv = ['--stream', 'council-fable', '--prompt-file', brief, '--model', 'fable', '--mode', 'research', '--out', 'out/fable.md']
    const plan = await dryRun(t, argv, repo)
    const j = plan.jobs[0]
    assert.equal(j.expectedModel, 'claude-fable-5-2')
    assert.equal(j.claudeModel, 'fable')
    assert.deepEqual(j.worker.claudeArgs, ['-p', '--model', 'fable'])
    assert.equal(j.branch, null)
    assert.equal(j.out, join(repo, 'out', 'fable.md'))
    assert.equal(j.local.worktree, repo)
    assert.equal(j.local.setup, null)
    assert.equal(j.remote.pullBack, null)
    assert.equal(j.remote.relayResult, true)
    assert.equal(j.runBatchJob.remoteBundle, true)
    assert.equal(j.runBatchJob.remoteBranch, undefined)
  })

  it('--dag pure-data manifest: relative paths resolve against the manifest dir; mixed models/modes', async t => {
    const { root, repo } = makeRepo()
    const mdir = join(root, 'council')
    mkdirSync(mdir)
    writeFileSync(join(mdir, 'brief.md'), 'Same brief for every seat.\n')
    const jobs = [
      { stream: 'c1-opus-a', promptFile: 'brief.md', model: 'opus', mode: 'research', out: 'c1-opus-a.md' },
      { stream: 'c1-fable-a', promptFile: 'brief.md', model: 'fable', mode: 'research', out: 'c1-fable-a.md' },
      { stream: 'impl-y', promptFile: 'brief.md' },
    ]
    writeFileSync(join(mdir, 'jobs.json'), JSON.stringify(jobs))
    const plan = await dryRun(t, ['--dag', join(mdir, 'jobs.json'), '--auto-merge', '--timeout-sec', '600', '--pool', 'local'], repo)
    assert.equal(plan.jobs.length, 3)
    assert.equal(plan.timeoutSec, 600)
    assert.equal(plan.pool, 'local')
    assert.deepEqual(plan.jobs.map((j: any) => j.expectedModel), ['claude-opus-5-5', 'claude-fable-5-2', 'claude-opus-5-5'])
    assert.equal(plan.jobs[0].promptFile, join(mdir, 'brief.md'))
    assert.equal(plan.jobs[1].out, join(mdir, 'c1-fable-a.md'))
    assert.deepEqual(plan.jobs[2].placement.candidates, ['local'], '--pool local keeps every job local')
    assert.equal(plan.jobs[2].runBatchJob.remoteBundle, false)
    const opts = mod.buildRunBatchOptions(plan, { hookCmd: 'true' })
    assert.equal(opts.pool, 'local')
    assert.equal(opts.jobTimeoutSec, 600)
    assert.equal(opts.jobs.length, 3)
  })

  it('--dag rejects unknown keys, duplicates, --out on implement, and mixing with single-job flags', async t => {
    const { root, repo, brief } = makeRepo()
    const write = (name: string, v: unknown) => {
      const p = join(root, name)
      writeFileSync(p, JSON.stringify(v))
      return p
    }
    const bad = [
      write('a.json', [{ stream: 's', promptFile: brief, cmd: 'rm -rf /' }]),
      write('b.json', [{ stream: 's', promptFile: brief }, { stream: 's', promptFile: brief }]),
      write('c.json', [{ stream: 's', promptFile: brief, out: 'x.md' }]),
      write('d.json', []),
    ]
    const ok = write('e.json', [{ stream: 's', promptFile: brief }])
    const [badCodes, mixed, good] = await Promise.all([
      Promise.all(bad.map(p => cli(t, ['--dag', p, '--dry-run'], { cwd: repo }))),
      cli(t, ['--dag', ok, '--stream', 's', '--dry-run'], { cwd: repo }),
      cli(t, ['--dag', ok, '--dry-run'], { cwd: repo }),
    ])
    badCodes.forEach((r, i) => assert.equal(r.code, 2, bad[i]))
    assert.equal(mixed.code, 2)
    assert.equal(good.code, 0)
  })

  it('--auto-merge wires merge-stream.sh --remote-gate auto behind the repo-wide merge lock (implement only)', async t => {
    const { repo, brief } = makeRepo()
    const plan = await dryRun(t, ['--stream', 'feat-m', '--prompt-file', brief, '--auto-merge'], repo)
    assert.deepEqual(plan.jobs[0].autoMerge.cmd, ['bash', 'scripts/merge-stream.sh', 'agents/feat-m', '--remote-gate', 'auto'])
    assert.equal(plan.jobs[0].autoMerge.lock, join(repo, '.git', 'kovo-dispatch-merge.lock'))
    const research = await dryRun(t, ['--stream', 'r', '--prompt-file', brief, '--mode', 'research', '--auto-merge'], repo)
    assert.equal(research.jobs[0].autoMerge, null)
    assert.equal('batchMerge' in plan, false, 'the dead batchMerge plan field stays pruned')
  })

  it('--dag --auto-merge plans a merge-stream invocation for each implement job', async t => {
    const { root, repo, brief } = makeRepo()
    const write = (name: string, v: unknown) => {
      const p = join(root, name)
      writeFileSync(p, JSON.stringify(v))
      return p
    }
    const two = write('two.json', [
      { stream: 'i1', promptFile: brief },
      { stream: 'r1', promptFile: brief, mode: 'research' },
      { stream: 'i2', promptFile: brief },
    ])
    const plan = await dryRun(t, ['--dag', two, '--auto-merge'], repo)
    assert.deepEqual(plan.jobs.map((j: any) => j.autoMerge?.cmd ?? null), [
      ['bash', 'scripts/merge-stream.sh', 'agents/i1', '--remote-gate', 'auto'],
      null,
      ['bash', 'scripts/merge-stream.sh', 'agents/i2', '--remote-gate', 'auto'],
    ])
    assert.deepEqual((await dryRun(t, ['--dag', two, '--hold'], repo)).jobs.map((j: any) => j.autoMerge), [null, null, null])
  })

  it('an existing clean agents/<stream> branch resumes remote-eligible from its tip; --pool local keeps it local', async t => {
    const { repo, brief } = makeRepo()
    git(repo, 'branch', 'agents/resume-me')
    const tip = git(repo, 'rev-parse', 'agents/resume-me').trim()
    const plan = await dryRun(t, ['--stream', 'resume-me', '--prompt-file', brief], repo)
    assert.deepEqual(plan.jobs[0].placement.candidates, ['local', 'remote'])
    assert.equal(plan.jobs[0].placement.pinnedLocal, null)
    assert.equal(plan.jobs[0].placement.branchTipSha, tip)
    assert.equal(plan.jobs[0].runBatchJob.remoteBaseRef, tip)
    assert.equal(plan.jobs[0].runBatchJob.remoteBranch, 'agents/resume-me')
    const local = await dryRun(t, ['--stream', 'resume-me', '--prompt-file', brief, '--pool', 'local'], repo)
    assert.deepEqual(local.jobs[0].placement.candidates, ['local'])
    assert.equal(local.jobs[0].remote, null)
  })

  it('pins local when HEAD lacks scripts/kovo-dispatch.mjs (remote worktree would not have it)', async t => {
    const { repo, brief } = makeRepo({ selfCommitted: false })
    const plan = await dryRun(t, ['--stream', 'r2', '--prompt-file', brief, '--mode', 'review'], repo)
    assert.match(plan.jobs[0].placement.pinnedLocal, /not committed in HEAD/)
  })
})

describe('kovo-dispatch pure helpers', () => {
  it('rewriteClaudeModelArgs swaps only the claude --model value; opus + non-claude args untouched', () => {
    for (const mode of ['implement', 'research', 'review']) {
      const inv = dw.buildClaudeInvocation({ mode, worktree: '/w', prompt: 'p', baseEnv: {} })
      const out = mod.rewriteClaudeModelArgs(inv.args, 'fable')
      const i = inv.args.indexOf('--model')
      assert.equal(inv.args[i + 1], 'opus')
      assert.equal(out[i + 1], 'fable')
      assert.deepEqual(out.filter((_: string, k: number) => k !== i + 1), inv.args.filter((_: string, k: number) => k !== i + 1))
      assert.equal(mod.rewriteClaudeModelArgs(inv.args, 'opus'), inv.args)
    }
    // memcap-wrapped (systemd-run ... -- claude ...) still rewrites
    const wrapped = ['--user', '--scope', '--', 'claude', '-p', '--model', 'opus', '--output-format', 'stream-json']
    assert.equal(mod.rewriteClaudeModelArgs(wrapped, 'fable')[6], 'fable')
    const opencode = ['run', '-m', 'opencode-go/deepseek-v4.1-flash', '--auto', '--archived', 'x']
    assert.equal(mod.rewriteClaudeModelArgs(opencode, 'fable'), opencode)
  })

  it('extractFinalResult takes the last string result frame from a JSONL stream log', () => {
    const log = [
      '[dispatch-worker] start',
      JSON.stringify({ type: 'system', subtype: 'init', model: 'claude-fable-5-2' }),
      JSON.stringify({ type: 'result', result: 'first' }),
      'not json {',
      JSON.stringify({ type: 'result', result: 'final answer\nline 2' }),
    ].join('\n')
    assert.equal(mod.extractFinalResult(log), 'final answer\nline 2')
    assert.equal(mod.extractFinalResult('nothing'), null)
  })

  it('parseJobLog + resolveJobExit: RESCUE carries the real exit through a transport exit 0', () => {
    const handoff = Buffer.from(JSON.stringify({ reason: 'safety_stops:1', worktree: '/remote/wt' })).toString('base64')
    const text = [
      `${mod.RESULT_MARKER}${Buffer.from('hello').toString('base64')}`,
      `${mod.RESCUE_MARKER}exit=42 committed=1 handoff_b64=${handoff}`,
      '[kovo-dispatch] DONE status=handoff exit=42 stream=s',
    ].join('\n')
    const m = mod.parseJobLog(text)
    assert.equal(m.resultText, 'hello')
    assert.deepEqual(m.rescue, { exitCode: 42, committed: true, handoff: { reason: 'safety_stops:1', worktree: '/remote/wt' } })
    assert.equal(mod.resolveJobExit(0, m), 42)
    assert.equal(mod.resolveJobExit(124, m), 124)
    assert.equal(mod.resolveJobExit(0, mod.parseJobLog('')), 0)
  })

  it('finalExitCode: 0 / 42-only / first non-handoff failure', () => {
    assert.equal(mod.finalExitCode([0, 0]), 0)
    assert.equal(mod.finalExitCode([0, 42, 42]), 42)
    assert.equal(mod.finalExitCode([42, 1, 124]), 1)
  })

  it('withMergeLock serializes concurrent holders and reclaims a dead owner', async () => {
    const lock = join(tmp(), 'merge.lock')
    const events: string[] = []
    const hold = (name: string) =>
      mod.withMergeLock(
        lock,
        async () => {
          events.push(`${name}:in`)
          await new Promise((r) => setTimeout(r, 30))
          events.push(`${name}:out`)
        },
        { pollMs: 5 },
      )
    await Promise.all([hold('a'), hold('b')])
    assert.deepEqual(events.map((e) => e.split(':')[1]), ['in', 'out', 'in', 'out'], 'never two holders at once')
    assert.ok(!existsSync(lock))
    mkdirSync(lock)
    writeFileSync(join(lock, 'owner.json'), JSON.stringify({ pid: 999999, host: (await import('node:os')).hostname() }))
    const v = await mod.withMergeLock(lock, () => 'ran', { pollMs: 5, isAlive: () => false })
    assert.equal(v, 'ran')
  })

  it('job-done hook: writes --out from the RESULT marker; auto-merge defers to the merge train and fails closed without one', async () => {
    const { repo } = makeRepo()
    git(repo, 'branch', 'agents/m')
    const dir = tmp()
    const resultsDir = join(dir, 'results')
    mkdirSync(resultsDir)
    const ctx = {
      repoRoot: repo,
      mergeLockDir: join(dir, 'merge.lock'),
      resultsDir,
      jobs: {
        r: { stream: 'r', mode: 'research', branch: null, baseSha: 'a'.repeat(40), localWorktree: dir, out: join(dir, 'o', 'r.md'), autoMerge: false },
        m: {
          stream: 'm', mode: 'implement', branch: 'agents/m', baseSha: 'a'.repeat(40), localWorktree: join(dir, 'wt'), out: null,
          autoMerge: true, deferMerge: false,
        },
      },
    }
    const ctxFile = join(dir, 'ctx.json')
    writeFileSync(ctxFile, JSON.stringify(ctx))
    const logR = join(dir, 'r.log')
    writeFileSync(logR, `${mod.RESULT_MARKER}${Buffer.from('# Seat report\n').toString('base64')}\n[kovo-dispatch] DONE status=clean exit=0\n`)
    const sink = { write: () => true }
    await mod.runJobDone(['--ctx', ctxFile], { env: { JOB_NAME: 'r', JOB_EXIT: '0', JOB_LOG: logR, JOB_NODE: 'kovo-worker-1' }, stderr: sink })
    assert.equal(readFileSync(ctx.jobs.r.out, 'utf8'), '# Seat report\n')
    assert.equal(JSON.parse(readFileSync(join(resultsDir, 'r.json'), 'utf8')).node, 'kovo-worker-1')

    const logM = join(dir, 'm.log')
    writeFileSync(logM, '[kovo-dispatch] DONE status=clean exit=0\n')
    // An auto-merge job without the parent's merge train is an illegal ctx: the hook rejects (job-done-hook-failed).
    await assert.rejects(
      mod.runJobDone(['--ctx', ctxFile], {
        env: { JOB_NAME: 'm', JOB_EXIT: '0', JOB_LOG: logM },
        stderr: sink,
        spawnSync: () => assert.fail('the hook never runs merge-stream.sh itself'),
      }),
      /auto-merge job m has no merge train/,
    )
    assert.ok(!existsSync(join(resultsDir, 'm.json')))
    assert.ok(!existsSync(ctx.mergeLockDir))

    // a 42 never merges
    await mod.runJobDone(['--ctx', ctxFile], { env: { JOB_NAME: 'm', JOB_EXIT: '42', JOB_LOG: logM }, stderr: sink, spawnSync: () => assert.fail('no merge on 42') })
    assert.equal(JSON.parse(readFileSync(join(resultsDir, 'm.json'), 'utf8')).exit, 42)

    // remote implement that made no commits: nothing pulled back -> reported, never merged
    git(repo, 'branch', '-D', 'agents/m')
    await mod.runJobDone(['--ctx', ctxFile], { env: { JOB_NAME: 'm', JOB_EXIT: '0', JOB_LOG: logM }, stderr: sink, spawnSync: () => assert.fail('no merge without a branch') })
    const nc = JSON.parse(readFileSync(join(resultsDir, 'm.json'), 'utf8'))
    assert.equal(nc.detail, 'no-commits')
    assert.equal(nc.merge, null)

    // The parent dispatcher consumes the hook receipt and enqueues the job on the rolling merge train.
    git(repo, 'branch', 'agents/m')
    ctx.jobs.m = { ...ctx.jobs.m, deferMerge: true } as typeof ctx.jobs.m
    writeFileSync(ctxFile, JSON.stringify(ctx))
    let err = ''
    await mod.runJobDone(['--ctx', ctxFile], {
      env: { JOB_NAME: 'm', JOB_EXIT: '0', JOB_LOG: logM },
      stderr: { write: (c: string) => ((err += c), true) },
      spawnSync: () => assert.fail('deferred merges never run per job'),
    })
    const deferred = JSON.parse(readFileSync(join(resultsDir, 'm.json'), 'utf8'))
    assert.equal(deferred.mergePending, true)
    assert.equal(deferred.merge, null)
    assert.match(err, /MERGE_DEFERRED job=m branch=agents\/m/)
  })

  it('runRepairMerge: merge-stream.sh by default; requireBatch -> ONE locked merge-batch.mjs, fail closed when missing', async () => {
    const dir = tmp()
    const lockDir = join(dir, 'merge.lock')
    const calls: string[][] = []
    const lines: string[] = []
    const batchJson = JSON.stringify({ results: [{ branch: 'agents/b', status: 'GATE_FAILED', sha: 'b'.repeat(40), note: 'seam gate' }] })
    const spawnSync = (cmd: string, args: string[]) => {
      calls.push([cmd, ...args])
      // merge-batch.mjs runs under the repo-wide lock; merge-stream.sh takes it itself only to land (BH7-06)
      assert.equal(existsSync(lockDir), args[0] === 'scripts/merge-batch.mjs', 'outer lock only around merge-batch.mjs')
      if (args[0] === 'scripts/merge-batch.mjs') return { status: 1, stdout: `${batchJson}\n`, stderr: '' }
      return { status: 0, stdout: `merge-stream: PASS (${args[1]})\n`, stderr: '' }
    }
    const base = { repoRoot: dir, lockDir, env: {}, spawnSync, say: (l: string) => lines.push(l), exists: () => true }

    const single = await mergeResults.runRepairMerge('agents/a', base)
    assert.deepEqual(calls, [['bash', 'scripts/merge-stream.sh', 'agents/a', '--remote-gate', 'auto']])
    assert.deepEqual(single, { exit: 0, line: 'merge-stream: PASS (agents/a)' })

    calls.length = 0
    const batch = await mergeResults.runRepairMerge('agents/b', { ...base, requireBatch: true })
    const batchCmd = [process.execPath, 'scripts/merge-batch.mjs', 'agents/b', '--remote-gate', 'auto', '--json']
    assert.deepEqual(calls, [batchCmd], 'exactly ONE merge-batch run')
    assert.deepEqual([batch.exit, batch.status], [1, 'GATE_FAILED'])
    assert.match(batch.line, /merge-batch: GATE_FAILED agents\/b bbbbbbbb — seam gate/)
    assert.ok(!existsSync(lockDir), 'lock released')
    assert.ok(lines.some((l) => /MERGE_BATCH_DONE exit=1 landed=0\/1/.test(l)))

    calls.length = 0
    lines.length = 0
    const missing = await mergeResults.runRepairMerge('agents/b', { ...base, requireBatch: true, exists: () => false })
    assert.equal(calls.length, 0, 'never falls back to merge-stream.sh without the seam gate')
    assert.equal(missing.exit, 1)
    assert.match(missing.line, /UNAVAILABLE scripts\/merge-batch\.mjs missing/)
    assert.ok(lines.some((l) => /MERGE_BATCH_REQUIRED_UNAVAILABLE/.test(l)))
  })

  it('parseMergeBatchResult fails every branch closed on unparseable output', () => {
    const res = mergeResults.parseMergeBatchResult({ status: 2, stdout: 'merge-batch: fatal: boom\n', stderr: '' }, ['agents/a', 'agents/b'])
    assert.equal(res['agents/a'].exit, 2)
    assert.equal(res['agents/b'].status, 'UNKNOWN')
    const missingRow = mergeResults.parseMergeBatchResult({ status: 0, stdout: JSON.stringify({ results: [] }), stderr: '' }, ['agents/a'])
    assert.equal(missingRow['agents/a'].exit, 1, 'a branch without a verdict never counts as landed')
  })
})

// Every case owns its temp repo, state dir, queue, and merge lock (no process.env writes), so they overlap.
describe('kovo-dispatch end-to-end (local pool, fake claude)', { concurrency: true }, () => {
  function fakeEnv(root: string, extra: Record<string, string> = {}) {
    const bin = join(root, 'bin')
    mkdirSync(bin, { recursive: true })
    writeFileSync(join(bin, 'package.json'), '{"type":"commonjs"}\n')
    const claude = join(bin, 'claude')
    writeFileSync(
      claude,
      `#!/usr/bin/env node
const args = process.argv.slice(2)
const alias = args[args.indexOf('--model') + 1]
const model = process.env.FAKE_FORCE_MODEL || (alias === 'fable' ? 'claude-fable-5-2' : 'claude-opus-5-5')
let input = ''
process.stdin.on('data', (c) => (input += c))
process.stdin.on('end', () => {
  const out = (f) => process.stdout.write(JSON.stringify(f) + '\\n')
  const fs = require('node:fs')
  const stream = require('node:path').basename(process.cwd())
  const trace = process.env.FAKE_MERGE_TRACE
  const finish = () => {
    if (args.includes('bypassPermissions')) {
      const { execFileSync } = require('node:child_process')
      const file = trace ? 'feature-' + stream + '.txt' : 'feature.txt'
      fs.writeFileSync(file, 'done\\n')
      execFileSync('git', ['add', file])
      execFileSync('git', ['-c', 'user.name=w', '-c', 'user.email=w@w', 'commit', '-q', '-m', 'feat: worker commit'])
    }
    out({ type: 'system', subtype: 'init', model, session_id: 's' })
    out({ type: 'assistant', message: { model, content: [] } })
    out({ type: 'result', subtype: 'success', is_error: false,
      result: 'REPORT alias=' + alias + ' brief=' + input.trim().length,
      modelUsage: { [model]: { inputTokens: 1, outputTokens: 1 } } })
  }
  if (!trace || stream !== 'bm-slow') return finish()
  // Wait for the fast feature to reach main before finishing the slow job. No wall-clock deadline of its own:
  // the runner's per-case --test-timeout bounds the case; exit if the dispatcher that spawned us is gone.
  const { spawnSync } = require('node:child_process')
  const parent = process.ppid
  const wait = setInterval(() => {
    if (spawnSync('git', ['cat-file', '-e', 'main:feature-bm-fast.txt'], { stdio: 'ignore' }).status !== 0) {
      if (process.ppid !== parent) process.exit(1)
      return
    }
    clearInterval(wait)
    fs.appendFileSync(trace, 'slow finished\\n')
    finish()
  }, 25)
})
`,
    )
    chmodSync(claude, 0o755)
    const state = join(root, 'state')
    mkdirSync(state, { recursive: true })
    return {
      ...process.env,
      PATH: `${bin}:${process.env.PATH}`,
      KOVO_DISPATCH_CLAUDE_BIN: claude,
      KOVO_COMPUTE_POOL: 'local',
      KOVO_STATE_DIR: state,
      KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
      KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: join(state, 'handoffs'),
      KOVO_WORKER_REGISTRY: '0',
      KOVO_WORKER_MEM_CAP: '0',
      KOVO_DISPATCH_TRANSIENT_RETRY_MS: '1',
      KOVO_DISPATCH_AUTO_FALLBACK: 'none',
      KOVO_TSC_CACHE_DIR: join(root, 'no-tsc-cache'),
      KOVO_TSC_CACHE_FILE: '',
      ...extra,
    } as Record<string, string>
  }

  /**
   * Hermetic pool probe. The real probeLocal() checks `claude` against the test runner's own PATH (not
   * the fake-claude PATH in `env`; CI runners have no claude -> requires_claude -> exit 69) and reads
   * live loadavg/MemAvailable (a busy 2-vCPU runner -> pool_saturated). Each probed node instead reports
   * an idle, claude-capable 8-core / 32 GB box with room above the desktop reserve; the real
   * selectNode + inflight accounting + launch path still run.
   */
  const IDLE_NODE = {
    online: true, load1: 0, load5: 0, nproc: 8, memTotalKb: 32 * 1024 * 1024, memAvailKb: 32 * 1024 * 1024,
    hasClaude: true, hasDocker: false, hasKvm: false, heavyProcs: null,
  }
  async function dispatch(argv: string[], env: Record<string, string>, cwd: string) {
    const io = { stdout: '', stderr: '' }
    let probed = false
    const runBatch = (opts: unknown, deps: Record<string, unknown>) =>
      rb.runBatch(opts, {
        ...deps,
        poolPollMs: TEST_POLL_MS,
        probePool: async (nodes: Array<Record<string, unknown>>) => {
          assert.deepEqual(nodes.map((n) => n.name), ['local'])
          probed = true
          return { probedAt: Date.now(), nodes: nodes.map((n) => ({ ...n, ...IDLE_NODE })) }
        },
      })
    // The real coalescing train (real daemon child + merge-batch), re-sweeping a busy lock at test scale.
    const say = (l: string) => (io.stderr += `${l}\n`)
    const mergeTrain = createDagMergeTrain({
      repo: cwd, env, say, lockTimeoutMs: mergeResults.MERGE_LOCK_TIMEOUT_MS, lockPollMs: TEST_POLL_MS,
    })
    const code: number = await mod.runKovoDispatch(argv, {
      env,
      cwd,
      runBatch,
      mergeTrain,
      stdout: { write: (c: string) => ((io.stdout += c), true) },
      stderr: { write: (c: string) => ((io.stderr += c), true) },
    })
    assert.ok(probed, 'placement went through the hermetic pool probe')
    return { code, ...io }
  }

  it('fable research seat: placed by the pool, pinned fable, result written to --out', async () => {
    const { root, repo, brief } = makeRepo({ linkScripts: true })
    const env = fakeEnv(root)
    const out = join(root, 'out', 'seat.md')
    const { code, stdout, stderr } = await dispatch(['--stream', 'seat-fable', '--prompt-file', brief, '--model', 'fable', '--mode', 'research', '--out', out, '--pool', 'local'], env, repo)
    assert.equal(code, 0, `${stdout}\n${stderr}`)
    assert.match(readFileSync(out, 'utf8'), /^REPORT alias=fable brief=\d+/)
    assert.match(stdout, /\[kovo-dispatch\] DONE exit=0 jobs=1 ok=1/)
    assert.match(stdout, /seat-fable \| research \| fable \| local \| 0 \| clean/)
    assert.equal(git(repo, 'status', '--porcelain'), '', 'research never dirties the repo')
  })

  it('--dag research with a model downgrade preserves handoff exit 42 and leaves --out unwritten', async () => {
    const { root, repo } = makeRepo({ linkScripts: true })
    const env = fakeEnv(root, { FAKE_FORCE_MODEL: 'claude-opus-5-5' })
    const out = join(root, 'out', 'seat.md')
    writeFileSync(join(root, 'jobs.json'), JSON.stringify([
      { stream: 'seat-x', promptFile: 'brief.md', model: 'fable', mode: 'research', out: 'out/seat.md' },
    ]))
    const { code, stdout, stderr } = await dispatch(['--dag', '../jobs.json', '--pool', 'local'], env, repo)
    assert.equal(code, 42, `${stdout}\n${stderr}`)
    assert.match(stdout, /DAG_DONE exit=42 jobs=1/)
    assert.match(stderr, /HANDOFF_IMMEDIATE job=seat-x exit=42/)
    assert.ok(!existsSync(out))
  })

  it('local implement: wt-new worktree at <worktrees>/<stream>, commits land on agents/<stream>', async () => {
    const { root, repo, head, brief } = makeRepo({ linkScripts: true })
    const env = fakeEnv(root)
    const { code, stdout, stderr } = await dispatch(['--stream', 'impl-z', '--prompt-file', brief, '--pool', 'local', '--hold'], env, repo)
    assert.equal(code, 0, `${stdout}\n${stderr}`)
    const wt = join(root, 'worktrees', 'impl-z')
    assert.ok(existsSync(join(wt, 'feature.txt')))
    assert.equal(git(repo, 'rev-parse', 'agents/impl-z~1'), head)
    assert.equal(git(repo, 'log', '-1', '--format=%s', 'agents/impl-z'), 'feat: worker commit')
    assert.match(stdout, /impl-z \| implement \| opus \| local \| 0 \| clean/)
    assert.match(stderr, /\[kovo-dispatch\] start jobs=1 pool=local base=\w+ auto_merge=0 hold=1 /, '--hold: never enqueued')
    assert.doesNotMatch(stderr, /MERGE_(DEFERRED|ENQUEUED)/)
  })

  // ONE real merge-train run (~15 node children + 2 serial merge sweeps). Manifest shape (array vs titled object)
  // and the --batch alias are parse-only and pinned by the --batch dry-run plan-equality case above; running this
  // e2e once per shape tripled concurrent child spawns and starved the case past the 25s budget under gate load.
  it('--dag --auto-merge lands the fast branch before its sibling finishes (titled object)', async () => {
    const { root, repo } = makeRepo({
      // The pre-enqueue lane probe (--print-plan) is no gate run: no plan, so the check takes its full lane.
      workerGate: `set -eu
[ "\${1:-}" = --print-plan ] && exit 1
test -f feature-bm-fast.txt
if [ -f feature-bm-slow.txt ]; then
  printf 'slow gated\\n' >> "$FAKE_MERGE_TRACE"
else
  printf 'fast gated\\n' >> "$FAKE_MERGE_TRACE"
fi
`,
    })
    const jobs = ['bm-fast', 'bm-slow'].map(stream => ({ stream, promptFile: 'brief.md' }))
    writeFileSync(join(root, 'jobs.json'), JSON.stringify({ title: 'Eager landing', jobs }))
    const trace = join(root, 'merge-trace')
    const env = fakeEnv(root, {
      FAKE_MERGE_TRACE: trace,
      KOVO_GATE_STATE_DIR: join(root, 'state'),
      KOVO_MERGE_AUTO_PUSH: '0',
      KOVO_MERGE_AUTO_SYNC_FARM: '0',
      KOVO_MERGE_BATCH_GATE_CMD: 'bash scripts/worker-gate.sh',
      KOVO_MERGE_REMOTE_GATE: 'local',
      KOVO_NO_OPUS_REVIEW: '1',
      KOVO_POOL_LEASES_OFF: '1',
      KOVO_TMPDIR: join(root, 'scratch'),
    })
    const { code, stdout, stderr } = await dispatch(['--dag=../jobs.json', '--auto-merge', '--pool', 'local'], env, repo)
    assert.equal(code, 0, `${stdout}\n${stderr}`)
    const notices = stderr.split('\n').filter(line => line.startsWith('[kovo-dispatch] notice:'))
    assert.deepEqual(notices, [])
    assert.deepEqual(readFileSync(trace, 'utf8').trim().split('\n'), [
      'fast gated', 'slow finished', 'slow gated',
    ])
    assert.deepEqual(git(repo, 'ls-tree', '--name-only', 'main').split('\n').filter(f => f.startsWith('feature-')), [
      'feature-bm-fast.txt', 'feature-bm-slow.txt',
    ])
    assert.match(stderr, /MERGE_ENQUEUED job=bm-fast/)
    assert.match(stderr, /MERGE_ENQUEUED job=bm-slow/)
    assert.doesNotMatch(stderr, /BASE_MOVED|DAG_LEASE_VIOLATION/)
    assert.match(stdout, /DAG_DONE exit=0 jobs=2 ok=2/)
    assert.match(stderr, /wave_title="Eager landing"/)
  })
})

describe('kovo-dispatch remote rescue (exit 42 on a remote node keeps a preserved worktree)', () => {
  it('worker-exec commits WIP (never the handoff file), relays the handoff; job-done re-creates it locally', async () => {
    const { root, repo, head } = makeRepo({ linkScripts: true })
    // the "remote" isolated worktree
    const remoteWt = join(root, 'remote-wt')
    git(repo, 'worktree', 'add', '-q', '-b', 'kovo-job-1', remoteWt, head)
    writeFileSync(join(remoteWt, 'half-done.txt'), 'wip\n')
    const record = { reason: 'safety_stops:1', worktree: remoteWt, mode: 'implement' }
    writeFileSync(join(remoteWt, '.kovo-handoff.json'), JSON.stringify(record))
    let out = ''
    const transport = await mod.runWorkerExec(
      ['--stream', 'rs', '--mode', 'implement', '--model', 'opus', '--base', head, '--local-worktree', join(root, 'worktrees', 'rs'), '--prompt-b64', Buffer.from('p').toString('base64')],
      {
        env: { KOVO_POOL_REMOTE: '1', KOVO_POOL_NODE: 'kovo-worker-1' },
        cwd: remoteWt,
        stdout: { write: (c: string) => ((out += c), true) },
        stderr: { write: () => true },
        runDispatch: async () => ({ exitCode: 42, action: 'handoff', logPath: null }),
        registerWorkerStart: () => null,
        registerWorkerExit: () => {},
      },
    )
    assert.equal(transport, 0, 'transport exit 0 so remote-exec pulls the WIP commit back')
    const markers = mod.parseJobLog(out)
    assert.equal(markers.rescue.exitCode, 42)
    assert.equal(markers.rescue.committed, true)
    assert.deepEqual(markers.rescue.handoff, record)
    assert.match(out.trim().split('\n').pop() ?? '', /^\[kovo-dispatch\] DONE status=handoff exit=42 .*rescued=1/)
    const files = git(remoteWt, 'show', '--name-only', '--format=', 'HEAD')
    assert.equal(files, 'half-done.txt', 'handoff file stays out of the WIP commit')

    // pull-back (what remote-exec's forced bundle fetch does), then the run-level hook
    git(repo, 'branch', '-f', 'agents/rs', 'kovo-job-1')
    git(repo, 'worktree', 'remove', '--force', remoteWt)
    const dir = tmp()
    const resultsDir = join(dir, 'results')
    mkdirSync(resultsDir)
    const localWt = join(root, 'worktrees', 'rs')
    const ctxFile = join(dir, 'ctx.json')
    writeFileSync(ctxFile, JSON.stringify({ repoRoot: repo, mergeLockDir: join(dir, 'lock'), resultsDir, jobs: { rs: { stream: 'rs', mode: 'implement', branch: 'agents/rs', baseSha: head, localWorktree: localWt, out: null, autoMerge: true } } }))
    const log = join(dir, 'rs.log')
    writeFileSync(log, out)
    let err = ''
    await mod.runJobDone(['--ctx', ctxFile], {
      env: { ...process.env, KOVO_TSC_CACHE_DIR: join(dir, 'none'), JOB_NAME: 'rs', JOB_EXIT: '0', JOB_LOG: log, JOB_NODE: 'kovo-worker-1' },
      stderr: { write: (c: string) => ((err += c), true) },
      spawnSync: () => assert.fail('a rescued handoff must never auto-merge'),
    })
    assert.match(err, /\[kovo-dispatch\] HANDOFF_IMMEDIATE job=rs exit=42 node=kovo-worker-1/)
    assert.ok(existsSync(join(localWt, 'half-done.txt')), 'preserved worktree re-created locally')
    const local = JSON.parse(readFileSync(join(localWt, '.kovo-handoff.json'), 'utf8'))
    assert.equal(local.worktree, localWt)
    assert.deepEqual(local.remote, { node: 'kovo-worker-1', worktree: remoteWt })
    assert.equal(JSON.parse(readFileSync(join(resultsDir, 'rs.json'), 'utf8')).exit, 42)
  })
})

describe('kovo-dispatch PRE_GATE_OXFMT never skips remote / no-worktree branches (merge_bounce_rate)', () => {
  const MSG = 'style: auto-oxfmt before merge gate'
  /** Fake check-oxfmt-changed: format-only drift in `file` until `--write` rewrites it canonical. */
  function fakeOxfmt(file: string, seen: string[][]) {
    return (_cmd: string, args: string[], opts: { cwd: string }) => {
      if (!String(args[0]).endsWith('check-oxfmt-changed.mjs')) return { status: 0, stdout: 'merge-stream: ok\n', stderr: '' }
      seen.push(args)
      const p = join(opts.cwd, file)
      if (args.includes('--write')) {
        writeFileSync(p, 'export const x = 1\n')
        return { status: 0, stdout: '' }
      }
      const drift = readFileSync(p, 'utf8') !== 'export const x = 1\n'
      return { status: drift ? 1 : 0, stdout: args.includes('--json') ? JSON.stringify({ failures: drift ? [{ path: file }] : [] }) : '' }
    }
  }

  it('worker-exec on a remote node auto-commits format-only drift before the branch is bundled back', async () => {
    const { root, repo, head } = makeRepo({ linkScripts: true })
    const remoteWt = join(root, 'remote-wt')
    git(repo, 'worktree', 'add', '-q', '-b', 'kovo-job-2', remoteWt, head)
    mkdirSync(join(remoteWt, 'lib'), { recursive: true })
    writeFileSync(join(remoteWt, 'lib', 'x.ts'), 'export const x=1\n')
    git(remoteWt, 'add', 'lib/x.ts')
    git(remoteWt, 'commit', '-q', '-m', 'feat: x')
    const seen: string[][] = []
    let err = ''
    const transport = await mod.runWorkerExec(
      ['--stream', 'ro', '--mode', 'implement', '--model', 'opus', '--base', head,
        '--local-worktree', join(root, 'worktrees', 'ro'), '--prompt-b64', Buffer.from('p').toString('base64')],
      {
        env: { KOVO_POOL_REMOTE: '1', KOVO_POOL_NODE: 'kovo-worker-2' },
        cwd: remoteWt,
        stdout: { write: () => true },
        stderr: { write: (c: string) => ((err += c), true) },
        spawnSync: fakeOxfmt('lib/x.ts', seen),
        runDispatch: async () => ({ exitCode: 0, action: 'ok', logPath: null }),
        registerWorkerStart: () => null,
        registerWorkerExit: () => {},
      },
    )
    assert.equal(transport, 0)
    assert.match(err, /PRE_GATE_OXFMT job=ro fixed=1/)
    assert.doesNotMatch(err, /reason=no-worktree/)
    assert.equal(git(remoteWt, 'log', '-1', '--format=%s'), MSG)
    assert.equal(readFileSync(join(remoteWt, 'lib', 'x.ts'), 'utf8'), 'export const x = 1\n')
    const onBase = seen.length > 0 && seen.every(a => a[a.indexOf('--base') + 1] === head)
    assert.ok(onBase, 'checks run against the shipped base sha, not a stale remote main')
  })

  it('job-done with no local worktree runs the pre-gate in a throwaway worktree and removes it', async () => {
    const { repo, head } = makeRepo({ linkScripts: true })
    git(repo, 'branch', 'agents/pulled', head)
    const seedWt = join(tmp(), 'w')
    git(repo, 'worktree', 'add', '-q', seedWt, 'agents/pulled')
    mkdirSync(join(seedWt, 'lib'), { recursive: true })
    writeFileSync(join(seedWt, 'lib', 'x.ts'), 'export const x=1\n')
    git(seedWt, 'add', 'lib/x.ts')
    git(seedWt, 'commit', '-q', '-m', 'feat: x')
    git(repo, 'worktree', 'remove', '--force', seedWt) // what a remote pull-back leaves: a branch, no worktree
    const dir = tmp()
    const resultsDir = join(dir, 'results')
    mkdirSync(resultsDir)
    const ctxFile = join(dir, 'ctx.json')
    const job = {
      stream: 'pulled', mode: 'implement', branch: 'agents/pulled', baseSha: head,
      localWorktree: join(dir, 'absent'), out: null, autoMerge: true, deferMerge: true,
    }
    writeFileSync(ctxFile, JSON.stringify({ repoRoot: repo, mergeLockDir: join(dir, 'lock'), resultsDir, jobs: { pulled: job } }))
    const log = join(dir, 'pulled.log')
    writeFileSync(log, '[kovo-dispatch] DONE status=ok exit=0 stream=pulled mode=implement model=claude-opus-5-5 node=kovo-worker-1\n')
    const seen: string[][] = []
    let err = ''
    await mod.runJobDoneWithResume(['--ctx', ctxFile], {
      env: {
        // KOVO_POOL_OFF pins the pre-enqueue check local: auto placement would ship it to a real pool node.
        ...process.env, KOVO_TSC_CACHE_DIR: join(dir, 'none'), KOVO_POOL_OFF: '1',
        JOB_NAME: 'pulled', JOB_EXIT: '0', JOB_LOG: log, JOB_NODE: 'kovo-worker-1',
      },
      stderr: { write: (c: string) => ((err += c), true) },
      spawnSync: fakeOxfmt('lib/x.ts', seen),
    })
    assert.match(err, /PRE_GATE_OXFMT job=pulled fixed=1/)
    assert.doesNotMatch(err, /reason=no-worktree/)
    assert.equal(git(repo, 'log', '-1', '--format=%s', 'agents/pulled'), MSG)
    assert.equal(git(repo, 'show', 'agents/pulled:lib/x.ts'), 'export const x = 1')
    const worktrees = git(repo, 'worktree', 'list', '--porcelain').split('\n').filter(l => l.startsWith('worktree '))
    assert.equal(worktrees.length, 1, 'scratch worktree removed')
  })
})
