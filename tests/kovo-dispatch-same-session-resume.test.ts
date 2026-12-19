/**
 * Same-conversation worker resume (kovo-dispatch-resume.mts): the dispatch job ledger records the worker session
 * `(sessionId, node, worktreePath)`, a merge-gate / pre-enqueue / merge-conflict repair resumes THAT session with the
 * structured failure brief as its next turn, a missing / expired session is a typed `session_gone` (or
 * `node_unreachable`) that logs REPAIR_RESUME_FALLBACK before a fresh repair, and the dispatcher's terminal settle
 * removes the transcript (plus a landed job's clean worktree). Temp git repo + KOVO_STATE_DIR + CLAUDE_CONFIG_DIR.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  createWorkerSessionTracker,
  openWorkerExecSession,
} from '../scripts/lib/kovo-dispatch-resume.mts'

// kovo-dispatch-dag.mjs ships no .d.ts: load it untyped (same pattern as the other auto-repair tests).
const { runAutoRepair } = (await import(
  new URL('../scripts/lib/kovo-dispatch-dag.mjs', import.meta.url).href
)) as Record<string, any>

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const CLAUDE_ARGS = [
  '-p',
  '--permission-mode',
  'bypassPermissions',
  '--no-session-persistence',
  '--model',
  'opus',
]
const CLAUDE_TAIL = ['--output-format', 'stream-json', '--verbose']
const claudeArgs = () => [...CLAUDE_ARGS, ...CLAUDE_TAIL]

function fixture() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-sess-resume-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = (cwd: string, ...a: string[]) =>
    execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  const base = git(repo, 'rev-parse', 'HEAD')
  const wt = join(root, 'worktrees', 's')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/s', wt, base)
  const env = {
    KOVO_STATE_DIR: join(root, 'state'),
    CLAUDE_CONFIG_DIR: join(root, 'claude'),
    HOME: root,
  }
  const runGit = (cwd: string, args: readonly string[]) => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8' })
    return { code: r.status ?? 1, stdout: r.stdout ?? '', stderr: r.stderr ?? '' }
  }
  return { root, repo, wt, base, env, git, runGit }
}

type Fx = ReturnType<typeof fixture>
const ledger = (fx: Fx) =>
  JSON.parse(readFileSync(join(fx.env.KOVO_STATE_DIR, 'dispatch-jobs', 's.json'), 'utf8'))

function tracker(fx: Fx, said: string[], localDisabled = false) {
  return createWorkerSessionTracker({
    env: fx.env,
    git: fx.runGit,
    say: l => said.push(l),
    isLocalCliModel: m => m.startsWith('sol'),
    localDisabled: () => localDisabled,
    abortExit: 130,
  })
}

const planOf = (fx: Fx, extra: Record<string, unknown> = {}) => ({
  repoRoot: fx.repo,
  jobs: [
    {
      stream: 's',
      mode: 'implement',
      model: 'opus',
      branch: 'agents/s',
      autoMerge: { cmd: 'x' },
      baseSha: fx.base,
      local: { worktree: fx.wt },
      runBatchJob: { cmd: 'exec node scripts/kovo-dispatch.mjs worker-exec' },
      ...extra,
    },
  ],
})

/** Run worker-exec's seam the way runWorkerExec does: one claude spawn in the worktree, then the job-log marker. */
function runWorker(fx: Fx, sessionEnv: string, spawned: string[][]) {
  const s = openWorkerExecSession({
    implement: true,
    remote: false,
    claude: true,
    env: { ...fx.env, KOVO_JOB_SESSION: sessionEnv },
    node: 'local',
    worktree: fx.wt,
  })
  const spawn = s.wrap((_c, args) => spawned.push([...args]))
  spawn('claude', claudeArgs(), { cwd: fx.wt, env: fx.env })
  const log = join(fx.root, `job-${spawned.length}.log`)
  writeFileSync(log, `noise\n${s.marker()}\n[kovo-dispatch] DONE status=ok\n`)
  return log
}

const sessionEnvOf = (cmd: string) =>
  /KOVO_JOB_SESSION=((?:fresh|resume):[0-9a-f-]+);/.exec(cmd)?.[1] ?? ''

describe('worker-exec session seam', () => {
  it('a fresh session swaps --no-session-persistence for --session-id; a re-spawn of a persisted transcript resumes it', () => {
    const fx = fixture()
    const sid = '0f8fad5b-d9cb-469f-a165-70867728950e'
    const spawned: string[][] = []
    const s = openWorkerExecSession({
      implement: true,
      remote: false,
      claude: true,
      env: { ...fx.env, KOVO_JOB_SESSION: `fresh:${sid}` },
      node: 'local',
      worktree: fx.wt,
    })
    const spawn = s.wrap((_c, args) => spawned.push([...args]))
    spawn('git', ['status'], { cwd: fx.wt })
    assert.equal(s.marker(), null, 'no claude spawn yet: no session to report')
    spawn('claude', claudeArgs(), { cwd: fx.wt, env: fx.env })
    assert.deepEqual(spawned[0], ['status'], 'non-claude spawns are untouched')
    assert.ok(!spawned[1].includes('--no-session-persistence'))
    assert.deepEqual(spawned[1].slice(3, 5), ['--session-id', sid])
    const facts = JSON.parse(
      Buffer.from(String(s.marker()).split('b64=')[1], 'base64').toString('utf8'),
    )
    assert.equal(facts.sessionId, sid)
    assert.equal(facts.worktreePath, fx.wt)
    mkdirSync(dirname(facts.sessionFile), { recursive: true })
    writeFileSync(facts.sessionFile, '{}\n')
    spawn('claude', claudeArgs(), { cwd: fx.wt, env: fx.env }) // dispatch-worker transient retry
    assert.deepEqual(spawned[2].slice(3, 5), ['--resume', sid])
  })

  it('remote / codex / unexported runs keep --no-session-persistence; a malformed session env fails closed', () => {
    const fx = fixture()
    const base = { implement: true, remote: false, claude: true, node: 'local', worktree: fx.wt }
    const sessEnv = { ...fx.env, KOVO_JOB_SESSION: 'fresh:0f8fad5b-d9cb-469f-a165-70867728950e' }
    for (const s of [
      openWorkerExecSession({ ...base, remote: true, env: sessEnv }),
      openWorkerExecSession({ ...base, claude: false, env: sessEnv }),
      openWorkerExecSession({ ...base, env: fx.env }),
    ]) {
      const seen: string[][] = []
      s.wrap((_c, a) => seen.push([...a]))('claude', claudeArgs(), { cwd: fx.wt })
      assert.ok(seen[0].includes('--no-session-persistence'))
      assert.equal(s.marker(), null)
    }
    assert.throws(() =>
      openWorkerExecSession({ ...base, env: { ...fx.env, KOVO_JOB_SESSION: 'fresh:nope' } }),
    )
    const s = openWorkerExecSession({ ...base, env: sessEnv })
    const noFlag = claudeArgs().filter(a => a !== '--no-session-persistence')
    assert.throws(
      () => s.wrap(() => null)('claude', noFlag, { cwd: fx.wt }),
      /no-session-persistence/,
    )
  })
})

describe('dispatch job ledger + repair resume', () => {
  it('ledgers (sessionId, node, worktreePath) and resumes that session for a merge-conflict repair', async () => {
    const fx = fixture()
    const said: string[] = []
    const t = tracker(fx, said)
    const plan = planOf(fx)
    t.arm(plan)
    assert.equal(ledger(fx).state.kind, 'running')
    assert.equal(ledger(fx).pid, process.pid)
    const fresh = sessionEnvOf(plan.jobs[0].runBatchJob.cmd)
    assert.match(fresh, /^fresh:/)
    assert.match(
      plan.jobs[0].runBatchJob.cmd,
      /KOVO_POOL_REMOTE:-0\}" != 1 \]/,
      'the session line is local-only',
    )
    const spawned: string[][] = []
    const log = runWorker(fx, fresh, spawned)
    t.observe({ name: 's', node: 'local', logPath: log })
    const rec = ledger(fx)
    const sid = fresh.slice('fresh:'.length)
    assert.deepEqual(
      [rec.session.sessionId, rec.session.node, rec.session.worktreePath],
      [sid, 'local', fx.wt],
    )
    mkdirSync(dirname(rec.session.sessionFile), { recursive: true })
    writeFileSync(rec.session.sessionFile, '{"type":"user"}\n') // claude persisted the conversation

    // The real hot-resume loop: a merge-conflict bounce re-dispatches through the tracker.
    const conflict =
      'merge-stream: CONFLICT agents/s\nCONFLICT (content): Merge conflict in scripts/x.mts'
    const row = {
      stream: 's',
      branch: 'agents/s',
      mode: 'implement',
      model: 'opus',
      exit: 1,
      detail: 'merge-failed',
      merge: {
        exit: 1,
        status: 'CONFLICT',
        line: 'merge-stream: CONFLICT agents/s',
        summary: conflict,
      },
    }
    const dispatched: { prompt: string; opts: { pool?: string }; session: unknown; cmd: string }[] =
      []
    const out = await runAutoRepair(row, {
      attempts: 1,
      rebase: async () => ({
        ok: false,
        conflict: true,
        note: 'rebase onto main conflicts in: scripts/x.mts',
      }),
      remerge: async () => assert.fail('a conflict that does not rebase is a worker repair'),
      redispatch: async (_r: unknown, prompt: string) => {
        const { opts, session } = t.repair({ jobs: [{ stream: 's' }], pool: 'auto' })
        const repairPlan = t.pin(planOf(fx, { autoMerge: null }), session) // opus-style repair: no auto-merge
        t.arm(repairPlan)
        dispatched.push({ prompt, opts, session, cmd: repairPlan.jobs[0].runBatchJob.cmd })
        return {
          exit: 0,
          detail: null,
          merge: { exit: 0, status: 'MERGED', line: 'merge-train: MERGED' },
        }
      },
      reformat: async () => null,
      kernelScope: { touchesKernel: false },
      branchFiles: () => ({ kind: 'known', files: ['scripts/x.mts'] }),
      mainRedLocked: () => false,
      say: (l: string) => said.push(l),
    })
    assert.equal(out.exit, 0)
    assert.equal(dispatched.length, 1)
    const d = dispatched[0]
    assert.deepEqual(d.session, { kind: 'resume', sessionId: sid })
    assert.equal(d.opts.pool, 'local', 'the session lives on this host: the repair is pinned to it')
    assert.equal(sessionEnvOf(d.cmd), `resume:${sid}`)
    assert.match(
      d.prompt,
      /Merge conflict in scripts\/x\.mts/,
      'the structured failure log is the next turn',
    )
    assert.ok(
      said.some(l =>
        l.includes(`REPAIR_RESUME_SESSION job=s session=${sid} node=local worktree=${fx.wt}`),
      ),
    )
    assert.ok(!said.some(l => l.includes('REPAIR_RESUME_FALLBACK')), said.join('\n'))
    assert.equal(ledger(fx).session.sessionId, sid, 'the resumed run keeps the ledgered session')
    const resumed: string[][] = []
    runWorker(fx, sessionEnvOf(d.cmd), resumed)
    assert.deepEqual(resumed[0].slice(3, 5), ['--resume', sid])
  })

  it('an expired transcript is a typed session_gone: REPAIR_RESUME_FALLBACK, then an explicit fresh repair', () => {
    const fx = fixture()
    const said: string[] = []
    const t = tracker(fx, said)
    const plan = planOf(fx)
    t.arm(plan)
    t.observe({
      name: 's',
      node: 'local',
      logPath: runWorker(fx, sessionEnvOf(plan.jobs[0].runBatchJob.cmd), []),
    })
    const o = { jobs: [{ stream: 's' }], pool: 'auto' }
    const r = t.repair(o) // the transcript was never written (expired / pruned)
    assert.equal(r.session, null)
    assert.equal(r.opts, o, 'the fresh repair keeps its normal placement')
    const line = said.find(l => l.includes('REPAIR_RESUME_FALLBACK'))
    assert.match(
      String(line),
      /REPAIR_RESUME_FALLBACK job=s reason=session_gone detail=".*transcript .* is gone"/,
    )
    const repairPlan = t.pin(planOf(fx), r.session)
    t.arm(repairPlan)
    assert.match(
      sessionEnvOf(repairPlan.jobs[0].runBatchJob.cmd),
      /^fresh:/,
      'a NEW session, minted explicitly',
    )
  })

  it('a remote worker kept no session, and a disabled local node is node_unreachable', () => {
    const fx = fixture()
    const said: string[] = []
    const t = tracker(fx, said)
    t.arm(planOf(fx))
    const log = join(fx.root, 'remote.log')
    writeFileSync(log, '[kovo-dispatch] DONE status=failed\n') // remote worker-exec never exports a session
    t.observe({ name: 's', node: 'kovo-worker-2', logPath: log })
    assert.equal(ledger(fx).node, 'kovo-worker-2')
    assert.equal(ledger(fx).session, null)
    t.repair({ jobs: [{ stream: 's' }] })
    assert.match(
      said.join('\n'),
      /REPAIR_RESUME_FALLBACK job=s reason=session_gone detail=".*kept no session/,
    )

    const fx2 = fixture()
    const said2: string[] = []
    const t2 = tracker(fx2, said2, true)
    const plan = planOf(fx2)
    t2.arm(plan)
    t2.observe({
      name: 's',
      node: 'local',
      logPath: runWorker(fx2, sessionEnvOf(plan.jobs[0].runBatchJob.cmd), []),
    })
    t2.repair({ jobs: [{ stream: 's' }] })
    assert.match(said2.join('\n'), /REPAIR_RESUME_FALLBACK job=s reason=node_unreachable /)
  })
})

describe('terminal cleanup', () => {
  function ranSession(fx: Fx, t: ReturnType<typeof tracker>) {
    const plan = planOf(fx)
    t.arm(plan)
    t.observe({
      name: 's',
      node: 'local',
      logPath: runWorker(fx, sessionEnvOf(plan.jobs[0].runBatchJob.cmd), []),
    })
    const file = ledger(fx).session.sessionFile
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, '{}\n')
    return file
  }

  it('the worktree and transcript live until the branch lands, then both are removed', () => {
    const fx = fixture()
    const said: string[] = []
    const t = tracker(fx, said)
    const file = ranSession(fx, t)
    writeFileSync(join(fx.wt, 'feature.txt'), 'y\n')
    fx.git(fx.wt, 'add', '-A')
    fx.git(fx.wt, 'commit', '-q', '-m', 'feature')
    assert.ok(existsSync(fx.wt) && existsSync(file), 'kept while the merge is pending')
    fx.git(fx.repo, 'merge', '-q', '--no-ff', '-m', 'Merge agents/s', 'agents/s')
    t.settled([{ stream: 's', exit: 0, detail: null }])
    t.close()
    assert.equal(ledger(fx).state.kind, 'landed')
    assert.ok(!existsSync(file), 'transcript removed')
    assert.ok(!existsSync(fx.wt), 'landed worktree removed')
    assert.ok(
      said.some(l =>
        l.includes('WORKER_SESSION_CLOSED job=s state=landed session=removed worktree="removed"'),
      ),
    )
  })

  it('a terminal failure drops the transcript but keeps the worktree (WIP / handoff) and ledgers the reason', () => {
    const fx = fixture()
    const said: string[] = []
    const t = tracker(fx, said)
    const file = ranSession(fx, t)
    t.settled([{ stream: 's', exit: 1, detail: 'merge-failed' }])
    t.close()
    assert.deepEqual(ledger(fx).state, { kind: 'failed', reason: 'merge-failed' })
    assert.ok(!existsSync(file))
    assert.ok(existsSync(fx.wt))
  })
})
