/**
 * JOB_DONE_HOOK_FAILED on remote jobs (2026-12-11/12: 13 clean remote branches never merged).
 *
 * The remote job-done hook threw in its pre-enqueue scratch checkout (`git worktree add` failed; git's stderr was
 * dropped), so no result file was written and the dispatcher settled a committed branch as a dead end. Guards:
 *   1. settle: a hook-less, clean auto-merge job whose branch moved past its planned tip (the REMOTE_PULL) and is
 *      not on main is enqueued on the merge train (`JOB_DONE_HOOK_RECOVERED_ENQUEUE`, priority kept, preflight
 *      re-run, ledger row kept); a tip already on main, or one with no own content (it only merged main in: the
 *      same empty-implement-branch check job-done runs), is not;
 *   2. the real job-done hook reports a failing scratch `git worktree` with git's own exit + stderr;
 *   3. run-batch says which hook it reaps after the drain window instead of dropping it silently.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { checkPerfBudget } from './helpers/perf-budget.ts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const cli = await load('scripts/kovo-dispatch.mjs')
const batch = await load('scripts/run-batch.mjs')

const tempDir = (t: { after: (fn: () => void) => void }) => {
  const dir = mkdtempSync(join(tmpdir(), 'jdh-remote-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function fixtureRepo(root: string) {
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const g = (...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      encoding: 'utf8',
    }).trim()
  g('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  // The recovered tip passes the job-done kernel-manifest guard first (an unreadable manifest fails closed).
  const manifest = { files: ['src/server/kernel/oracle.ts'] }
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), JSON.stringify(manifest))
  g('add', '-A')
  g('commit', '-q', '-m', 'init')
  return { repo, g }
}

/** A commit adding own content on top of `parent` (never checked out), like the bundle REMOTE_PULL fetches. */
function remoteCommit(repo: string, parent: string, msg: string) {
  const git = (input: string, ...a: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      encoding: 'utf8',
      input,
    }).trim()
  const blob = git(`${msg}\n`, 'hash-object', '-w', '--stdin')
  const entries = git('', 'ls-tree', `${parent}^{tree}`)
  const tree = git(`${entries}\n100644 blob ${blob}\t${msg.replace(/\W+/g, '-')}.txt\n`, 'mktree')
  return git('', 'commit-tree', tree, '-p', parent, '-m', msg)
}

async function dispatchRemoteJob(root: string, repo: string, onRun: () => void) {
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'do the thing\n')
  const state = join(root, 'state')
  const env = {
    ...process.env,
    KOVO_POOL_OFF: '',
    CI: '',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  const enqueued: Array<[string, Rec]> = []
  let err = ''
  const code = await cli.runKovoDispatch(
    [
      '--stream',
      'rec',
      '--prompt-file',
      brief,
      '--auto-merge',
      '--merge-priority',
      'critical',
      '--pool',
      'local',
    ],
    {
      cwd: repo,
      env,
      loadPoolConfig: () => [],
      // Fake batch: the remote job exits 0 after its commit is pulled back; its job-done hook left no result.
      runBatch: async (opts: Rec) => {
        onRun()
        return {
          jobs: opts.jobs.map((j: Rec) => ({
            name: j.name,
            exit: 0,
            node: 'kovo-worker-3',
            logPath: join(root, 'none.log'),
            endedAt: 1,
          })),
        }
      },
      mergeTrain: {
        enqueue: async (branch: string, ticket: Rec) => {
          enqueued.push([branch, ticket])
          return { exit: 0, status: 'MERGED', line: `merge-train: MERGED ${branch}` }
        },
        resume: () => null,
      },
      stdout: { write: () => true },
      stderr: { write: (c: string) => ((err += c), true) },
    },
  )
  const ledger = join(state, 'job-done-hook-failures.jsonl')
  const rows = existsSync(ledger)
    ? readFileSync(ledger, 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as Rec)
    : []
  return { code, err, enqueued, rows }
}

describe('JOB_DONE_HOOK_FAILED safety net (remote-job path)', () => {
  test('a pulled-back committed tip is enqueued with its merge priority; the ledger row stays', async t => {
    const root = tempDir(t)
    const { repo, g } = fixtureRepo(root)
    g('branch', 'agents/rec')
    const main = g('rev-parse', 'main')
    let pulled = ''
    const r = await dispatchRemoteJob(root, repo, () => {
      pulled = remoteCommit(repo, main, 'remote work')
      g('update-ref', 'refs/heads/agents/rec', pulled)
    })
    assert.match(r.err, /JOB_DONE_HOOK_FAILED job=rec \(no result; merge did not run\)/)
    assert.match(
      r.err,
      new RegExp(
        `JOB_DONE_HOOK_RECOVERED_ENQUEUE job=rec branch=agents/rec sha=${pulled.slice(0, 12)} node=kovo-worker-3 priority=critical`,
      ),
    )
    assert.equal(r.enqueued.length, 1, r.err)
    const [branch, ticket] = r.enqueued[0]
    assert.equal(branch, 'agents/rec')
    assert.equal(ticket.priority, 'critical')
    assert.equal(
      ticket.preflightVerified,
      false,
      'no hook = no verified preflight: the train re-runs it',
    )
    assert.deepEqual(
      r.rows.map(x => [x.stream, x.branch, x.sha, x.node, x.skipped]),
      [['rec', 'agents/rec', pulled, 'kovo-worker-3', 'merge']],
    )
    assert.equal(r.code, 0, r.err)
  })

  test('a tip already contained in main is not enqueued (fails closed as before)', async t => {
    const root = tempDir(t)
    const { repo, g } = fixtureRepo(root)
    g('branch', 'agents/rec')
    const r = await dispatchRemoteJob(root, repo, () => {
      const landed = remoteCommit(repo, g('rev-parse', 'main'), 'already landed')
      g('update-ref', 'refs/heads/main', landed)
      g('update-ref', 'refs/heads/agents/rec', landed)
    })
    assert.match(
      r.err,
      /JOB_DONE_HOOK_RECOVERY_SKIPPED job=rec branch=agents\/rec sha=\w+ node=kovo-worker-3 reason=on-main/,
    )
    assert.equal(r.enqueued.length, 0)
    assert.equal(r.rows.length, 1)
    assert.equal(r.code, 1)
  })

  test('a pulled-back tip that only merged main in has no own content: not enqueued (job-done content check)', async t => {
    const root = tempDir(t)
    const { repo, g } = fixtureRepo(root)
    g('branch', 'agents/rec')
    const r = await dispatchRemoteJob(root, repo, () => {
      const start = g('rev-parse', 'main')
      const moved = remoteCommit(repo, start, 'main moved on')
      g('update-ref', 'refs/heads/main', moved)
      // Moved past its start tip and not contained in main, yet its tree is main's: an empty branch.
      const merge = g(
        'commit-tree',
        `${moved}^{tree}`,
        '-p',
        start,
        '-p',
        moved,
        '-m',
        'merge main',
      )
      g('update-ref', 'refs/heads/agents/rec', merge)
    })
    assert.match(
      r.err,
      /JOB_DONE_HOOK_RECOVERY_SKIPPED job=rec branch=agents\/rec sha=\w+ node=kovo-worker-3 reason=no-commits/,
    )
    assert.equal(
      r.enqueued.length,
      0,
      'an empty branch never reaches the train to settle as a no-op landing',
    )
    assert.equal(r.rows.length, 1, 'the JOB_DONE_HOOK_FAILED ledger row stays')
    assert.equal(r.code, 1)
  })
})

describe('job-done (real process) never erases a failing scratch git worktree', () => {
  test('the scratch checkout failure carries git exit + stderr into the hook log', t => {
    const root = tempDir(t)
    const { repo, g } = fixtureRepo(root)
    const base = g('rev-parse', 'main')
    g('checkout', '-q', '-b', 'agents/wt') // the branch is checked out: a scratch `worktree add` of it must fail
    // Give the branch its own content so the hook reaches the scratch checkout.
    writeFileSync(join(repo, 'work.txt'), 'work\n')
    g('add', 'work.txt')
    g('commit', '-q', '-m', 'work')
    const resultsDir = join(root, 'results')
    mkdirSync(resultsDir)
    const job = {
      stream: 'wt',
      mode: 'implement',
      branch: 'agents/wt',
      baseSha: base,
      localWorktree: join(root, 'gone'),
      out: null,
      autoMerge: true,
      deferMerge: true,
      noPreEnqueueCheck: true,
      postJobPool: 'local',
    }
    const ctx = join(root, 'ctx.json')
    writeFileSync(
      ctx,
      JSON.stringify({ repoRoot: repo, external: true, resultsDir, jobs: { wt: job } }),
    )
    const r = spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs'), 'job-done', '--ctx', ctx],
      {
        cwd: repo,
        encoding: 'utf8',
        timeout: 20_000,
        env: {
          ...process.env,
          JOB_NAME: 'wt',
          JOB_EXIT: '0',
          JOB_LOG: '',
          JOB_NODE: 'kovo-worker-1',
          KOVO_STATE_DIR: join(root, 'state'),
        },
      },
    )
    assert.match(
      r.stderr,
      /GIT_WORKTREE_FAILED job=wt cmd="git worktree add --quiet \S+ agents\/wt" exit=\d+ stderr=fatal: .*agents\/wt/,
      `${r.stdout}\n${r.stderr}`,
    )
  })
})

describe('run-batch hook drain', () => {
  test('a hook still running after the drain window is named before it is reaped', async t => {
    const logDir = tempDir(t)
    const opts = batch.parseArgs([
      '--log-dir',
      logDir,
      '--on-job-done',
      'sleep 30',
      '--job',
      'slowhook=true',
    ])
    let err = ''
    const started = Date.now()
    await batch.runBatch(opts, {
      stdout: { write: () => true },
      stderr: { write: (c: string | Buffer) => ((err += String(c)), true) },
      signalTarget: new EventEmitter(),
      killGraceMs: 200,
      hookDrainMs: 200,
    })
    assert.match(err, /\[run-batch\] HOOK_DRAIN_TIMEOUT job=slowhook drain_ms=200 \(reaping\)/)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'slow-hook-reap',
      ms: Date.now() - started,
      budgetMs: 4000,
    })
  })
})
