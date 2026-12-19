/**
 * kovo-dispatch.mjs: one declarative cluster dispatcher (single job + --dag) composing run-batch
 * (pool-scheduler placement for EVERY job), pool-scheduler remote-exec (git bundle transport), and
 * dispatch-worker (pinned-model watchdog). Hermetic: temp git repos, no SSH, no model calls.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

type Fn = (...args: any[]) => any
const mergeResults = (await import(new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href)) as Record<string, Fn>
const mergeSpawn = (await import(new URL('../scripts/lib/kovo-dispatch-merge-spawn.mts', import.meta.url).href)) as Record<string, Fn>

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

/** Temp repo `<root>/repo` (+ `<root>/worktrees`) with scripts/kovo-dispatch.mjs committed in HEAD. */
function makeRepo() {
  const root = tmp()
  const repo = join(root, 'repo')
  mkdirSync(repo)
  makeFixtureRepo('empty-main', { repo })
  writeFileSync(join(repo, 'README.md'), 'x\n')
  mkdirSync(join(repo, 'scripts'))
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Map the module graph and report the seams.\n')
  return { root, repo, head: git(repo, 'rev-parse', 'HEAD'), brief: join(root, 'brief.md') }
}

/**
 * The CLI in-process (its exported `main`, no node boot) in its own host sandbox (hermetic-host-env.ts): it never
 * reads the operator's pool registry / drum / quota state, never relays to a coordinator (`KOVO_*` is dropped) and
 * never writes its dispatch log under the real home.
 */
async function cli(args: string[], { cwd = REPO_ROOT, env = {} }: { cwd?: string; env?: Record<string, string> } = {}) {
  return runKovoDispatchCli(args, { cwd, env: hermeticHostEnv(tmp('kovo-dispatch-host-'), { CI: '', ...env }) })
}

async function dryRun(args: string[], cwd: string) {
  const r = await cli([...args, '--dry-run', '--json'], { cwd })
  assert.equal(r.code, 0, r.stderr)
  return JSON.parse(r.stdout)
}

// Every case owns its temp repo / state dir / merge lock (no process.env writes), so the describes overlap too.
describe('kovo-dispatch', { concurrency: true }, () => {
describe('kovo-dispatch CLI', { concurrency: true }, () => {
  it('usage errors exit 2', async () => {
    const { repo, brief } = makeRepo()
    const [bare, haiku, badName, out] = await Promise.all([
      cli(['--stream', 's'], { cwd: repo }),
      cli(['--stream', 's', '--prompt-file', brief, '--model', 'haiku'], { cwd: repo }),
      cli(['--stream', 'bad name', '--prompt-file', brief], { cwd: repo }),
      cli(['--stream', 's', '--prompt-file', brief, '--out', 'x.md'], { cwd: repo }),
    ])
    assert.equal(bare.code, 2)
    assert.equal(haiku.code, 2)
    assert.equal(badName.code, 2)
    assert.equal(out.code, 2, '--out is research/review only')
  })

  it('single implement job (opus): branch, worktree, remote bundle + forced pull-back, pool placement', async () => {
    const { root, repo, head, brief } = makeRepo()
    const plan = await dryRun(['--stream', 'feat-x', '--prompt-file', brief], repo)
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
})

describe('kovo-dispatch merge helpers', { concurrency: true }, () => {
  it('runRepairMerge: merge-stream.sh by default; requireBatch -> ONE locked merge-batch.mjs, fail closed when missing', async () => {
    const dir = tmp()
    const lockDir = join(dir, 'merge.lock')
    const calls: string[][] = []
    const lines: string[] = []
    const batchJson = JSON.stringify({ results: [{ branch: 'agents/b', status: 'GATE_FAILED', sha: 'b'.repeat(40), note: 'seam gate' }] })
    const spawn = (cmd: string, args: string[]) => {
      calls.push([cmd, ...args])
      // merge-batch.mjs runs under the repo-wide lock; merge-stream.sh takes it itself only to land (BH7-06)
      assert.equal(existsSync(lockDir), args[0] === 'scripts/merge-batch.mjs', 'outer lock only around merge-batch.mjs')
      if (args[0] === 'scripts/merge-batch.mjs') return { status: 1, stdout: `${batchJson}\n`, stderr: '' }
      return { status: 0, stdout: `merge-stream: PASS (${args[1]})\n`, stderr: '' }
    }
    const base = { repoRoot: dir, lockDir, env: {}, spawn, say: (l: string) => lines.push(l), exists: () => true }

    const single = await mergeSpawn.runRepairMerge('agents/a', base)
    assert.deepEqual(calls, [['bash', 'scripts/merge-stream.sh', 'agents/a', '--remote-gate', 'auto']])
    assert.deepEqual(single, { exit: 0, status: 'PASS', line: 'merge-stream: PASS (agents/a)' })

    calls.length = 0
    const batch = await mergeSpawn.runRepairMerge('agents/b', { ...base, requireBatch: true })
    const batchCmd = [process.execPath, 'scripts/merge-batch.mjs', 'agents/b', '--remote-gate', 'auto', '--json']
    assert.deepEqual(calls, [batchCmd], 'exactly ONE merge-batch run')
    assert.deepEqual([batch.exit, batch.status], [1, 'GATE_FAILED'])
    assert.match(batch.line, /merge-batch: GATE_FAILED agents\/b bbbbbbbb — seam gate/)
    assert.ok(!existsSync(lockDir), 'lock released')
    assert.ok(lines.some((l) => /MERGE_BATCH_DONE exit=1 landed=0\/1/.test(l)))

    calls.length = 0
    lines.length = 0
    const missing = await mergeSpawn.runRepairMerge('agents/b', { ...base, requireBatch: true, exists: () => false })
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
})
