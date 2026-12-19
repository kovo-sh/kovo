/**
 * kovo-dispatch refuses a deferred merge when the job's local worktree is dirty, and says why in the dispatch
 * log (MERGE_REFUSED_DIRTY job=<stream> paths=<porcelain paths>) instead of only in the summary table. The
 * merge is still refused (never auto-cleaned). Hermetic: temp git repos, stub run-batch, a real dirty worktree.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const kd = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')).href)

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const gitIn = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

describe('kovo-dispatch dirty-worktree refusal', () => {
  it('logs MERGE_REFUSED_DIRTY with the porcelain paths and never enqueues', async () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dirty-wt-')))
    roots.push(root)
    const repo = join(root, 'repo')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    gitIn(repo, 'init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
    gitIn(repo, 'add', '-A')
    gitIn(repo, 'commit', '-q', '-m', 'init')
    gitIn(repo, 'branch', 'agents/fx')
    const brief = join(root, 'brief.md')
    writeFileSync(brief, 'Wire the option through the parser and cover it with a test.\n')

    const enqueued: string[] = []
    const mergeTrain = {
      async enqueue(branch: string) {
        enqueued.push(branch)
        return { exit: 0, status: 'LANDED', line: `merge-train: LANDED ${branch}` }
      },
      resume: () => null,
    }
    const runBatch = async (opts: { onJobDone: string; jobs: Array<{ name: string }> }) => {
      const ctxFile = /--ctx '([^']+)'/.exec(opts.onJobDone)![1]!
      const { resultsDir, jobs } = JSON.parse(readFileSync(ctxFile, 'utf8'))
      for (const j of opts.jobs) {
        // The finished job left untracked leftovers (e.g. a leaked test fixture) in its worktree.
        const wt = jobs[j.name].localWorktree as string
        mkdirSync(join(wt, '.kovo-queue-sigterm-abc'), { recursive: true })
        gitIn(wt, 'init', '-q', '-b', 'agents/fx')
        writeFileSync(join(wt, '.kovo-queue-sigterm-abc', 'leak'), 'x\n')
        const result = {
          schema: 'kovo.job-done/v1',
          stream: j.name,
          node: 'local',
          exit: 0,
          detail: null,
          out: null,
          merge: null,
          worktree: null,
          handoffPath: null,
          mergePending: true,
        }
        writeFileSync(join(resultsDir, `${j.name}.json`), JSON.stringify(result))
      }
      return {
        jobs: opts.jobs.map(j => ({ name: j.name, exit: 0, logPath: join(root, 'job.log') })),
      }
    }
    let err = ''
    const code = await kd.runKovoDispatch(['--stream', 'fx', '--prompt-file', brief], {
      env: {
        ...process.env,
        KOVO_POOL_OFF: '1',
        CI: '',
        KOVO_STATE_DIR: join(root, 'state'),
        KOVO_GATE_STATE_DIR: join(root, 'state'),
      },
      cwd: repo,
      runBatch,
      mergeTrain,
      stdout: { write: () => true },
      stderr: { write: (c: string) => ((err += c), true) },
    })
    assert.notEqual(code, 0, 'a dirty worktree keeps refusing the merge')
    assert.deepEqual(enqueued, [], 'the branch is never enqueued')
    assert.match(
      err,
      /\[kovo-dispatch\] MERGE_REFUSED_DIRTY job=fx paths=\.kovo-queue-sigterm-abc\//,
      err,
    )
  })
})
