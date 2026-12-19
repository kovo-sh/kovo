/**
 * A DAG job's declared `resliceOf` must reach the merge-train ticket: normalizeJob -> buildJobPlan -> executePlan's
 * jobCtx -> mergeTrain.enqueue(ticket.resliceOf) -> enqueueBranch -> declaredSlice. The jobCtx hop once dropped the
 * field, so every DAG re-slice enqueued `resliceOf: null`, got no `slice` stamp and never retired its older slices.
 * Hermetic: temp git repo, runKovoDispatch with a stub run-batch, and a merge train backed by the real enqueueBranch
 * on a temp queue file.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const kd = await load('scripts/kovo-dispatch.mjs')
const mtq = await load('scripts/lib/merge-train-queue.mjs')

type Rec = Record<string, unknown>
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const cliEnv = { ...process.env, KOVO_POOL_OFF: '1', CI: '' }

async function dispatchDag(job: Rec) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dag-reslice-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'Re-slice the stream and cover it with a test.\n')
  const manifest = join(root, 'dag.json')
  writeFileSync(manifest, JSON.stringify([{ promptFile: brief, ...job }]))
  const stream = String(job.stream)
  const branch = `agents/${stream}`
  git('branch', branch)
  const sha = git('rev-parse', branch)
  const queue = join(root, 'state', 'merge-train-queue.json')
  mkdirSync(dirname(queue), { recursive: true })
  // The older slice of the base stream is already queued; a declared re-slice must retire it.
  mtq.enqueueBranch({ branch: 'agents/foo', sha: 'a'.repeat(40) }, { file: queue })
  const tickets: Rec[] = []
  const mergeTrain = {
    async enqueue(b: string, t: { stream: string; priority?: string; resliceOf?: string | null }) {
      tickets.push({ branch: b, ...t })
      mtq.enqueueBranch(
        { branch: b, sha, stream: t.stream, priority: t.priority, resliceOf: t.resliceOf ?? null },
        { file: queue },
      )
      return { exit: 0, status: 'LANDED', line: `merge-train: LANDED ${b}` }
    },
    remerge: async () => assert.fail('no re-merge expected'),
  }
  const runBatch = async (opts: { onJobDone: string; jobs: Array<{ name: string }> }) => {
    const ctxFile = /--ctx '([^']+)'/.exec(opts.onJobDone)![1]!
    const { resultsDir } = JSON.parse(readFileSync(ctxFile, 'utf8'))
    for (const j of opts.jobs) {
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
    return { jobs: opts.jobs.map(j => ({ name: j.name, exit: 0, logPath: join(root, 'job.log') })) }
  }
  let err = ''
  // The seeded older slice is a queued ticket with no landings (a stalled train): this case pins the ticket, not
  // merge-train backpressure admission, so it runs with the operator exemption instead of parking.
  const code = await kd.runKovoDispatch(['--dag', manifest, '--critical-reason', 'merge-infra'], {
    env: {
      ...cliEnv,
      KOVO_STATE_DIR: join(root, 'state'),
      KOVO_GATE_STATE_DIR: join(root, 'state'),
    },
    cwd: repo,
    runBatch,
    mergeTrain,
    rebaseStream: () => ({ ok: true, conflict: false, note: 'rebased' }),
    leaseTouchedFiles: () => [],
    stdout: { write: () => true },
    stderr: { write: (c: string) => ((err += c), true) },
  })
  assert.equal(code, 0, err)
  const entries = mtq.readQueue(queue).entries as Array<Rec & { branch: string }>
  return { tickets, entry: (b: string) => entries.find(e => e.branch === b) }
}

describe('kovo-dispatch DAG resliceOf -> merge-train ticket', () => {
  it('a declared DAG re-slice enqueues with resliceOf, gets its slice stamp and retires the older slice', async () => {
    const { tickets, entry } = await dispatchDag({ stream: 'foo-r2', resliceOf: 'foo' })
    assert.equal(tickets.length, 1)
    assert.equal(tickets[0]!.resliceOf, 'foo')
    assert.deepEqual(entry('agents/foo-r2')!.slice, { base: 'foo', n: 2 })
    assert.equal(entry('agents/foo')!.state, 'superseded', 'the older slice is retired')
  })

  it('a job without resliceOf enqueues with resliceOf null and retires nothing', async () => {
    const { tickets, entry } = await dispatchDag({ stream: 'foo-r2' })
    assert.equal(tickets[0]!.resliceOf, null)
    assert.equal(entry('agents/foo-r2')!.slice, null)
    assert.equal(entry('agents/foo')!.state, 'queued')
  })
})
