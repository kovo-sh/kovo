/**
 * kovo-dispatch `--merge-priority critical|high|normal|low` (DAG job field "mergePriority"): validated at parse time
 * (unknown values exit 2), recorded on landing implement jobs, and threaded into the merge-train enqueue so
 * fix-forwards (post-merge P0, ci-auto-heal) ride the critical lane. Hermetic: temp git repos, real CLI
 * processes for parsing, and runKovoDispatch with a stub run-batch + a merge train backed by the real
 * enqueueBranch on a temp queue file.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const kd = await load('scripts/kovo-dispatch.mjs')
const mtq = await load('scripts/lib/merge-train-queue.mjs')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function makeRepo() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-merge-prio-')))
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
  writeFileSync(brief, 'Wire the option through the parser and cover it with a test.\n')
  return { root, repo, brief, git }
}

const cliEnv = { ...process.env, KOVO_POOL_OFF: '1', CI: '' }
function cli(args: string[], cwd: string) {
  const r = spawnSync(process.execPath, [SCRIPT, ...args], { cwd, encoding: 'utf8', env: cliEnv })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

describe('kovo-dispatch --merge-priority', () => {
  it('real process: unknown values exit 2 (flag and DAG field); the plan records the lane', () => {
    const { root, repo, brief } = makeRepo()
    const base = ['--stream', 'fx', '--prompt-file', brief, '--dry-run', '--json']
    const bad = cli([...base, '--merge-priority', 'urgent'], repo)
    assert.equal(bad.code, 2)
    assert.match(
      bad.stderr,
      /--merge-priority must be one of critical\|high\|normal\|low \(got "urgent"\)/,
    )

    const crit = cli([...base, '--merge-priority=critical'], repo)
    assert.equal(crit.code, 0, crit.stderr)
    assert.equal(JSON.parse(crit.stdout).jobs[0].mergePriority, 'critical')
    const dflt = cli(base, repo)
    assert.equal(
      JSON.parse(dflt.stdout).jobs[0].mergePriority,
      undefined,
      'default: queue lane (normal)',
    )
    const held = cli([...base, '--merge-priority', 'critical', '--hold'], repo)
    assert.equal(held.code, 0, held.stderr)
    assert.equal(
      JSON.parse(held.stdout).jobs[0].mergePriority,
      undefined,
      'a held job never enqueues',
    )

    const dag = join(root, 'dag.json')
    writeFileSync(
      dag,
      JSON.stringify([
        { stream: 'p0', promptFile: brief, mergePriority: 'critical' },
        { stream: 'feat', promptFile: brief },
      ]),
    )
    const plan = JSON.parse(cli(['--dag', dag, '--dry-run', '--json'], repo).stdout)
    const lane = Object.fromEntries(
      plan.jobs.map((j: { stream: string; mergePriority?: string }) => [j.stream, j.mergePriority]),
    )
    assert.deepEqual(lane, { p0: 'critical', feat: undefined })
    writeFileSync(dag, JSON.stringify([{ stream: 'p0', promptFile: brief, mergePriority: 'soon' }]))
    const badDag = cli(['--dag', dag, '--dry-run'], repo)
    assert.equal(badDag.code, 2)
    assert.match(badDag.stderr, /mergePriority must be one of critical\|high\|normal\|low/)
  })

  it('real process: DAG field "drum" rides a high job into the plan and the node ticket facts', async () => {
    const { root, repo, brief } = makeRepo()
    const dag = join(root, 'dag.json')
    writeFileSync(
      dag,
      JSON.stringify([
        { stream: 'gt', promptFile: brief, mergePriority: 'high', drum: 'proof-gt' },
        { stream: 'feat', promptFile: brief },
      ]),
    )
    const run = cli(['--dag', dag, '--dry-run', '--json'], repo)
    assert.equal(run.code, 0, run.stderr)
    const jobs = JSON.parse(run.stdout).jobs as Array<{ stream: string; drum?: string }>
    assert.deepEqual(Object.fromEntries(jobs.map(j => [j.stream, j.drum])), {
      gt: 'proof-gt',
      feat: undefined,
    })
    const lease = await load('scripts/lib/kovo-dispatch-dag-lease.mjs')
    const facts = lease.nodeTicketFacts(jobs.find(j => j.stream === 'gt'))
    assert.equal(facts.drum, 'proof-gt')
    assert.equal(lease.nodeTicketFacts(jobs.find(j => j.stream === 'feat')).drum, null)
    writeFileSync(
      dag,
      JSON.stringify([
        { stream: 'gt', promptFile: brief, mergePriority: 'normal', drum: 'proof-gt' },
      ]),
    )
    const bad = cli(['--dag', dag, '--dry-run'], repo)
    assert.equal(bad.code, 2)
    assert.match(
      bad.stderr,
      /drum: merge-train enqueue --drum proof-gt needs priority high \(got 'normal'\)/,
    )
  })

  /** Run one implement job end to end: stub run-batch writes the job-done result, the train enqueues for real. */
  async function dispatchAndEnqueue(extra: string[], seed?: (file: string, sha: string) => void) {
    const { root, repo, brief, git } = makeRepo()
    git('branch', 'agents/fx')
    const sha = git('rev-parse', 'agents/fx')
    const queue = join(root, 'state', 'merge-train-queue.json')
    mkdirSync(dirname(queue), { recursive: true })
    seed?.(queue, sha)
    const tickets: Array<Record<string, unknown>> = []
    const mergeTrain = {
      async enqueue(
        branch: string,
        t: { stream: string; preflightVerified?: boolean; priority?: string },
      ) {
        tickets.push({ branch, ...t })
        // The test's own gate dir: a host main-red.lock must never admit the lane (GATE-HOST-ISOLATION).
        mtq.enqueueBranch(
          { branch, sha, stream: t.stream, priority: t.priority },
          { file: queue, env: { ...process.env, KOVO_GATE_STATE_DIR: join(root, 'state') } },
        )
        return { exit: 0, status: 'LANDED', line: `merge-train: LANDED ${branch}` }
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
      return {
        jobs: opts.jobs.map(j => ({ name: j.name, exit: 0, logPath: join(root, 'job.log') })),
      }
    }
    let err = ''
    const code = await kd.runKovoDispatch(['--stream', 'fx', '--prompt-file', brief, ...extra], {
      env: {
        ...cliEnv,
        KOVO_STATE_DIR: join(root, 'state'),
        KOVO_GATE_STATE_DIR: join(root, 'state'),
      },
      cwd: repo,
      runBatch,
      mergeTrain,
      stdout: { write: () => true },
      stderr: { write: (c: string) => ((err += c), true) },
    })
    assert.equal(code, 0, err)
    const entry = mtq
      .readQueue(queue)
      .entries.find((e: { branch: string }) => e.branch === 'agents/fx')
    return { tickets, entry }
  }

  it('flag -> the ticket asks critical; a non-fix-forward entry is capped to high', async () => {
    const { tickets, entry } = await dispatchAndEnqueue(['--merge-priority', 'critical'])
    assert.equal(tickets.length, 1)
    assert.equal(tickets[0]!.priority, 'critical')
    assert.equal(entry.priority, 'high')
  })

  it('default enqueues normal and never downgrades a ticket an operator already raised', async () => {
    const fresh = await dispatchAndEnqueue([])
    assert.equal(fresh.tickets[0]!.priority, undefined)
    assert.equal(fresh.entry.priority, 'normal')
    const raised = await dispatchAndEnqueue([], (file, sha) =>
      mtq.enqueueBranch(
        { branch: 'agents/fx', sha, priority: 'critical', criticalReason: 'merge-infra' },
        { file, env: { ...process.env, KOVO_GATE_STATE_DIR: dirname(file) } },
      ),
    )
    assert.equal(raised.entry.priority, 'critical')
  })
})
