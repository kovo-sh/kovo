/**
 * pmr-eb3fa617c8f5: an operator-critical ticket whose head a repair replaces stays critical. Both repair paths state the
 * ticket's lane on the repair job (`repairLanes`), so the operator reason must ride with it: an explicit `critical`
 * without one is capped to `high` at enqueue. Real path on a temp git repo: repair job -> dispatch plan ->
 * nodeTicketFacts -> enqueueBranch; only the repair worker itself is replaced (it commits the repaired head).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { repairMergeFailedRow as repairRow } from '../scripts/lib/kovo-dispatch-dag-repair.mts'
import { orphanDispatchManifest } from '../scripts/lib/merge-train-orphan-dispatch.mts'
import type { QueueEntry } from '../scripts/lib/merge-train-orphan-sweep.mts'
import { orphanTicket } from '../scripts/lib/merge-train-orphan-ticket.mts'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

type Job = Record<string, unknown>
const load = (rel: string) => import(new URL(rel, import.meta.url).href)
const q = {
  ...(await load('../scripts/lib/merge-train-queue-store.mts')),
  ...(await load('../scripts/lib/merge-train-settlement.mts')),
}
const { nodeTicketFacts } = (await load('../scripts/lib/kovo-dispatch-dag-lease.mjs')) as {
  nodeTicketFacts: (job: Job) => Job
}
const repairMergeFailedRow = repairRow as unknown as (row: Job, deps: Job) => Promise<Job>
const STREAM = 'urgent-fix'
const BRANCH = `agents/${STREAM}`

function setup(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-repair-critical-lane-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const file = join(state, 'merge-train-queue.json')
  const env = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_DIR|GIT_INDEX)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Lane fixture',
    GIT_AUTHOR_EMAIL: 'lane@example.test',
    GIT_COMMITTER_NAME: 'Lane fixture',
    GIT_COMMITTER_EMAIL: 'lane@example.test',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: root,
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', env }).trim()
  const commit = (body: string) => {
    writeFileSync(join(repo, 'a.ts'), body)
    git('add', '-A')
    git('commit', '-q', '-m', body)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(repo)
  git('init', '-q', '-b', 'main')
  const base = commit('base')
  const onBranch = (body: string) => {
    git('checkout', '-q', '-B', BRANCH, BRANCH)
    const sha = commit(body)
    git('checkout', '-q', 'main')
    return sha
  }
  git('branch', BRANCH)
  const promptFile = join(root, 'brief.md')
  writeFileSync(promptFile, 'Repair the failing gate for this branch.\n')
  /** The dispatcher's real plan job for one DAG job. */
  const plan = async (job: object): Promise<Job> => {
    const manifest = join(root, 'jobs.dag.json')
    writeFileSync(manifest, JSON.stringify({ jobs: [job] }))
    const args = ['--dag', manifest, '--auto-merge', '--dry-run', '--json']
    const r = await runKovoDispatchCli(args, { cwd: repo, env })
    assert.equal(r.code, 0, r.stderr)
    return JSON.parse(r.stdout).jobs[0]
  }
  const enqueue = (sha: string, job: Job) => {
    const r = q.enqueueBranch({ branch: BRANCH, sha, ...nodeTicketFacts(job) }, { file, env })
    assert.equal(r.enqueued, true, String(r.refused))
  }
  const ticket = () =>
    q.readQueue(file).entries.find((e: QueueEntry) => e.branch === BRANCH) as QueueEntry
  /** The first landing attempt of `declared`, admitted then bounced by the merge gate. */
  const bounced = async (declared: object) => {
    const job = await plan({ stream: STREAM, promptFile, ...declared })
    const sha = onBranch('first')
    enqueue(sha, job)
    const admitted = ticket()
    q.markFailed(BRANCH, sha, { file, status: 'GATE_FAILED', reason: 'gate red', mainSha: base })
    return { job, admitted }
  }
  return { root, repo, base, env, git, onBranch, promptFile, plan, enqueue, ticket, bounced }
}
const OPERATOR = { kind: 'operator', reason: 'merge-infra' }
const lane = (e: QueueEntry) => [e.priority, (e.laneAdmission as { via?: unknown }).via]

async function autoRepair(f: ReturnType<typeof setup>, job: Job): Promise<void> {
  const said: string[] = []
  let dispatched = 0
  const row = {
    stream: STREAM,
    mode: 'implement',
    branch: BRANCH,
    model: 'opus',
    exit: 1,
    detail: 'merge-failed',
    merge: {
      exit: 1,
      line: 'pre-enqueue: FAIL reason=tsc',
      summary: "a.ts(1,1): error TS2304: Cannot find name 'x'.",
    },
  }
  const out = await repairMergeFailedRow(row, {
    plan: {
      jobs: [{ ...job, local: { worktree: f.repo } }],
      repoRoot: f.repo,
      baseSha: f.base,
      mergeLock: join(f.root, 'merge.lock'),
      pool: 'local',
    },
    attempts: 1,
    env: f.env,
    say: (l: string) => said.push(l),
    git: (cwd: string, args: string[]) => {
      try {
        const stdout = execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env: f.env })
        return { code: 0, stdout: stdout.trim(), stderr: '' }
      } catch (err) {
        return { code: 1, stdout: '', stderr: String(err) }
      }
    },
    rebaseStream: async () => ({ ok: true, conflict: false, note: 'rebased', head: null }),
    mainHealth: async () => ({ kind: 'green', main: f.base }),
    dispatchRepair: async ({ jobs }: { jobs: object[] }) => {
      dispatched += 1
      const planned = await f.plan(jobs[0]!)
      f.enqueue(f.onBranch('repaired'), planned)
      return { rows: [{ ...row, exit: 0, detail: null, merge: { exit: 0 } }] }
    },
  })
  assert.equal(out.exit, 0, said.join('\n'))
  assert.equal(dispatched, 1, said.join('\n'))
}

test('auto-repair keeps an operator-critical ticket critical with its named reason', async t => {
  const f = setup(t)
  const { job, admitted } = await f.bounced({
    mergePriority: 'critical',
    criticalReason: 'merge-infra',
  })
  assert.deepEqual(lane(admitted), ['critical', OPERATOR])
  await autoRepair(f, job)
  assert.notEqual(f.ticket().sha, admitted.sha)
  assert.deepEqual(lane(f.ticket()), ['critical', OPERATOR])
})

test('auto-repair never names a reason the job did not: such a critical ticket stays capped at high', async t => {
  const f = setup(t)
  const { job, admitted } = await f.bounced({ mergePriority: 'critical' })
  assert.equal(admitted.priority, 'high')
  await autoRepair(f, job)
  assert.equal(f.ticket().priority, 'high')
})

test('an orphan repair keeps an operator-critical ticket critical with its named reason', async t => {
  const f = setup(t)
  await f.bounced({ mergePriority: 'critical', criticalReason: 'merge-infra' })
  const orphan = orphanTicket(f.ticket(), null)
  assert.equal(orphan.kind, 'dispatchable')
  if (orphan.kind !== 'dispatchable') return
  const manifest = orphanDispatchManifest({
    ...orphan,
    promptFile: f.promptFile,
    kernel: false,
    bounded: false,
    openP0: null,
    joinHead: null,
  })
  f.enqueue(f.onBranch('repaired'), await f.plan(manifest.jobs[0]!))
  assert.deepEqual(lane(f.ticket()), ['critical', OPERATOR])
})
