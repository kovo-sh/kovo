/**
 * QA bug hunt 5f6f7f95e: a `--dag` node whose PRE_ENQUEUE_CHECK failed never got a merge-train ticket, so every
 * later re-merge (red-main wait, rebase-only / oxfmt repair, unrelated-flake re-merge) reached
 * `createDagMergeTrain().remerge` with no first-enqueue facts and was refused (REPAIR_ENQUEUE_REFUSED): the node
 * could never land. The owning node's own declared ticket facts (kovo-dispatch-dag-lease.mjs `nodeTicketFacts`)
 * are now enough to re-merge it, while a branch no node declares still fails closed. Real createDagMergeTrain +
 * temp git repo + an in-process scripted consumer (standing-consumer record, so no sweep is spawned); zero LLM /
 * network (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const q = await load('scripts/lib/merge-train-queue.mjs')
const standing = await load('scripts/lib/merge-train-standing-consumer.mts')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const lease = await load('scripts/lib/kovo-dispatch-dag-lease.mjs')

const roots: string[] = []
const stops: Array<() => void> = []
after(() => {
  stops.forEach(s => s())
  roots.forEach(r => rmSync(r, { recursive: true, force: true }))
})
const BRANCH = 'agents/pre-fail'

/** The DAG node's plan job (buildDispatchPlan shape): leased, priority high, ledgers kept inside the lease. */
const planJob = (root: string) => ({
  stream: 'pre-fail',
  mode: 'implement',
  branch: BRANCH,
  lease: ['docs/**'],
  allowLedgers: false,
  mergePriority: 'high',
  local: { worktree: join(root, 'wt') },
})

function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'kovo-dag-remerge-pre-fail-'))
  roots.push(root)
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const env = {
    ...process.env,
    KOVO_STATE_DIR: seedThisHostTrainRecord(state),
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  const commit = (parent: string | null, path: string, body: string) => {
    if (parent) git('read-tree', parent)
    const blob = spawnSync('git', ['hash-object', '-w', '--stdin'], {
      cwd: repo,
      input: body,
      encoding: 'utf8',
    }).stdout.trim()
    git('update-index', '--add', '--cacheinfo', `100644,${blob},${path}`)
    return git(
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@example.invalid',
      'commit-tree',
      git('write-tree'),
      ...(parent ? ['-p', parent] : []),
      '-m',
      path,
    )
  }
  const base = commit(null, 'README', 'base\n')
  git('update-ref', 'refs/heads/main', base)
  const first = commit(base, 'docs/pre-fail.txt', 'first\n')
  git('update-ref', `refs/heads/${BRANCH}`, first)
  stops.push(standing.registerStandingConsumer(standing.standingConsumerPath(state)))
  const file = q.queuePath(env)
  const say: string[] = []
  // A FRESH train: the node's pre-enqueue check failed, so nothing ever enqueued BRANCH anywhere.
  const train = q.createDagMergeTrain({
    repo,
    env,
    say: (l: string) => say.push(l),
    lockTimeoutMs: 4000,
    lockPollMs: 5,
  })
  const landed: string[] = []
  let live = true
  const consume = () => {
    if (!live) return
    const e = q.readQueue(file).entries.find((x: Rec) => x.branch === BRANCH)
    if (e?.state === 'queued') {
      q.markLanded(BRANCH, e.sha, { file })
      landed.push(e.sha)
    }
    setTimeout(consume, 2)
  }
  stops.push(() => (live = false))
  const rebase = () => {
    const tip = commit(first, 'docs/pre-fail.txt', 'repaired\n')
    git('update-ref', `refs/heads/${BRANCH}`, tip)
    return tip
  }
  const ticket = () => q.readQueue(file).entries.find((x: Rec) => x.branch === BRANCH)
  const rejections = () => {
    const ledger = join(state, 'dispatch-rejections.jsonl')
    if (!existsSync(ledger)) return []
    return readFileSync(ledger, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
  }
  return {
    root,
    repo,
    base,
    first,
    file,
    env,
    train,
    say,
    landed,
    consume,
    rebase,
    ticket,
    rejections,
  }
}

const assertLeasedTicket = (t: Rec, sha: string) => {
  assert.equal(t.sha, sha)
  assert.equal(t.stream, 'pre-fail')
  assert.deepEqual(t.lease, { globs: ['docs/**'], allowLedgers: false })
  assert.equal(t.priority, 'high')
  assert.equal(t.preflightVerified, false, 'a never-attested tip re-earns preflight')
}

describe('remerge of a DAG node whose pre-enqueue check failed (no ticket anywhere)', () => {
  it('re-merges with the node declared stream, lease, allowLedgers and priority', async () => {
    const f = fixture()
    const tip = f.rebase() // rebase-only / oxfmt repair committed on the branch
    f.consume()
    const node = lease.nodeTicketFacts(planJob(f.root))
    const m = await f.train.remerge(BRANCH, node)
    assert.equal(m.exit, 0, m.line)
    assertLeasedTicket(f.ticket(), tip)
    assert.deepEqual(f.landed, [tip])
    assert.deepEqual(f.rejections(), [])
  })

  it('a branch no DAG node declares still fails closed with a ledgered refusal', async () => {
    const f = fixture()
    f.consume()
    const m = await f.train.remerge(BRANCH, null)
    assert.equal(m.status, 'DROPPED')
    assert.match(m.line, /remerge refused: .*no DAG node declares it/)
    assert.equal(f.ticket(), undefined, 'no ticket was enqueued')
    assert.equal(f.rejections()[0]?.reason, 'REPAIR_ENQUEUE_REFUSED')
  })

  it('a recorded queue ticket still outranks the node declaration', async () => {
    const f = fixture()
    q.enqueueBranch(
      { branch: BRANCH, sha: f.first, stream: 'recorded', lease: ['src/**'], priority: 'low' },
      { file: f.file, env: f.env },
    )
    q.markFailed(BRANCH, f.first, {
      file: f.file,
      status: 'GATE_FAILED',
      reason: 'x',
      mainSha: f.base,
    })
    const tip = f.rebase()
    f.consume()
    const m = await f.train.remerge(BRANCH, lease.nodeTicketFacts(planJob(f.root)))
    assert.equal(m.exit, 0, m.line)
    assert.equal(f.ticket().sha, tip)
    assert.equal(f.ticket().stream, 'recorded')
    assert.deepEqual(f.ticket().lease, { globs: ['src/**'], allowLedgers: true })
  })

  it('the auto-repair re-merge (repairMergeFailedRow) passes the node facts to the train', async () => {
    const f = fixture()
    f.consume()
    let tip = ''
    const job = planJob(f.root)
    const out = await dag.repairMergeFailedRow(
      {
        stream: job.stream,
        branch: BRANCH,
        model: 'claude-opus-5-5',
        mode: 'implement',
        exit: 1,
        detail: 'conflict',
        merge: { exit: 1, status: 'CONFLICT', line: 'merge-stream: CONFLICT' },
      },
      {
        plan: {
          repoRoot: f.repo,
          baseSha: f.base,
          mergeLock: join(f.root, 'lock'),
          pool: 'local',
          jobs: [job],
        },
        attempts: 1,
        env: f.env,
        say: () => {},
        git: () => ({ code: 0, stdout: '' }),
        rebaseStream: () => (
          (tip = f.rebase()),
          { ok: true, conflict: false, note: 'rebased onto main' }
        ),
        landingGate: { touchedFiles: () => ['docs/pre-fail.txt'] },
        mergeDeps: {
          exists: () => true,
          spawn: () => assert.fail('merge-stream.sh spawned beside the train'),
        },
        mergeTrain: f.train,
        dispatchRepair: async () => assert.fail('a clean rebase needs no repair worker'),
      },
    )
    assert.equal(out.exit, 0, JSON.stringify(out))
    assertLeasedTicket(f.ticket(), tip)
    assert.deepEqual(f.rejections(), [])
  })

  it('the red-main wait re-merge (runDagDispatch) passes the node facts to the train', async () => {
    const f = fixture()
    f.consume()
    const job = planJob(f.root)
    const nodes = dag.validateDag([
      {
        id: 'a',
        kind: 'job',
        job: { stream: job.stream, mode: 'implement', model: 'opus' },
        dependsOn: [],
      },
    ])
    const plan = { repoRoot: f.repo, baseSha: f.base, jobs: [job] }
    let stderr = ''
    const code = await dag.runDagDispatch(
      { dag: nodes, jobs: nodes.map((n: Rec) => n.job), autoMerge: true, redLockWaitSec: 5 },
      {
        planFor: () => plan,
        // The node's job-done PRE_ENQUEUE_CHECK bounced on a red main: no ticket was ever enqueued.
        executePlan: async () => ({
          exitCode: 1,
          plan,
          rows: [{ stream: job.stream, branch: BRANCH, exit: 1, detail: 'blocked-red-main' }],
        }),
        poolOk: () => true,
        env: f.env,
        stdout: { write: () => true },
        stderr: { write: (c: string) => ((stderr += c), true) },
        redLockFile: join(f.root, 'absent-red.lock'),
        redLockPollMs: 5,
        leaseTouchedFiles: () => ['docs/pre-fail.txt'],
        remerge: (b: string, { node }: { node: Rec | null }) => f.train.remerge(b, node),
        signalTarget: new EventEmitter(),
      },
    )
    assert.equal(code, 0, stderr)
    assertLeasedTicket(f.ticket(), f.first)
    assert.deepEqual(f.landed, [f.first])
    assert.deepEqual(f.rejections(), [])
  })
})
