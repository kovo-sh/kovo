/**
 * QA bug hunt 658c20706: a merge-train `remerge` of a branch THIS dispatcher never enqueued (its first enqueue
 * happened in another process, e.g. before an orphan auto-repair) re-enqueues with the first enqueue's ticket facts
 * (merge-train-remerge-facts.mts): the queue ticket's recorded stream, lease globs + allowLedgers, priority and
 * landing. With no source it fails closed with a REPAIR_ENQUEUE_REFUSED ledger record, never a silent
 * `{ stream }` fallback that enqueues an unleased ticket (the orphan sweep would then escalate every later gate
 * failure as `unleased_branch`). Real createDagMergeTrain + temp git repo + an in-process scripted consumer
 * (standing-consumer record, so no sweep is spawned); zero LLM / network (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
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

const roots: string[] = []
const stops: Array<() => void> = []
after(() => {
  stops.forEach(s => s())
  roots.forEach(r => rmSync(r, { recursive: true, force: true }))
})
const BRANCH = 'agents/carry'

function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'kovo-remerge-carry-'))
  roots.push(root)
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const env = {
    ...process.env,
    KOVO_STATE_DIR: seedThisHostTrainRecord(state),
    KOVO_GATE_STATE_DIR: state,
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
  const first = commit(base, 'docs/carry.txt', 'first\n')
  git('update-ref', `refs/heads/${BRANCH}`, first)
  stops.push(standing.registerStandingConsumer(standing.standingConsumerPath(state)))
  const file = q.queuePath(env)
  const say: string[] = []
  // A FRESH train: this dispatcher never enqueued BRANCH (its in-process ticket map is empty).
  const train = q.createDagMergeTrain({
    repo,
    env,
    say: (l: string) => say.push(l),
    lockTimeoutMs: 4000,
    lockPollMs: 5,
  })
  const landed: string[] = []
  let live = true
  const tick = () => {
    if (!live) return
    const e = q.readQueue(file).entries.find((x: Rec) => x.branch === BRANCH)
    if (e?.state === 'queued') {
      q.markLanded(BRANCH, e.sha, { file })
      landed.push(e.sha)
    }
    setTimeout(tick, 2)
  }
  stops.push(() => (live = false))
  const rebase = () => {
    const tip = commit(first, 'docs/carry.txt', 'repaired\n')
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
  return { base, first, file, env, train, say, landed, consume: tick, rebase, ticket, rejections }
}

describe('remerge of a branch another process enqueued', () => {
  it('carries the queue ticket lease, allowLedgers, priority and stream to the repaired tip', async () => {
    const f = fixture()
    // The owning DAG node's first enqueue, made by another dispatcher process; its gate failed.
    q.enqueueBranch(
      {
        branch: BRANCH,
        sha: f.first,
        stream: 'carry',
        lease: ['docs/**'],
        allowLedgers: false,
        priority: 'high',
      },
      { file: f.file, env: f.env },
    )
    q.markFailed(BRANCH, f.first, {
      file: f.file,
      status: 'GATE_FAILED',
      reason: 'fixture',
      mainSha: f.base,
    })
    const tip = f.rebase() // an auto-repair committed on the branch
    f.consume()
    const m = await f.train.remerge(BRANCH, null)
    assert.equal(m.exit, 0, m.line)
    const t = f.ticket()
    assert.equal(t.sha, tip)
    assert.deepEqual(t.lease, { globs: ['docs/**'], allowLedgers: false })
    assert.equal(t.priority, 'high')
    assert.equal(t.stream, 'carry')
    assert.deepEqual(f.landed, [tip])
    assert.deepEqual(f.rejections(), [])
  })

  it(
    'fails closed with a ledgered refusal when no ticket facts exist (never an unleased ticket)',
    { timeout: 15_000 },
    async () => {
      const f = fixture()
      f.consume() // a regressed fallback ticket would land (and fail the assertions), never hang
      const m = await f.train.remerge(BRANCH, null)
      assert.equal(m.exit, 1)
      assert.equal(m.status, 'DROPPED')
      assert.match(m.line, /remerge refused: .*no first-enqueue ticket facts/)
      assert.equal(f.ticket(), undefined, 'no ticket was enqueued')
      const [rec, ...rest] = f.rejections()
      assert.deepEqual(rest, [])
      assert.equal(rec.reason, 'REPAIR_ENQUEUE_REFUSED')
      assert.equal(rec.branch, BRANCH)
      assert.equal(rec.stream, 'carry')
      assert.equal(rec.sha, f.first)
      assert.ok(f.say.some(l => l.includes(`REPAIR_ENQUEUE_REFUSED branch=${BRANCH}`)))
    },
  )

  it('refuses a legacy ticket whose lease was never recorded', { timeout: 15_000 }, async () => {
    const f = fixture()
    q.enqueueBranch({ branch: BRANCH, sha: f.first, stream: 'carry' }, { file: f.file, env: f.env })
    q.withQueue(f.file, (qq: Rec) => {
      delete qq.entries[0].lease
    })
    f.consume()
    const m = await f.train.remerge(BRANCH, null)
    assert.equal(m.status, 'DROPPED')
    assert.match(m.line, /lease was never recorded/)
    assert.equal(f.ticket().lease, undefined, 'the legacy ticket is left untouched')
    assert.equal(f.rejections()[0]?.reason, 'REPAIR_ENQUEUE_REFUSED')
  })

  it('an explicitly unleased ticket re-merges unleased (its recorded fact), never refused', async () => {
    const f = fixture()
    q.enqueueBranch({ branch: BRANCH, sha: f.first, stream: 'carry' }, { file: f.file, env: f.env })
    q.markFailed(BRANCH, f.first, {
      file: f.file,
      status: 'GATE_FAILED',
      reason: 'x',
      mainSha: f.base,
    })
    const tip = f.rebase()
    f.consume()
    const m = await f.train.remerge(BRANCH, null)
    assert.equal(m.exit, 0, m.line)
    assert.equal(f.ticket().sha, tip)
    assert.equal(f.ticket().lease, null)
  })
})

describe('no silent stream-only remerge fallback', () => {
  it('merge-train-queue.mjs never re-enqueues with a bare { stream } ticket', () => {
    const src = readFileSync(join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs'), 'utf8')
    assert.doesNotMatch(src, /\?\?\s*\{\s*stream:\s*branch\s*\}/)
    assert.match(
      src,
      /remergeFacts\(branch, tickets\.get\(branch\)\?\.opts \?\? null, ticket, node\)/,
    )
  })
})
