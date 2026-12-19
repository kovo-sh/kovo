/**
 * Every kovo-dispatch re-merge follows the branch's CURRENT tip (merge-train-queue.mjs `remerge`): after an
 * auto-repair rebases a branch whose first enqueue settled CONFLICT, a red-main wait or repair re-merge enqueues
 * the rebased tip (same priority) instead of re-waiting on the stale pinned SHA's verdict. Real
 * createDagMergeTrain + temp git repo + a scripted in-process consumer (standing-consumer record, so no sweep is
 * spawned); zero LLM / network (<5s). The static guard (the train's ticket wait is only ever reached with a freshly
 * rev-parsed tip) is `scripts/static-invariants/kovo-dispatch-remerge-current-tip.mts`.
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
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
const BRANCH = 'agents/s'

/** Temp repo (main + agents/s at A), isolated queue/gate dirs, a live train, and a scripted consumer. */
async function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-remerge-tip-'))
  roots.push(root)
  const repo = join(root, 'repo')
  const gateDir = join(root, 'gate')
  mkdirSync(repo)
  mkdirSync(gateDir)
  const env = {
    ...process.env,
    KOVO_STATE_DIR: seedThisHostTrainRecord(join(root, 'state')),
    KOVO_GATE_STATE_DIR: gateDir,
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 't@example.invalid')
  git('config', 'user.name', 't')
  const commit = (parent: string | null, path: string, body: string) => {
    if (parent) git('read-tree', parent)
    const blob = spawnSync('git', ['hash-object', '-w', '--stdin'], {
      cwd: repo,
      input: body,
      encoding: 'utf8',
    }).stdout.trim()
    git('update-index', '--add', '--cacheinfo', `100644,${blob},${path}`)
    return git('commit-tree', git('write-tree'), ...(parent ? ['-p', parent] : []), '-m', path)
  }
  const base = commit(null, 'README', 'base\n')
  git('update-ref', 'refs/heads/main', base)
  const a = commit(base, 'docs/s.txt', 'first\n')
  git('update-ref', `refs/heads/${BRANCH}`, a)
  // The scripted consumer below drives the queue, so the waiter must see a LIVE standing consumer for THIS queue
  // dir (queueStandingConsumerPath: the state dir, never the gate dir) or it kicks real one-shot daemon sweeps
  // (a node child each) that block its poll loop. Liveness = pid alive + /proc argv `merge-queue-daemon.mjs --daemon`.
  const { child } = spawnDisposable(
    t,
    process.execPath,
    ['-e', 'setInterval(() => {}, 1 << 30)', join(root, 'merge-queue-daemon.mjs'), '--daemon'],
    { stdio: 'ignore' },
  )
  await once(child, 'spawn')
  const record = q.queueStandingConsumerPath(env)
  t.after(standing.registerStandingConsumer(record, child.pid))
  assert.equal(
    standing.liveStandingConsumer(record)?.pid,
    child.pid,
    'fake consumer must read as live',
  )
  const file = q.queuePath(env)
  const say: string[] = []
  const train = q.createDagMergeTrain({
    repo,
    env,
    say: (l: string) => say.push(l),
    lockTimeoutMs: 4000,
    lockPollMs: 5,
  })
  /** Settle each queued ticket for BRANCH by `verdict(sha)` (null = leave queued, e.g. main red). */
  const consume = (verdict: (sha: string) => 'CONFLICT' | 'MERGED' | null) => {
    let live = true
    const settled: string[] = []
    const tick = () => {
      if (!live) return
      const e = q.readQueue(file).entries.find((x: Rec) => x.branch === BRANCH)
      const v =
        e?.state === 'queued' && !existsSync(join(gateDir, 'main-red.lock')) ? verdict(e.sha) : null
      if (v === 'MERGED') q.markLanded(BRANCH, e.sha, { file })
      if (v === 'CONFLICT')
        q.markFailed(BRANCH, e.sha, {
          file,
          status: 'CONFLICT',
          reason: 'CONFLICT (content): Merge conflict in docs/s.txt',
          mainSha: base,
        })
      if (v) settled.push(`${v}@${e.sha.slice(0, 8)}`)
      setTimeout(tick, 2)
    }
    tick()
    stops.push(() => (live = false))
    return settled
  }
  const rebase = () => {
    const moved = commit(base, 'docs/other.txt', 'main moved\n')
    git('update-ref', 'refs/heads/main', moved)
    const b = commit(moved, 'docs/s.txt', 'rebased\n')
    git('update-ref', `refs/heads/${BRANCH}`, b)
    return b
  }
  const ticket = () => q.readQueue(file).entries.find((x: Rec) => x.branch === BRANCH)
  return { a, base, gateDir, file, train, say, consume, rebase, ticket }
}

describe('re-merge follows the branch tip, never the stale pin', () => {
  it('CONFLICT -> rebase -> remerge enqueues the tip at the same priority and lands it', async t => {
    const f = await fixture(t)
    const settled = f.consume(sha => (sha === f.a ? 'CONFLICT' : 'MERGED'))
    const first = await f.train.enqueue(BRANCH, {
      stream: 's',
      preflightVerified: false,
      priority: 'high',
    })
    assert.equal(first.status, 'CONFLICT')
    const b = f.rebase()
    const m = await f.train.remerge(BRANCH, null)
    assert.equal(m.exit, 0, m.line)
    assert.equal(m.status, 'MERGED')
    assert.equal(f.ticket().sha, b)
    assert.equal(f.ticket().priority, 'high')
    assert.deepEqual(settled, [`CONFLICT@${f.a.slice(0, 8)}`, `MERGED@${b.slice(0, 8)}`])
    assert.ok(f.say.some(l => l.includes('MERGE_REMERGE_TIP job=s') && l.includes(b.slice(0, 12))))
  })

  it('an unchanged tip keeps its honest verdict (no re-queue while main is unmoved)', async t => {
    const f = await fixture(t)
    f.consume(() => 'CONFLICT')
    await f.train.enqueue(BRANCH, { stream: 's', preflightVerified: false })
    const m = await f.train.remerge(BRANCH, null)
    assert.equal(m.status, 'CONFLICT')
    assert.equal(m.exit, 1)
    assert.ok(!f.say.some(l => l.includes('MERGE_REMERGE_TIP')))
  })

  it('a preflight attestation does not carry over to a rebased tip', async t => {
    const f = await fixture(t)
    f.consume(sha => (sha === f.a ? 'CONFLICT' : 'MERGED'))
    await f.train.enqueue(BRANCH, { stream: 's', preflightVerified: true })
    assert.equal(f.ticket().preflightVerified, true)
    f.rebase()
    await f.train.remerge(BRANCH, null)
    assert.equal(f.ticket().preflightVerified, false)
  })
})
