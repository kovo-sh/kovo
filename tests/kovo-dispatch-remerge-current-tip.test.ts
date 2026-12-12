/**
 * Every kovo-dispatch re-merge follows the branch's CURRENT tip (merge-train-queue.mjs `remerge`): after an
 * auto-repair rebases a branch whose first enqueue settled CONFLICT, a red-main wait or repair re-merge enqueues
 * the rebased tip (same priority) instead of re-waiting on the stale pinned SHA's verdict. Real
 * createDagMergeTrain + temp git repo + a scripted in-process consumer (standing-consumer record, so no sweep is
 * spawned); zero LLM / network (<5s). A static guard pins that the train's ticket wait is only ever reached with
 * a freshly rev-parsed tip.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const q = await load('scripts/lib/merge-train-queue.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const results = await load('scripts/lib/kovo-dispatch-results.mjs')
const standing = await load('scripts/lib/merge-train-standing-consumer.mts')
const cli = await load('scripts/kovo-dispatch.mjs')

const roots: string[] = []
const stops: Array<() => void> = []
after(() => {
  stops.forEach(s => s())
  roots.forEach(r => rmSync(r, { recursive: true, force: true }))
})
const BRANCH = 'agents/s'

/** Temp repo (main + agents/s at A), isolated queue/gate dirs, a live train, and a scripted consumer. */
function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'kovo-remerge-tip-'))
  roots.push(root)
  const repo = join(root, 'repo')
  const gateDir = join(root, 'gate')
  mkdirSync(repo)
  mkdirSync(gateDir)
  const env = { ...process.env, KOVO_STATE_DIR: join(root, 'state'), KOVO_GATE_STATE_DIR: gateDir }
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
  stops.push(standing.registerStandingConsumer(standing.standingConsumerPath(gateDir)))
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
  it('CONFLICT -> rebase -> remerge enqueues the tip at the same priority and lands it', async () => {
    const f = fixture()
    const settled = f.consume(sha => (sha === f.a ? 'CONFLICT' : 'MERGED'))
    const first = await f.train.enqueue(BRANCH, {
      stream: 's',
      preflightVerified: false,
      priority: 'critical',
    })
    assert.equal(first.status, 'CONFLICT')
    const b = f.rebase()
    const m = await f.train.remerge(BRANCH)
    assert.equal(m.exit, 0, m.line)
    assert.equal(m.status, 'MERGED')
    assert.equal(f.ticket().sha, b)
    assert.equal(f.ticket().priority, 'critical')
    assert.deepEqual(settled, [`CONFLICT@${f.a.slice(0, 8)}`, `MERGED@${b.slice(0, 8)}`])
    assert.ok(f.say.some(l => l.includes('MERGE_REMERGE_TIP job=s') && l.includes(b.slice(0, 12))))
  })

  it('an unchanged tip keeps its honest verdict (no re-queue while main is unmoved)', async () => {
    const f = fixture()
    f.consume(() => 'CONFLICT')
    await f.train.enqueue(BRANCH, { stream: 's', preflightVerified: false })
    const m = await f.train.remerge(BRANCH)
    assert.equal(m.status, 'CONFLICT')
    assert.equal(m.exit, 1)
    assert.ok(!f.say.some(l => l.includes('MERGE_REMERGE_TIP')))
  })

  it('a preflight attestation does not carry over to a rebased tip', async () => {
    const f = fixture()
    f.consume(sha => (sha === f.a ? 'CONFLICT' : 'MERGED'))
    await f.train.enqueue(BRANCH, { stream: 's', preflightVerified: true })
    assert.equal(f.ticket().preflightVerified, true)
    f.rebase()
    await f.train.remerge(BRANCH)
    assert.equal(f.ticket().preflightVerified, false)
  })

  it('DAG: CONFLICT -> rebase -> BLOCKED_RED_MAIN -> lock clears -> tip lands, dependent runs', async () => {
    const f = fixture()
    const settled = f.consume(sha => (sha === f.a ? 'CONFLICT' : 'MERGED'))
    const lock = join(f.gateDir, 'main-red.lock')
    const nodes = dag.parseDagManifest(
      [
        { stream: 's', promptFile: 's.md' },
        { stream: 't', promptFile: 't.md', dependsOn: ['s'] },
      ],
      { baseDir: f.gateDir, normalizeJob: cli.normalizeJob },
    )
    const ran: string[] = []
    let b = ''
    const executePlan = async (plan: Rec) => {
      const stream = plan.jobs[0].stream
      ran.push(stream)
      if (stream === 't') return { exitCode: 0, rows: [{ stream, branch: 'agents/t', exit: 0 }] }
      const merge = await f.train.enqueue(BRANCH, { stream, preflightVerified: false })
      assert.equal(merge.status, 'CONFLICT')
      b = f.rebase() // auto-repair rebased the tip; its re-merge then met a red main
      writeFileSync(lock, 'reason=ci red\n')
      const red = {
        exit: 1,
        line: 'merge-stream: BLOCKED_RED_MAIN agents/s — main-red.lock present',
      }
      const detail = results.mergeFailureDetail(red)
      assert.equal(detail, results.BLOCKED_RED_MAIN)
      return { exitCode: 1, rows: [{ stream, branch: BRANCH, exit: 1, detail, merge: red }] }
    }
    const err = { text: '' }
    const code = await dag.runDagDispatch(
      { dag: nodes, jobs: nodes.map((n: Rec) => n.job), autoMerge: true, redLockWaitSec: 4 },
      {
        planFor: (o: Rec) => ({
          repoRoot: f.gateDir,
          baseSha: f.base,
          jobs: [{ ...o.jobs[0], branch: `agents/${o.jobs[0].stream}` }],
        }),
        executePlan,
        remerge: (branch: string) => f.train.remerge(branch),
        redLockFile: lock,
        sleep: async () => rmSync(lock, { force: true }),
        redLockPollMs: 1,
        leaseTouchedFiles: () => [],
        poolOk: () => true,
        env: {},
        stdout: { write: () => true },
        stderr: { write: (c: string) => ((err.text += c), true) },
        signalTarget: {},
      },
    )
    assert.match(err.text, /DAG_RED_MAIN_CLEARED job=s/)
    assert.deepEqual(settled, [`CONFLICT@${f.a.slice(0, 8)}`, `MERGED@${b.slice(0, 8)}`])
    assert.deepEqual(ran, ['s', 't'], 'the dependent runs once the rebased tip lands')
    assert.equal(code, 0, err.text)
  })
})

describe('auto-repair re-merge lands through the train', () => {
  it('a rebased repair tip re-merges via mergeTrain.remerge, never a second merge-stream path', async () => {
    const f = fixture()
    const settled = f.consume(sha => (sha === f.a ? 'CONFLICT' : 'MERGED'))
    const first = await f.train.enqueue(BRANCH, { stream: 's', preflightVerified: false })
    const row = {
      stream: 's',
      branch: BRANCH,
      model: 'claude-opus-5-5',
      mode: 'implement',
      exit: 1,
    }
    let b = ''
    const out = await dag.repairMergeFailedRow(
      { ...row, detail: results.mergeFailureDetail(first), merge: first },
      {
        plan: {
          repoRoot: f.gateDir,
          baseSha: f.base,
          mergeLock: join(f.gateDir, 'lock'),
          pool: 'local',
          jobs: [{ stream: 's', local: { worktree: join(f.gateDir, 'wt') } }],
        },
        attempts: 1,
        env: { KOVO_TMPDIR: f.gateDir },
        say: () => {},
        git: () => ({ code: 0, stdout: '' }),
        rebaseStream: () => (
          (b = f.rebase()),
          { ok: true, conflict: false, note: 'rebased onto main' }
        ),
        landingGate: { touchedFiles: () => [] },
        mergeDeps: {
          exists: () => true,
          spawnSync: () => assert.fail('merge-stream.sh spawned beside the train'),
        },
        mergeTrain: f.train,
        dispatchRepair: async () => assert.fail('a clean rebase needs no repair worker'),
      },
    )
    assert.equal(out.exit, 0, JSON.stringify(out))
    assert.deepEqual(settled, [`CONFLICT@${f.a.slice(0, 8)}`, `MERGED@${b.slice(0, 8)}`])
  })
})

/** Static guard: the train's ticket wait is reached only through the tip-keyed enqueue. */
describe('no wait site resumes a pinned SHA', () => {
  const src = readFileSync(join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs'), 'utf8')
  const sf = ts.createSourceFile('q.mjs', src, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS)
  const enclosing = (n: ts.Node) => {
    for (let c: ts.Node | undefined = n.parent; c; c = c.parent)
      if (ts.isVariableDeclaration(c) && ts.isIdentifier(c.name)) return c.name.text
    return null
  }
  it('every wait(branch, sha) runs in enqueueTip with the rev-parsed sha', () => {
    const calls: Array<{ in: string | null; sha: string }> = []
    const visit = (n: ts.Node) => {
      if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === 'wait')
        calls.push({ in: enclosing(n), sha: n.arguments[1]?.getText(sf) ?? '' })
      ts.forEachChild(n, visit)
    }
    visit(sf)
    assert.deepEqual(calls, [{ in: 'enqueueTip', sha: 'sha' }])
    const body = sf.statements
      .flatMap(s =>
        ts.isFunctionDeclaration(s) && s.name?.text === 'createDagMergeTrain'
          ? [s.getText(sf)]
          : [],
      )
      .join('')
    assert.match(
      body,
      /const \{ out: sha \} = gitOut\(repo, \['rev-parse', '--verify', `refs\/heads\/\$\{branch\}\^\{commit\}`\]\)/,
    )
  })
  it('no dispatcher calls a pin-keyed mergeTrain.resume', () => {
    const files = [
      'scripts/kovo-dispatch.mjs',
      'scripts/lib/kovo-dispatch-dag.mjs',
      'scripts/lib/merge-train-land.mts',
    ]
    for (const rel of files)
      assert.doesNotMatch(
        readFileSync(join(REPO_ROOT, rel), 'utf8'),
        /\.resume\(branch\)|mergeTrain\??\.resume\b/,
        rel,
      )
    assert.doesNotMatch(src, /\bresume:/)
  })
})
