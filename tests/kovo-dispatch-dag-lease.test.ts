// DAG lease audit: only the job's OWN commits count, even after a rebase onto a newer main; the gate
// runs before any landing (S-P1-01) and again after the node.

import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const dag = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-dag.mjs')).href
)) as Rec

const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))

function repo() {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dag-lease-test-'))
  dirs.push(dir)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  const commit = (file: string, msg: string) => {
    mkdirSync(dirname(join(dir, file)), { recursive: true })
    writeFileSync(join(dir, file), `${msg}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit('README.md', 'init')
  const base = git('rev-parse', 'HEAD')
  return { dir, git, commit, base }
}

const node = { id: 's', lease: ['src/mine/*'], job: { mode: 'implement' } }
const planOf = (dir: string, base: string, extra: Rec = {}) => ({
  repoRoot: dir,
  baseSha: base,
  jobs: [{ branch: 'agents/s' }],
  ...extra,
})

/** Job branches at `base`; another stream lands on main; the job rebases onto the newer main. */
function rebasedScenario(jobFile = 'src/mine/a.ts') {
  const r = repo()
  r.git('checkout', '-q', '-b', 'agents/s')
  r.commit(jobFile, 'job work')
  r.git('checkout', '-q', 'main')
  r.commit('src/other/b.ts', 'other stream lands')
  r.commit('tests/other.test.ts', 'other stream test')
  r.git('checkout', '-q', 'agents/s')
  r.git('rebase', '-q', 'main')
  return r
}

describe('DAG lease audit vs a moved / rebased base', () => {
  it('rebased onto a newer main (not yet merged): audits only the job commits', () => {
    const { dir, base } = rebasedScenario()
    const files = dag.branchTouchedFiles({ repoRoot: dir, baseSha: base, branch: 'agents/s' })
    assert.deepEqual(files, ['src/mine/a.ts'])
    assert.deepEqual(dag.auditNodeLease(node, planOf(dir, base)), {
      ok: true,
      outOfLease: [],
      note: null,
    })
  })

  it('rebased then fast-forward merged onto main: the reflog pre-merge head bounds the range', () => {
    const { dir, git, base } = rebasedScenario()
    git('checkout', '-q', 'main')
    git('merge', '-q', '--ff-only', 'agents/s')
    const files = dag.branchTouchedFiles({ repoRoot: dir, baseSha: base, branch: 'agents/s' })
    assert.deepEqual(files, ['src/mine/a.ts'])
    assert.equal(dag.auditNodeLease(node, planOf(dir, base)).ok, true)
  })

  it('merged with a merge commit after main moved again: diffs only the merge parents', () => {
    const { dir, git, commit, base } = rebasedScenario()
    git('checkout', '-q', 'main')
    commit('src/third/c.ts', 'third stream lands')
    git('merge', '-q', '--no-ff', '-m', 'merge s', 'agents/s')
    commit('src/fourth/d.ts', 'fourth stream lands after')
    const files = dag.branchTouchedFiles({ repoRoot: dir, baseSha: base, branch: 'agents/s' })
    assert.deepEqual(files, ['src/mine/a.ts'])
  })

  it('main merged INTO the job branch: upstream commits are not attributed to the job', () => {
    const r = repo()
    r.git('checkout', '-q', '-b', 'agents/s')
    r.commit('src/mine/a.ts', 'job work')
    r.git('checkout', '-q', 'main')
    r.commit('src/other/b.ts', 'other stream lands')
    r.git('checkout', '-q', 'agents/s')
    r.git('merge', '-q', '--no-edit', 'main')
    assert.equal(dag.auditNodeLease(node, planOf(r.dir, r.base)).ok, true)
  })

  it('a merge commit with a hand-edited resolution of an out-of-lease file fails', () => {
    const r = repo()
    r.git('checkout', '-q', '-b', 'agents/s')
    r.commit('src/mine/a.ts', 'job work')
    r.git('checkout', '-q', 'main')
    r.commit('src/other/b.ts', 'other stream lands')
    r.git('checkout', '-q', 'agents/s')
    r.git('merge', '-q', '--no-commit', 'main')
    writeFileSync(join(r.dir, 'src/other/b.ts'), 'hand-edited resolution\n')
    r.git('add', '-A')
    r.git('commit', '-q', '-m', 'merge main (edited)')
    assert.deepEqual(dag.auditNodeLease(node, planOf(r.dir, r.base)).outOfLease, ['src/other/b.ts'])
  })

  it('honors --target-branch: the integration ref, not main, bounds the range', () => {
    const r = repo()
    r.git('checkout', '-q', '-b', 'agents/c9-cutover')
    r.commit('src/other/b.ts', 'sibling stream on cutover')
    r.git('checkout', '-q', '-b', 'agents/s', r.base)
    r.commit('src/mine/a.ts', 'job work')
    r.git('rebase', '-q', 'agents/c9-cutover')
    const plan = planOf(r.dir, r.base, { targetBranch: { ref: 'agents/c9-cutover' } })
    assert.equal(dag.auditNodeLease(node, plan).ok, true)
    assert.equal(
      dag.auditNodeLease(node, planOf(r.dir, r.base)).ok,
      false,
      'vs main it over-attributes',
    )
  })

  it('a real out-of-lease edit by the rebased job still fails closed (unmerged and merged)', () => {
    const { dir, git, commit, base } = rebasedScenario()
    commit('src/server/kernel/k.ts', 'job strays out of lease')
    const audit = dag.auditNodeLease(node, planOf(dir, base))
    assert.equal(audit.ok, false)
    assert.deepEqual(audit.outOfLease, ['src/server/kernel/k.ts'])
    assert.match(
      audit.note,
      /lease-violation \(1 file\(s\) outside lease\): src\/server\/kernel\/k\.ts/,
    )
    git('checkout', '-q', 'main')
    git('merge', '-q', '--ff-only', 'agents/s')
    assert.deepEqual(dag.auditNodeLease(node, planOf(dir, base)).outOfLease, [
      'src/server/kernel/k.ts',
    ])
  })

  it('auto-maintained ledgers pass by default and fail under allowLedgers: false', () => {
    const { dir, commit, base } = rebasedScenario()
    commit('scripts/clone-baseline.json', 'ledger refresh')
    const audit = dag.auditNodeLease(node, planOf(dir, base))
    assert.equal(audit.ok, true)
    assert.deepEqual(audit.ledgers, ['scripts/clone-baseline.json'])
    const strict = dag.auditNodeLease({ ...node, allowLedgers: false }, planOf(dir, base))
    assert.deepEqual(strict.outOfLease, ['scripts/clone-baseline.json'])
  })

  it('parses allowLedgers on job entries and rejects non-booleans', () => {
    const d = mkdtempSync(join(tmpdir(), 'kovo-dag-lease-parse-'))
    dirs.push(d)
    writeFileSync(join(d, 'p.md'), 'x\n')
    const normalizeJob = (j: Rec) => ({ ...j, mode: 'implement' })
    const parse = (list: unknown[]) => dag.parseDagManifest(list, { baseDir: d, normalizeJob })
    const [n] = parse([{ stream: 's', promptFile: 'p.md', lease: ['a/*'], allowLedgers: false }])
    assert.equal(n.allowLedgers, false)
    assert.throws(() => parse([{ stream: 's', promptFile: 'p.md', allowLedgers: 'no' }]), /boolean/)
  })

  it('missing branch fails closed', () => {
    const { dir, base } = repo()
    assert.equal(
      dag.branchTouchedFiles({ repoRoot: dir, baseSha: base, branch: 'agents/nope' }),
      null,
    )
    assert.equal(dag.auditNodeLease(node, planOf(dir, base)).ok, false)
  })
})

// S-P1-01: the lease gate runs BEFORE landing (merge-train enqueue / --target-branch fast-merge), not after.
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const kd = (await import(pathToFileURL(SCRIPT).href)) as Rec
const leaseLib = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-dag-lease.mjs')).href
)) as Rec
const cliEnv = { ...process.env, KOVO_POOL_OFF: '1', CI: '' }

/** Temp repo + an existing `agents/fx` branch + a one-node leased DAG manifest. */
function dagFixture() {
  const r = repo()
  r.git('branch', 'agents/fx')
  const brief = join(r.dir, '..', `${r.dir.split('/').pop()}-brief.md`)
  dirs.push(brief)
  writeFileSync(brief, 'Wire the option through the parser and cover it with a test.\n')
  const manifest = join(r.dir, '..', `${r.dir.split('/').pop()}-dag.json`)
  dirs.push(manifest)
  writeFileSync(
    manifest,
    JSON.stringify([{ stream: 'fx', promptFile: brief, lease: ['src/mine/**'] }]),
  )
  return { ...r, manifest }
}

/** Drive runKovoDispatch: stub run-batch writes a green job-done result; `enqueue` / git touches are recorded. */
async function dispatchLeased(argv: string[], touched: string[]) {
  const f = dagFixture()
  const enqueued: string[] = []
  let ctx: Rec = {}
  const mergeTrain = {
    async enqueue(branch: string) {
      enqueued.push(branch)
      return { exit: 0, status: 'LANDED', line: `merge-train: LANDED ${branch}` }
    },
    remerge: async () => assert.fail('no re-merge expected'),
  }
  const runBatch = async (opts: { onJobDone: string; jobs: Array<{ name: string }> }) => {
    const ctxFile = /--ctx '([^']+)'/.exec(opts.onJobDone)![1]!
    ctx = JSON.parse(readFileSync(ctxFile, 'utf8'))
    for (const j of opts.jobs) {
      const result = {
        schema: 'kovo.job-done/v1',
        stream: j.name,
        node: 'local',
        exit: 0,
        detail: null,
      }
      const pending = ctx.jobs[j.name].deferMerge ? { mergePending: true } : {}
      const fields = { out: null, merge: null, worktree: null, handoffPath: null, ...pending }
      writeFileSync(
        join(ctx.resultsDir, `${j.name}.json`),
        JSON.stringify({ ...result, ...fields }),
      )
    }
    return {
      jobs: opts.jobs.map(j => ({ name: j.name, exit: 0, logPath: join(f.dir, 'job.log') })),
    }
  }
  const leaseCalls: Rec[] = []
  let err = ''
  const state = join(f.dir, '.state')
  const code = await kd.runKovoDispatch(['--dag', f.manifest, ...argv], {
    env: { ...cliEnv, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
    cwd: f.dir,
    runBatch,
    mergeTrain,
    leaseTouchedFiles: (q: Rec) => (leaseCalls.push(q), touched),
    stdout: { write: () => true },
    stderr: { write: (c: string) => ((err += c), true) },
  })
  return { code, err, enqueued, leaseCalls, ctx, f }
}

describe('DAG lease gate runs before landing (S-P1-01)', () => {
  it('out-of-lease branch without a PRE_ENQUEUE_CHECK: never enqueued, the node fails', async () => {
    const h = await dispatchLeased(['--no-pre-enqueue-check'], ['src/mine/a.ts', 'src/outside.ts'])
    assert.deepEqual(h.enqueued, [], 'never enqueued onto main')
    assert.notEqual(h.code, 0)
    assert.match(
      h.err,
      /DAG_LEASE_VIOLATION job=fx branch=agents\/fx \(preserved; not landed\) lease-violation \(1 file\(s\) outside lease\): src\/outside\.ts/,
    )
    assert.equal(h.leaseCalls[0]!.branch, 'agents/fx')
    assert.equal(h.leaseCalls[0]!.targetRef, 'main')
  })

  it('in-lease branch: enqueued exactly once and the node is green', async () => {
    const h = await dispatchLeased([], ['src/mine/a.ts', 'scripts/clone-baseline.json'])
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(h.enqueued, ['agents/fx'])
    assert.doesNotMatch(h.err, /DAG_LEASE_VIOLATION/)
  })

  it('--target-branch: an out-of-lease branch is never fast-merged onto the integration ref', async () => {
    const h = await dispatchLeased(['--target-branch', 'agents/int'], ['src/outside.ts'])
    assert.notEqual(h.code, 0)
    assert.deepEqual(h.enqueued, [], '--target-branch never uses the main merge train')
    assert.match(h.err, /DAG_LEASE_VIOLATION job=fx branch=agents\/fx \(preserved; not landed\)/)
    assert.doesNotMatch(h.err, /INT_MERGE_DONE/)
    assert.equal(h.leaseCalls[0]!.targetRef, 'agents/int')
    assert.equal(h.ctx.jobs.fx.landsOnTarget, true, 'B-05: job-done sees the integration landing')
  })

  it('the planned job carries lease + allowLedgers; no lease or non-implement -> no verdict', () => {
    const plan = { repoRoot: '/r', baseSha: 'b'.repeat(40), targetBranch: null }
    const job = { stream: 's', mode: 'implement', lease: ['src/mine/*'], allowLedgers: false }
    const stub = () => ['scripts/clone-baseline.json']
    const strict = leaseLib.preLandingLeaseVerdict(job, plan, 'agents/s', stub)
    assert.deepEqual(strict.outOfLease, ['scripts/clone-baseline.json'])
    const unread = leaseLib.preLandingLeaseVerdict(job, plan, 'agents/s', () => null)
    assert.equal(unread.ok, false, 'unreadable history fails closed')
    assert.equal(
      leaseLib.preLandingLeaseVerdict({ mode: 'implement' }, plan, 'agents/s', stub),
      null,
    )
    assert.equal(
      leaseLib.preLandingLeaseVerdict({ ...job, mode: 'research' }, plan, 'b', stub),
      null,
    )
  })

  it('real process: --dag --dry-run --json plans the lease onto the job', () => {
    const f = dagFixture()
    const r = spawnSync(process.execPath, [SCRIPT, '--dag', f.manifest, '--dry-run', '--json'], {
      cwd: f.dir,
      encoding: 'utf8',
      env: cliEnv,
    })
    assert.equal(r.status, 0, r.stderr)
    const [job] = JSON.parse(r.stdout).jobs
    assert.deepEqual(job.lease, ['src/mine/**'])
    assert.equal(job.allowLedgers, true)
  })
})
