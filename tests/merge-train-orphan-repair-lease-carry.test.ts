/**
 * A leased `--dag` node whose branch failed in the merge train (GATE_FAILED) and whose dispatcher exited is
 * re-dispatched by the orphan sweep. That repair dispatch must still land through the node's lease gate:
 * the dispatcher records the node lease on its merge-train ticket, the sweep re-dispatches a one-node `--dag`
 * carrying it, so `preLandingLeaseVerdict` refuses out-of-lease commits. An unleased ticket repairs under a lease
 * derived from its own branch diff (tests/merge-train-orphan-derived-lease.test.ts covers the GATE_FAILED lane); a
 * ticket enqueued before leases were recorded is never repaired unattended (fail closed).
 * Real processes: the actual `kovo-dispatch.mjs --dry-run --json` plans both the original node and the
 * orphan-sweep argv against a temp git repo; the lease verdict reads the branch's real git history.
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const q = (await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)) as Rec
const sweep = (await import(pathToFileURL(join(LIB, 'merge-train-orphan-sweep.mts')).href)) as Rec
const leaseLib = (await import(pathToFileURL(join(LIB, 'kovo-dispatch-dag-lease.mjs')).href)) as Rec

const MINUTE = 60_000
const LEASE = ['docs/**']
const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))
const tmp = (prefix: string) => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}

/** Temp repo; `agents/docs-fix` (a docs-only leased node) committed an out-of-lease `src/server/**` file. */
function leasedNodeRepo() {
  const dir = tmp('kovo-orphan-lease-repo-')
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  const commit = (file: string) => {
    mkdirSync(dirname(join(dir, file)), { recursive: true })
    writeFileSync(join(dir, file), `${file}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', file)
  }
  git('init', '-q', '-b', 'main')
  commit('README.md')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', 'agents/docs-fix')
  commit('docs/guide.md')
  commit('src/server/widened.ts')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  const side = tmp('kovo-orphan-lease-side-')
  const brief = join(side, 'brief.md')
  writeFileSync(brief, 'Tighten the guide wording.\n')
  const manifest = join(side, 'dag.json')
  writeFileSync(manifest, JSON.stringify([{ stream: 'docs-fix', promptFile: brief, lease: LEASE }]))
  return { dir, base, sha, manifest }
}

const cliEnv = { ...process.env, KOVO_POOL_OFF: '1', CI: '' }
function dryRunPlan(cwd: string, argv: readonly string[]): Rec {
  const r = spawnSync(process.execPath, [SCRIPT, ...argv, '--dry-run', '--json'], {
    cwd,
    encoding: 'utf8',
    env: cliEnv,
  })
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout)
}

/**
 * Fail `agents/docs-fix` (`status`, a gate log naming one failing test) in a temp queue (ticket fields from
 * `ticket`) and run one orphan sweep over it.
 */
function sweepFailed(
  f: ReturnType<typeof leasedNodeRepo>,
  ticket: Rec,
  edit?: (e: Rec) => void,
  status = 'GATE_FAILED',
) {
  const state = tmp('kovo-orphan-lease-state-')
  const file = join(state, 'merge-train-queue.json')
  q.enqueueBranch(
    { branch: 'agents/docs-fix', sha: f.sha, stream: 'docs-fix', ...ticket },
    { file },
  )
  q.markFailed('agents/docs-fix', f.sha, { file, status, reason: 'gate red' })
  const logPath = join(state, 'gate.log')
  writeFileSync(logPath, 'FAIL tests/docs-guide.test.ts\n')
  q.withQueue(file, (qq: Rec) => (qq.entries[0].logPath = logPath))
  if (edit) q.withQueue(file, (qq: Rec) => edit(qq.entries[0]))
  const launched: { args: string[] }[] = []
  const says: string[] = []
  sweep.sweepOrphanRepairs({
    file,
    env: { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
    repo: f.dir,
    intervalMs: MINUTE,
    now: () => Date.now() + 2 * MINUTE,
    say: (l: string) => says.push(l),
    processTable: () => [], // the original `--dag` dispatcher has exited
    acquireClaim: () => ({ release() {} }),
    kernelDiff: () => [],
    spawnDispatch: (job: { args: string[] }) => (launched.push(job), 4242),
  })
  return { launched, says, file, state }
}

describe('merge-train orphan repair keeps the failed node lease gate', () => {
  test('clean twin: the original leased --dag node is lease-gated before landing', () => {
    const f = leasedNodeRepo()
    const plan = dryRunPlan(f.dir, ['--dag', f.manifest, '--auto-merge'])
    const [job] = plan.jobs
    assert.deepEqual(job.lease, LEASE)
    const verdict = leaseLib.preLandingLeaseVerdict(
      job,
      { ...plan, baseSha: f.base },
      'agents/docs-fix',
    )
    assert.equal(verdict?.ok, false)
    assert.deepEqual(verdict.outOfLease, ['src/server/widened.ts'])
  })

  test('orphan-sweep repair of that GATE_FAILED node still carries the lease to its landing gate', () => {
    const f = leasedNodeRepo()
    // kovo-dispatch's merge-train ticket for the leased node (lease + effective allowLedgers).
    const { launched } = sweepFailed(f, { lease: LEASE, allowLedgers: false })
    assert.equal(launched.length, 1, 'the orphan sweep redispatches the failed node')
    const plan = dryRunPlan(f.dir, launched[0].args)
    assert.ok(plan.autoMerge, 'the repair dispatch auto-merges')
    const [job] = plan.jobs
    assert.deepEqual(
      job.lease,
      LEASE,
      `repair argv drops the node lease: ${launched[0].args.join(' ')}`,
    )
    const verdict = leaseLib.preLandingLeaseVerdict(
      job,
      { ...plan, baseSha: f.base },
      'agents/docs-fix',
    )
    assert.notEqual(verdict, null, 'a lease-less repair job skips the pre-landing lease gate')
    assert.equal(verdict.ok, false)
    assert.equal(job.allowLedgers, false, 'the strict ledger policy is carried too')
  })

  test('an unleased non-gate ticket repairs under the lease derived from its branch diff', () => {
    const f = leasedNodeRepo()
    const { launched } = sweepFailed(f, {}, undefined, 'STATIC_COLLISION')
    assert.equal(launched.length, 1)
    const plan = dryRunPlan(f.dir, launched[0].args)
    assert.ok(plan.autoMerge)
    assert.equal(plan.jobs[0].branch, 'agents/docs-fix')
    assert.deepEqual(plan.jobs[0].lease, ['docs/guide.md', 'src/server/widened.ts'])
    assert.equal(plan.jobs[0].allowLedgers, false)
  })

  test('a lease-less re-enqueue of the same branch keeps the recorded lease', () => {
    const f = leasedNodeRepo()
    const state = tmp('kovo-orphan-lease-reenq-')
    const file = join(state, 'merge-train-queue.json')
    q.enqueueBranch({ branch: 'agents/docs-fix', sha: f.sha, lease: LEASE }, { file })
    q.enqueueBranch({ branch: 'agents/docs-fix', sha: f.sha }, { file })
    q.enqueueBranch({ branch: 'agents/docs-fix', sha: f.base }, { file }) // new head, bare producer
    assert.deepEqual(q.readQueue(file).entries[0].lease, { globs: LEASE, allowLedgers: true })
    assert.throws(
      () => q.enqueueBranch({ branch: 'agents/x', sha: f.sha, lease: [] }, { file }),
      /lease/,
    )
  })

  test('a ticket with no recorded lease (pre-upgrade) is deferred, never repaired unleased', () => {
    const f = leasedNodeRepo()
    const { launched, says } = sweepFailed(f, {}, e => delete e.lease)
    assert.equal(launched.length, 0)
    assert.ok(
      says.some(l =>
        /ORPHAN_REPAIR_DEFERRED branch=agents\/docs-fix reason=lease_unrecorded/.test(l),
      ),
      says.join('\n'),
    )
  })

  test('a malformed recorded lease is surfaced exhausted instead of dropping the gate', () => {
    const f = leasedNodeRepo()
    const { launched, says } = sweepFailed(f, {}, e => (e.lease = { globs: 'docs/**' }))
    assert.equal(launched.length, 0)
    assert.ok(
      says.some(l => /ORPHAN_REPAIR_EXHAUSTED .*reason=".*malformed ticket lease/.test(l)),
      says.join('\n'),
    )
  })
})
