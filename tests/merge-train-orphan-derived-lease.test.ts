/**
 * scripts/lib/merge-train-orphan-derived-lease.mts through the real orphan sweep: a hand-enqueued (unleased)
 * GATE_FAILED ticket gets a lease derived from its own branch diff (changed files + their same-named tests), recorded
 * on the ticket apart from its enqueue lease (`derivedLease`, `lease` stays null), and one repair dispatch whose real `kovo-dispatch --dry-run` plan carries
 * that lease into the pre-landing lease gate. An unreadable diff escalates `unleased_branch` (fail closed); a kernel
 * diff keeps the kernel lane (`--kernel-review`, `allowKernel`). Real git repos, real queue, real dispatcher planning.
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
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
const BRANCH = 'agents/hand-fix'
const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))
const tmp = (prefix: string) => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}

/** Temp repo: main holds two tests; `BRANCH` (hand-enqueued, no lease) changes `files`. */
function handBranchRepo(files: readonly string[]) {
  const dir = tmp('kovo-derived-lease-repo-')
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  const commit = (file: string) => {
    mkdirSync(dirname(join(dir, file)), { recursive: true })
    writeFileSync(join(dir, file), `${file} ${Math.random()}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', file)
  }
  git('init', '-q', '-b', 'main')
  for (const f of ['README.md', 'tests/widget.test.ts', 'tests/unrelated.test.ts']) commit(f)
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', BRANCH)
  for (const f of files) commit(f)
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  return { dir, base, sha }
}

/** Hand-enqueue `sha` (no lease), fail it GATE_FAILED with a gate log naming one test, run one sweep. */
function sweepHandTicket(repo: string, sha: string, kernelFiles: readonly string[] = []) {
  const state = tmp('kovo-derived-lease-state-')
  const file = join(state, 'merge-train-queue.json')
  q.enqueueBranch({ branch: BRANCH, sha, stream: 'hand-fix' }, { file })
  q.markFailed(BRANCH, sha, { file, status: 'GATE_FAILED', reason: 'gate red' })
  const logPath = join(state, 'gate.log')
  writeFileSync(logPath, 'FAIL tests/widget.test.ts\n')
  q.withQueue(file, (qq: Rec) => (qq.entries[0].logPath = logPath))
  const launched: { args: string[] }[] = []
  const says: string[] = []
  sweep.sweepOrphanRepairs({
    file,
    env: { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
    repo,
    intervalMs: MINUTE,
    now: () => Date.now() + 2 * MINUTE,
    say: (l: string) => says.push(l),
    processTable: () => [],
    acquireClaim: () => ({ release() {} }),
    kernelDiff: () => [...kernelFiles],
    spawnDispatch: (job: { args: string[] }) => (launched.push(job), 4242),
  })
  const ticket = q.readQueue(file).entries[0] as Rec
  return { launched, says, ticket, state }
}

const manifestOf = (args: readonly string[]) =>
  JSON.parse(readFileSync(args[args.indexOf('--dag') + 1]!, 'utf8')) as { jobs: Rec[] }

describe('orphan repair derives a lease for an unleased ticket', () => {
  test('an unleased GATE_FAILED ticket gets a derived lease, recorded on the ticket, and one repair dispatch', () => {
    const f = handBranchRepo(['src/widget.ts', 'docs/widget.md'])
    const { launched, says, ticket } = sweepHandTicket(f.dir, f.sha)
    const derived = ['docs/widget.md', 'src/widget.ts', 'tests/widget.test.ts']
    assert.equal(launched.length, 1, says.join('\n'))
    assert.ok(!says.some(l => /ORPHAN_REPAIR_ESCALATED/.test(l)), says.join('\n'))
    assert.deepEqual(ticket.derivedLease, { sha: f.sha, globs: derived, allowLedgers: false })
    assert.equal(ticket.lease, null, 'the enqueue lease stays the owner\'s (unleased)')
    const args = launched[0]!.args
    assert.deepEqual(args.slice(-2), ['--pool', 'auto'], 'a non-kernel diff keeps the pool lane')
    assert.deepEqual(manifestOf(args).jobs[0]!.lease, derived)
    // The real dispatcher plans the repair under that lease: the branch's own files pass its landing gate.
    const r = spawnSync(process.execPath, [SCRIPT, ...args, '--dry-run', '--json'], {
      cwd: f.dir,
      encoding: 'utf8',
      env: { ...process.env, KOVO_POOL_OFF: '1', CI: '' },
    })
    assert.equal(r.status, 0, r.stderr)
    const plan = JSON.parse(r.stdout) as Rec
    const [job] = plan.jobs
    assert.deepEqual([job.lease, job.allowLedgers], [derived, false])
    const verdict = leaseLib.preLandingLeaseVerdict(job, { ...plan, baseSha: f.base }, BRANCH)
    assert.equal(verdict?.ok, true, JSON.stringify(verdict))
  })

  test('an explicit lease at enqueue replaces the derived one (never re-derived over it)', () => {
    const f = handBranchRepo(['src/widget.ts'])
    const { ticket, state } = sweepHandTicket(f.dir, f.sha)
    assert.equal(ticket.derivedLease.sha, f.sha)
    const file = join(state, 'merge-train-queue.json')
    q.enqueueBranch({ branch: BRANCH, sha: f.sha, lease: ['src/**'] }, { file })
    const after = q.readQueue(file).entries[0] as Rec
    assert.deepEqual(after.lease, { globs: ['src/**'], allowLedgers: true })
    assert.equal(after.derivedLease, undefined)
  })

  test('an unreadable branch diff escalates unleased_branch: no dispatch, no lease recorded', () => {
    const f = handBranchRepo(['src/widget.ts'])
    const gone = 'f'.repeat(40) // the ticket sha is not in the repo: git cannot read its diff
    const { launched, says, ticket, state } = sweepHandTicket(f.dir, gone)
    assert.equal(launched.length, 0)
    assert.ok(
      says.some(l => /ORPHAN_REPAIR_ESCALATED .*reason=unleased_branch backlog=none/.test(l)),
      says.join('\n'),
    )
    assert.equal(ticket.orphanRepairEscalation.reason, 'unleased_branch')
    assert.match(ticket.orphanRepairEscalation.detail, /unreadable/)
    assert.equal(ticket.lease, null)
    assert.equal(ticket.derivedLease, undefined)
    assert.equal(ticket.orphanRepairPendingSha, undefined, 'the pending marker is cleared')
    const ledger = readFileSync(join(state, 'dispatch-rejections.jsonl'), 'utf8')
    assert.match(ledger, /ORPHAN_REPAIR_ESCALATED:unleased_branch/)
    assert.equal(
      existsSync(join(state, 'coord-backlog.jsonl')),
      false,
      'no file names a backlog row',
    )
  })

  test('a kernel diff routes the derived-lease repair to the kernel lane', () => {
    const kernelFile = 'src/server/kernel/verdict.ts'
    const f = handBranchRepo([kernelFile])
    const { launched, says, ticket } = sweepHandTicket(f.dir, f.sha, [kernelFile])
    assert.equal(launched.length, 1, says.join('\n'))
    assert.deepEqual(ticket.derivedLease, { sha: f.sha, globs: [kernelFile], allowLedgers: false })
    const args = launched[0]!.args
    assert.ok(args.includes('--kernel-review'), args.join(' '))
    assert.ok(!args.includes('--pool'), args.join(' '))
    const [job] = manifestOf(args).jobs
    assert.deepEqual([job!.allowKernel, job!.lease], [true, [kernelFile]])
    assert.ok(
      says.some(l => /ORPHAN_REPAIR .*route=opus\+kernel\/bounded/.test(l)),
      says.join('\n'),
    )
  })
})
