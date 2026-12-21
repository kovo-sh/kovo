/**
 * Dispatcher -> child argv round trip of `scripts/lib/kernel-post-merge-review.mts` (pmr-5ad4298a81a7): the real
 * script is spawned end to end with exactly the argv the dispatcher builds (`reviewChildArgv`), so the child's strict
 * `parseArgs` must accept every flag and the dispatcher's reviewer route must reach the child's ledger row (`tier`).
 * No pool, reviewer or network: the landed commit carries no fuzz suite, so the child's pool fuzz is a `setup`
 * inconclusive before any placement and the attempt settles `review_error` at once.
 * Also: the dispatcher's post-release recovery re-dispatch (kernel-post-review-recovery-rerun.mts): a recovery drain
 * that found the dispatch lock busy wrote the recovered health first, so the holder's re-read re-runs its deferrals.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  type KernelPostReviewOutcome,
  type ReviewChildArgs,
  reviewChildArgv,
} from '../scripts/lib/kernel-post-merge-review.mts'
import { rerunDeferredAfterRecovery } from '../scripts/lib/kernel-post-review-recovery-rerun.mts'
import { appendLedger, ledgerPath, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const SCRIPT = join(ROOT, 'scripts/lib/kernel-post-merge-review.mts')

function fixture(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kpmr-argv-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const gate = join(dir, 'gate')
  mkdirSync(repo, { recursive: true })
  mkdirSync(gate, { recursive: true })
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't' },
    ...{ GIT_COMMITTER_EMAIL: 't@example.invalid', GIT_CONFIG_GLOBAL: '/dev/null' },
    GIT_CONFIG_NOSYSTEM: '1',
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: gate,
    // Never reached: a placement attempt would fail loudly instead of touching the real pool.
    KOVO_R305_POOL_SCHEDULER_BIN: join(dir, 'no-pool-scheduler.mjs'),
  }
  delete env.NODE_TEST_CONTEXT
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'kernel.txt'), 'v0\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(repo, 'kernel.txt'), 'v1\n')
  git('commit', '-q', '-am', 'kernel change')
  const head = git('rev-parse', 'HEAD')
  const spawnChild = (argv: readonly string[]) =>
    spawnSync(process.execPath, [SCRIPT, ...argv], { cwd: repo, encoding: 'utf8', env })
  return { repo, gate, base, head, spawnChild }
}

for (const kind of ['opus', 'cyber'] as const) {
  test(`the dispatcher's ${kind} child argv is accepted and its route reaches the child's ledger row`, t => {
    const f = fixture(t)
    const child: ReviewChildArgs = {
      id: `k-argv-${kind}`,
      pendingSha: f.head,
      base: f.base,
      head: f.head,
      repoDir: f.repo,
      stateDir: f.gate,
      route: { kind },
    }
    // The dispatcher's `review_started` row (same fields) that this child's attempt settles.
    const rid = `kernel-${child.id}`
    const ts = new Date().toISOString()
    const range = { reviewId: rid, base: f.base, head: f.head, landed: [f.head] }
    appendLedger(ledgerPath(f.gate), [
      { kind: 'review_started', ...range, ts, backstopSec: 60, reviewer: child.route },
    ])
    const r = f.spawnChild(reviewChildArgv(child))
    assert.equal(r.status, 1, r.stderr)
    assert.doesNotMatch(r.stderr, /KERNEL_POST_REVIEW_INFRA|usage:/, r.stderr)
    assert.match(r.stderr, new RegExp(`R305_POST_MERGE_ERROR id=${child.id} class=review_failed`))
    const rows = readLedger(ledgerPath(f.gate)).records.filter(
      rec => rec.kind === 'review_error' && rec.reviewId === rid,
    )
    assert.equal(rows.length, 1, JSON.stringify(rows))
    const row = rows[0] as Record<string, unknown>
    assert.equal(row.tier, kind === 'cyber' ? 'opus-cyber' : 'opus')
    assert.equal(row.base, f.base)
    assert.equal(row.head, f.head)
    assert.match(String(row.reason), /fuzz suite .* missing at/)
  })
}

test('the child fails closed on an unknown route or flag, and defaults a manual run to Opus', t => {
  const f = fixture(t)
  const child: ReviewChildArgs = {
    id: 'k-argv-strict',
    pendingSha: f.head,
    base: f.base,
    head: f.head,
    repoDir: f.repo,
    stateDir: f.gate,
    route: { kind: 'opus' },
  }
  const argv = reviewChildArgv(child)
  const at = argv.indexOf('--reviewer')
  assert.ok(at > 0, 'the dispatcher always pins the route')
  const bad = [...argv.slice(0, at), '--reviewer', 'gemini']
  const r1 = f.spawnChild(bad)
  assert.equal(r1.status, 2)
  assert.match(r1.stderr, /KERNEL_POST_REVIEW_INFRA fatal: .*--reviewer must be opus or cyber/)
  const r2 = f.spawnChild([...argv, '--reviewer-node', 'n1'])
  assert.equal(r2.status, 2)
  assert.match(r2.stderr, /KERNEL_POST_REVIEW_INFRA fatal: .*reviewer-node/)
  const r3 = f.spawnChild(argv.filter(a => a !== '--review-id' && a !== child.id))
  assert.equal(r3.status, 2)
  assert.match(r3.stderr, /--review-id is required/)
  assert.equal(readLedger(ledgerPath(f.gate)).records.length, 0, 'a rejected argv writes no row')
  const manual = f.spawnChild(argv.slice(0, at))
  assert.equal(manual.status, 1, manual.stderr)
  const row = readLedger(ledgerPath(f.gate)).records.find(rec => rec.kind === 'review_error') as
    | Record<string, unknown>
    | undefined
  assert.equal(row?.tier, 'opus')
})

const pass: KernelPostReviewOutcome[] = [
  { kind: 'dispatched', id: 'probe', base: 'a', head: 'b' },
  { kind: 'deferred_auth_outage', id: 'k1' },
  { kind: 'approved', id: 'k0' },
  { kind: 'deferred_auth_outage', id: 'k2' },
]

test('recovered after the pass: the deferred ids are re-dispatched and replace their deferrals', async () => {
  const lines: string[] = []
  let reruns = 0
  const out = await rerunDeferredAfterRecovery(pass, {
    outageNow: () => false,
    rerun: async () => {
      reruns += 1
      return [
        { kind: 'in_flight', id: 'probe' },
        { kind: 'approved', id: 'k0' },
        { kind: 'dispatched', id: 'k1', base: 'a', head: 'c' },
        { kind: 'dispatched', id: 'k2', base: 'a', head: 'd' },
      ]
    },
    say: l => lines.push(l),
  })
  assert.equal(reruns, 1)
  assert.deepEqual(out, [
    { kind: 'dispatched', id: 'probe', base: 'a', head: 'b' },
    { kind: 'approved', id: 'k0' },
    { kind: 'dispatched', id: 'k1', base: 'a', head: 'c' },
    { kind: 'dispatched', id: 'k2', base: 'a', head: 'd' },
  ])
  assert.match(lines.join('\n'), /R305_POST_MERGE_RECOVERED_REDISPATCH deferred=k1,k2/)
})

test('a re-run that is itself busy keeps the busy outcome (that holder re-checks on its own release)', async () => {
  const out = await rerunDeferredAfterRecovery(pass, {
    outageNow: () => false,
    rerun: async () => [{ kind: 'busy' }],
    say: () => {},
  })
  assert.deepEqual(
    out.map(d => d.kind),
    ['dispatched', 'approved', 'busy'],
  )
})

test('a still-open outage, or a pass with no deferrals, never re-runs', async () => {
  const rerun = async (): Promise<KernelPostReviewOutcome[]> => assert.fail('must not re-run')
  assert.deepEqual(
    await rerunDeferredAfterRecovery(pass, { outageNow: () => true, rerun, say: () => {} }),
    pass,
  )
  const none = pass.filter(d => d.kind !== 'deferred_auth_outage')
  let read = false
  const outageNow = () => ((read = true), false)
  assert.deepEqual(
    await rerunDeferredAfterRecovery(none, { outageNow, rerun, say: () => {} }),
    none,
  )
  assert.equal(read, false, 'no deferral: health is not even re-read')
})
