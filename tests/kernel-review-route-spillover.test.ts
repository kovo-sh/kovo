/**
 * R305-GEMINI-SPILLOVER reviewer route of the async post-merge kernel review (scripts/lib/kernel-review-route.mts):
 * Opus first; Neon on a non-coordinator AgY node only during a typed Opus outage with summed remote Gemini quota
 * >= 150%; else `wait` (deferred, never settled); an Opus probe an hour after the last outage. A Neon closer commit
 * passes the real `check-kernel-review.ts` with `Reviewed-by: gemini-4-neon-high`.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import type { AgyNodeRecord } from '../scripts/lib/agy-node-registry.mts'
import {
  KERNEL_REVIEW_ROUTE_FILE,
  R305_GEMINI_SPILLOVER_OPUS_RETRY_MS,
  decideKernelReviewRoute,
  kernelReviewRouteStatusLines,
  nextKernelReviewRoute,
  parseOpusQuotaOutage,
  recordReviewerSessionEnd,
} from '../scripts/lib/kernel-review-route.mts'
import { appendLedger, ledgerPath } from '../scripts/lib/post-merge-review-ledger.mts'

const ROOT = resolve(import.meta.dirname, '..')
const T0 = Date.parse('2026-12-19T12:00:00.000Z')
const node = (name: string, pct: number | null): AgyNodeRecord => ({
  node: name,
  online: true,
  agyVersion: '1.0.0',
  signedIn: true,
  account: `acct-${name}`,
  accountMasked: null,
  geminiRemainingPct: pct,
  updatedAt: new Date(T0 - 60_000).toISOString(),
})
const stateDir = (t: TestContext) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kr-route-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
/** A reviewer session on the Opus route proved an outage (open or re-stamp). */
const recordOpusOutage = (dir: string, detail: string, now: number) =>
  recordReviewerSessionEnd({
    stateDir: dir,
    reviewId: 'k-probe',
    route: { kind: 'opus' },
    end: { kind: 'quota_outage', detail },
    now,
  })
/** An Opus reviewer reached a verdict: whether it cleared an outage. */
const clearOpusOutage = (dir: string) =>
  recordReviewerSessionEnd({
    stateDir: dir,
    reviewId: 'k-probe',
    route: { kind: 'opus' },
    end: { kind: 'verdict', status: 'approved' },
    now: T0,
  }).includes('opus_outage_cleared')
const OUTAGE_LINE = JSON.stringify({
  type: 'assistant',
  message: {
    model: '<synthetic>',
    content: [
      {
        type: 'text',
        text: 'API Error: 503 {"type":"error","error":{"type":"pinned_account_unavailable","message":"out of quota"}}',
      },
    ],
  },
})

test('parseOpusQuotaOutage reads the typed 429/503 API error, also inside a stream-json frame', () => {
  assert.equal(parseOpusQuotaOutage(OUTAGE_LINE), 'http=503 type=pinned_account_unavailable')
  const raw = 'API Error: 429 {"type":"error","error":{"type":"rate_limit_error"}}'
  assert.equal(parseOpusQuotaOutage(raw), 'http=429 type=rate_limit_error')
  assert.equal(
    parseOpusQuotaOutage('API Error: 500 {"type":"error","error":{"type":"api_error"}}'),
    null,
  )
  assert.equal(parseOpusQuotaOutage('the reviewer mentioned quota and 503 in prose'), null)
})

test('no outage: Opus, without reading the AgY registry', () => {
  const nodes = () => assert.fail('registry read without an outage')
  const none = { kind: 'none' } as const
  const d = decideKernelReviewRoute({
    outage: none,
    cyberOutage: none,
    stopped: [],
    nodes,
    now: T0,
  })
  assert.deepEqual(d, { route: { kind: 'opus' }, probe: false })
})

test('Opus outage + summed remote Gemini 160% routes to neon on a non-coordinator node', t => {
  const dir = stateDir(t)
  recordOpusOutage(dir, 'http=503 type=pinned_account_unavailable', T0)
  const nodes = () => [node('node-b', 90), node('node-c', 70)]
  const d = nextKernelReviewRoute({ stateDir: dir, reviewId: 'k1', nodes, now: T0 + 60_000 })
  assert.deepEqual(d, { route: { kind: 'neon', node: 'node-b' }, probe: false })
  const lines = kernelReviewRouteStatusLines(dir)
  assert.match(
    lines[0]!,
    /opus_outage since=2026-12-19T12:00:00.000Z .*last=reviewer=neon node=node-b id=k1/,
  )
})

test('Gemini 140% gives wait: deferred with its reason, the outage kept, nothing ledgered', t => {
  const dir = stateDir(t)
  recordOpusOutage(dir, 'http=503 type=pinned_account_unavailable', T0)
  const nodes = () => [node('node-b', 70), node('node-c', 70)]
  const d = nextKernelReviewRoute({ stateDir: dir, reviewId: 'k1', nodes, now: T0 + 60_000 })
  assert.equal(d.route.kind, 'wait')
  assert.match(
    d.route.kind === 'wait' ? d.route.reason : '',
    /^opus_outage_gemini_below_150pct:sum=140$/,
  )
  assert.equal(existsSync(ledgerPath(dir)), false)
  assert.match(
    kernelReviewRouteStatusLines(dir)[0]!,
    /opus_outage .*last=reviewer=wait reason=opus_outage_gemini_below_150pct/,
  )
  // Still out: the next decision in the window waits again (never settles, never routes to Opus early).
  const again = nextKernelReviewRoute({ stateDir: dir, reviewId: 'k1', nodes, now: T0 + 120_000 })
  assert.equal(again.route.kind, 'wait')
})

test('an hour after the outage the route probes Opus once, the rest of that window stays on neon', t => {
  const dir = stateDir(t)
  recordOpusOutage(dir, 'http=503 type=pinned_account_unavailable', T0)
  const nodes = () => [node('node-b', 90), node('node-c', 70)]
  const at = T0 + R305_GEMINI_SPILLOVER_OPUS_RETRY_MS
  const probe = nextKernelReviewRoute({ stateDir: dir, reviewId: 'k1', nodes, now: at })
  assert.deepEqual(probe, { route: { kind: 'opus' }, probe: true })
  const next = nextKernelReviewRoute({ stateDir: dir, reviewId: 'k2', nodes, now: at + 1000 })
  assert.deepEqual(next.route, { kind: 'neon', node: 'node-b' })
  // The probe hit the outage again: re-stamped, the next probe is an hour later.
  recordOpusOutage(dir, 'http=503 type=pinned_account_unavailable', at + 5000)
  const doc = JSON.parse(readFileSync(join(dir, KERNEL_REVIEW_ROUTE_FILE), 'utf8'))
  assert.equal(doc.opusOutage.since, new Date(T0).toISOString())
  const held = nextKernelReviewRoute({ stateDir: dir, reviewId: 'k3', nodes, now: at + 60_000 })
  assert.equal(held.route.kind, 'neon')
  // An Opus verdict clears it: Opus again with no probe.
  assert.equal(clearOpusOutage(dir), true)
  const back = nextKernelReviewRoute({ stateDir: dir, reviewId: 'k4', nodes, now: at + 70_000 })
  assert.deepEqual(back, { route: { kind: 'opus' }, probe: false })
})

test('a coordinator-only Gemini node is never picked nor counted', t => {
  const dir = stateDir(t)
  recordOpusOutage(dir, 'http=503 type=pinned_account_unavailable', T0)
  const onlyLocal = () => [node('local', 100), node('node-b', 0)]
  const d = nextKernelReviewRoute({ stateDir: dir, reviewId: 'k1', nodes: onlyLocal, now: T0 + 1 })
  assert.equal(d.route.kind, 'wait')
  // local outranks every remote node on quota, yet the remote best is picked and local never counts toward 150%.
  const mixed = () => [node('local', 100), node('node-b', 90), node('node-c', 70)]
  const m = nextKernelReviewRoute({ stateDir: dir, reviewId: 'k2', nodes: mixed, now: T0 + 2 })
  assert.deepEqual(m.route, { kind: 'neon', node: 'node-b' })
  const short = () => [node('local', 100), node('node-b', 90), node('node-c', 50)]
  const s = nextKernelReviewRoute({ stateDir: dir, reviewId: 'k3', nodes: short, now: T0 + 3 })
  assert.equal(s.route.kind, 'wait')
})

test('status lists each in-flight kernel review with the route its review_started row carries', t => {
  const dir = stateDir(t)
  const row = {
    kind: 'review_started' as const,
    base: 'a',
    head: 'b',
    landed: ['b'],
    ts: new Date(T0).toISOString(),
  }
  appendLedger(ledgerPath(dir), [
    { ...row, reviewId: 'kernel-k1', backstopSec: 60, reviewer: { kind: 'neon', node: 'node-b' } },
    { ...row, reviewId: 'kernel-k2', backstopSec: 60, reviewer: { kind: 'opus' } },
  ])
  const lines = kernelReviewRouteStatusLines(dir)
  assert.deepEqual(lines.slice(1), [
    '    kernel-k1: reviewer=neon node=node-b',
    '    kernel-k2: reviewer=opus',
  ])
})

test('a Neon closer commit passes the real check-kernel-review.ts with Reviewed-by: gemini-4-neon-high', t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-kr-neon-close-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'commit.gpgsign=false', ...args], {
      cwd: repo,
      encoding: 'utf8',
      env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' },
    }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 'kr@example.invalid')
  git('config', 'user.name', 'KR Tester')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  git(
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'fix(oracle): optimistic merge\n\nPost-review: pending k-neon',
  )
  const check = (...args: string[]) =>
    spawnSync(
      process.execPath,
      [join(ROOT, 'scripts/check-kernel-review.ts'), '--root', repo, ...args],
      {
        encoding: 'utf8',
      },
    )
  const pending = check('--fail-on-pending')
  assert.notEqual(
    pending.status,
    0,
    `an open pending review must fail: ${pending.stdout}${pending.stderr}`,
  )
  mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })
  const fp = { id: 'k-neon-fp', side: 'fp', expected: { confirmed: false } }
  writeFileSync(
    join(repo, 'tests/parity/corpus/k-neon-fp.json'),
    `${JSON.stringify(fp, null, 2)}\n`,
  )
  git('add', '-A')
  git(
    'commit',
    '-q',
    '-m',
    'test(parity): pin k-neon-fp\n\nCloses-post-review: k-neon\nReviewed-by: gemini-4-neon-high k-neon-fp',
  )
  const closed = check('--fail-on-pending')
  assert.equal(closed.status, 0, `${closed.stdout}${closed.stderr}`)
  const list = check('--list-pending', '--json')
  assert.equal(list.status, 0, list.stderr)
  const doc = JSON.parse(list.stdout) as { open: unknown[]; closed: Array<{ reviewId: string }> }
  assert.deepEqual(doc.open, [])
  assert.deepEqual(
    doc.closed.map(c => c.reviewId),
    ['k-neon'],
  )
})
