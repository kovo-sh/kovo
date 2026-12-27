/**
 * R305-OPUS-ONLY reviewer route of the async post-merge kernel review (scripts/lib/kernel-review-route.mts): regular
 * Opus first; Opus Cyber on a regular-Opus safety stop (exit 42) or typed quota outage; else `wait` (deferred, never
 * settled); the hourly probe of each Opus tier stays. No code path launches a Gemini / Neon reviewer, and a route doc
 * or ledger row written by the retired Gemini-spillover code still parses.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { type TestContext, test } from 'node:test'
import { runPooledRedblue } from '../scripts/lib/kernel-post-review-pool-session.mts'
import {
  KERNEL_REVIEW_ROUTE_FILE,
  R305_GEMINI_SPILLOVER_OPUS_RETRY_MS,
  type KernelReviewerRoute,
  type ReviewerSessionEnd,
  decideKernelReviewRoute,
  kernelReviewRouteStatusLines,
  nextKernelReviewRoute,
  parseOpusQuotaOutage,
  recordReviewerSessionEnd,
} from '../scripts/lib/kernel-review-route.mts'
import {
  recordReviewerAuthOutage,
  readReviewerHealth,
} from '../scripts/lib/post-merge-review-health.mts'
import { appendLedger, ledgerPath } from '../scripts/lib/post-merge-review-ledger.mts'
import { schedulerPool } from '../scripts/lib/post-land-pool-verifier.mts'

const ROOT = resolve(import.meta.dirname, '..')
const LOOP = join(ROOT, 'scripts', 'kernel-review-loop.mjs')
const FAKE_POOL = join(ROOT, 'tests', 'helpers', 'fake-pool-scheduler.mts')
const T0 = Date.parse('2026-12-19T12:00:00.000Z')
const OUTAGE: ReviewerSessionEnd = { kind: 'quota_outage', detail: 'http=503 type=x' }
const STOP: ReviewerSessionEnd = { kind: 'safety_stop', detail: 'reviewer=opus exit=42' }
const stateDir = (t: TestContext) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kr-opus-only-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
const end = (
  dir: string,
  id: string,
  route: KernelReviewerRoute,
  e: ReviewerSessionEnd,
  now: number,
) => recordReviewerSessionEnd({ stateDir: dir, reviewId: id, route, end: e, now })
const decide = (dir: string, reviewId: string, now: number) =>
  nextKernelReviewRoute({ stateDir: dir, reviewId, now })
const readRoute = (dir: string) =>
  JSON.parse(readFileSync(join(dir, KERNEL_REVIEW_ROUTE_FILE), 'utf8'))

test('parseOpusQuotaOutage reads the typed 429/503 API error, also inside a stream-json frame', () => {
  const text = 'API Error: 503 {"type":"error","error":{"type":"pinned_account_unavailable"}}'
  const frame = JSON.stringify({
    type: 'assistant',
    message: { content: [{ type: 'text', text }] },
  })
  assert.equal(parseOpusQuotaOutage(frame), 'http=503 type=pinned_account_unavailable')
  const raw = 'API Error: 429 {"type":"error","error":{"type":"rate_limit_error"}}'
  assert.equal(parseOpusQuotaOutage(raw), 'http=429 type=rate_limit_error')
  assert.equal(parseOpusQuotaOutage('API Error: 500 {"type":"error","error":{"type":"x"}}'), null)
  assert.equal(parseOpusQuotaOutage('the reviewer mentioned quota and 503 in prose'), null)
})

test('no outage: regular Opus', () => {
  const none = { kind: 'none' } as const
  const d = decideKernelReviewRoute({ outage: none, cyberOutage: none, stopped: [], now: T0 })
  assert.deepEqual(d, { route: { kind: 'opus' }, probe: false })
})

test('a regular-Opus exit 42 routes that review to cyber; an Opus quota outage routes every review to cyber', t => {
  const dir = stateDir(t)
  assert.equal(end(dir, 'k1', { kind: 'opus' }, STOP, T0), 'tier=opus safety_stop escalate=cyber')
  assert.deepEqual(decide(dir, 'k1', T0 + 1), { route: { kind: 'cyber' }, probe: false })
  assert.deepEqual(decide(dir, 'k2', T0 + 2), { route: { kind: 'opus' }, probe: false })
  end(dir, 'k2', { kind: 'opus' }, OUTAGE, T0 + 3)
  assert.deepEqual(decide(dir, 'k3', T0 + 4), { route: { kind: 'cyber' }, probe: false })
  assert.match(
    kernelReviewRouteStatusLines(dir)[0]!,
    /opus_outage since=.*last=reviewer=cyber id=k3/,
  )
})

test('an Opus outage plus a Cyber outage gives wait (no Gemini input exists), then the hourly probes reopen', t => {
  const dir = stateDir(t)
  end(dir, 'k0', { kind: 'opus' }, OUTAGE, T0)
  end(dir, 'k0', { kind: 'cyber' }, { kind: 'quota_outage', detail: 'cyber-env-missing' }, T0 + 1)
  const w = decide(dir, 'k1', T0 + 60_000)
  assert.deepEqual(w, { route: { kind: 'wait', reason: 'opus_outage_cyber_outage' }, probe: false })
  assert.equal(existsSync(ledgerPath(dir)), false, 'a wait writes no ledger row')
  assert.match(
    kernelReviewRouteStatusLines(dir)[0]!,
    /last=reviewer=wait reason=opus_outage_cyber_outage/,
  )
  // An hour on: one Opus probe, then (Opus re-stamped by the probe decision) one Cyber probe, then wait again.
  const at = T0 + R305_GEMINI_SPILLOVER_OPUS_RETRY_MS
  assert.deepEqual(decide(dir, 'k1', at), { route: { kind: 'opus' }, probe: true })
  assert.deepEqual(decide(dir, 'k2', at + 1), { route: { kind: 'cyber' }, probe: true })
  assert.equal(decide(dir, 'k3', at + 2).route.kind, 'wait')
  // A Cyber verdict clears only the Cyber outage.
  end(
    dir,
    'k2',
    { kind: 'cyber' },
    { kind: 'verdict', status: 'approved', startedAt: at + 1 },
    at + 3,
  )
  assert.deepEqual(decide(dir, 'k4', at + 4).route, { kind: 'cyber' })
})

test('both Opus tiers safety-stopped for a review: wait, never a third tier', () => {
  const none = { kind: 'none' } as const
  const d = decideKernelReviewRoute({
    outage: none,
    cyberOutage: none,
    stopped: ['opus', 'cyber'],
    now: T0,
  })
  assert.deepEqual(d.route, { kind: 'wait', reason: 'opus_safety_stop_cyber_safety_stop' })
})

test('a route doc and a ledger row written by the retired Gemini-spillover code still parse', t => {
  const dir = stateDir(t)
  const old = {
    schema: 'kovo.kernel-review-route.v1',
    opusOutage: {
      since: '2026-12-19T11:00:00.000Z',
      checkedAt: '2026-12-19T11:30:00.000Z',
      detail: 'http=503',
    },
    cyberOutage: null,
    safetyStops: {
      k1: {
        tiers: ['opus', 'cyber', 'neon'],
        at: '2026-12-19T11:40:00.000Z',
        detail: 'reviewer=neon exit=42',
      },
      k2: { tiers: ['neon'], at: '2026-12-19T11:41:00.000Z', detail: 'reviewer=neon exit=42' },
    },
    geminiSpillover: { minSumPct: 150 },
    last: { at: '2026-12-19T11:45:00.000Z', reviewId: 'k2', route: 'reviewer=neon node=node-b' },
  }
  writeFileSync(join(dir, KERNEL_REVIEW_ROUTE_FILE), JSON.stringify(old))
  const row = {
    kind: 'review_started' as const,
    base: 'a',
    head: 'b',
    landed: ['b'],
    ts: old.last.at,
  }
  const neon = { kind: 'neon', node: 'node-b' } as unknown as KernelReviewerRoute
  appendLedger(ledgerPath(dir), [
    { ...row, reviewId: 'kernel-k1', backstopSec: 60, reviewer: neon },
    { ...row, reviewId: 'kernel-k3', backstopSec: 60, reviewer: { kind: 'cyber' } },
  ])
  const lines = kernelReviewRouteStatusLines(dir)
  assert.match(lines[0]!, /opus_outage since=2026-12-19T11:00:00.000Z/)
  assert.deepEqual(lines.slice(1, 3), [
    '    kernel-k1: reviewer=neon (retired)',
    '    kernel-k3: reviewer=cyber',
  ])
  assert.match(lines[3]!, /k1: safety_stop tiers=opus,cyber escalate=wait/)
  assert.equal(lines.length, 4, 'the neon-only stop of k2 is dropped')
  assert.deepEqual(decide(dir, 'k1', T0).route, {
    kind: 'wait',
    reason: 'opus_safety_stop_cyber_safety_stop',
  })
  assert.deepEqual(decide(dir, 'k2', T0 + 1).route, { kind: 'cyber' })
  const doc = JSON.parse(readFileSync(join(dir, KERNEL_REVIEW_ROUTE_FILE), 'utf8'))
  assert.deepEqual(Object.keys(doc).sort(), [
    'cyberOutage',
    'last',
    'opusOutage',
    'safetyStops',
    'schema',
  ])
  assert.deepEqual(Object.keys(doc.safetyStops), ['k1'])
  assert.equal(doc.opusOutage.since, '2026-12-19T11:00:00.000Z')
})

test('static: no Gemini / Neon reviewer launch is left in the post-merge route files', () => {
  const files = [
    'scripts/lib/kernel-review-route.mts',
    'scripts/lib/kernel-review-launcher.mts',
    'scripts/kernel-review-loop.mjs',
    'scripts/lib/kernel-review-loop-options.mts',
    'scripts/lib/kernel-review-loop-plan.mts',
    'scripts/lib/kernel-post-merge-review.mts',
    'scripts/lib/kernel-post-review-pool-session.mts',
  ]
  const banned = [
    'dispatch-agy',
    'KERNEL_REVIEW_NEON_MODEL',
    'gemini-4-neon',
    'selectGeminiSpillover',
    'agy-node-registry',
    'agy_node',
    "'neon'",
    'reviewer-node',
  ]
  for (const f of files) {
    const src = readFileSync(join(ROOT, f), 'utf8')
    for (const b of banned) assert.equal(src.includes(b), false, `${f} still names ${b}`)
  }
})

function loopFixture(t: TestContext, standIn: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kr-opus-loop-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const wt = join(dir, 'wt')
  const env = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't' },
    ...{
      GIT_COMMITTER_EMAIL: 't@example.invalid',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
    },
    HOME: dir,
    KOVO_CYBER_ENV_FILE: join(dir, 'absent-cyber.env'),
    KOVO_REDBLUE_DISPATCH_BIN: join(dir, 'stand-in.mjs'),
    KOVO_FAKE_POOL_LOG: join(dir, 'pool.jsonl'),
  }
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: wt, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  mkdirSync(join(wt, 'tests'), { recursive: true })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(wt, 'tests/kernel-property-fn-fp-fuzzer.test.ts'), '')
  writeFileSync(join(wt, 'kernel.txt'), 'v0\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  writeFileSync(join(wt, 'kernel.txt'), 'v1\n')
  git('commit', '-q', '-am', 'kernel change')
  const head = git('rev-parse', 'HEAD')
  writeFileSync(env.KOVO_REDBLUE_DISPATCH_BIN, standIn)
  const argv = (...extra: string[]) => [
    ...['--worktree', wt, '--base', base, '--bypass-id', 'k-opus-fp', '--max-rounds', '1'],
    ...['--max-fuzz-fixes', '0', '--fuzz-attested', head, '--log-dir', join(dir, 'logs'), ...extra],
  ]
  const loop = (...extra: string[]) =>
    spawnSync(process.execPath, [LOOP, ...argv(...extra)], { cwd: wt, encoding: 'utf8', env })
  // The scheduler children inherit this process's env (schedulerPool): point the fake's log at this test's dir.
  const prior = process.env.KOVO_FAKE_POOL_LOG
  process.env.KOVO_FAKE_POOL_LOG = env.KOVO_FAKE_POOL_LOG
  t.after(() => {
    if (prior === undefined) delete process.env.KOVO_FAKE_POOL_LOG
    else process.env.KOVO_FAKE_POOL_LOG = prior
  })
  return { env, argv, loop, pool: { ...schedulerPool(wt, FAKE_POOL), env } }
}

test('the real loop CLI: an Opus dispatch-worker reviewer only; Neon flags and a non-Opus trailer model are refused', t => {
  const { loop } = loopFixture(t, '')
  const plan = loop('--dry-run')
  assert.equal(plan.status, 0, plan.stderr)
  const p = JSON.parse(plan.stdout)
  assert.deepEqual(p.dispatchRoute, { kind: 'opus', refusal: null })
  assert.match(p.reviewer.args[0], /stand-in\.mjs$/)
  assert.deepEqual(p.reviewer.args.slice(1, 5), ['--tier', 'standard', '--mode', 'implement'])
  for (const bad of [
    ['--reviewer-model', 'gemini-4-neon-high'],
    ['--reviewer-node', 'node-b'],
    ['--reviewer-route', 'neon'],
  ]) {
    const r = loop(...bad, '--dry-run')
    assert.equal(r.status, 2, `${bad.join(' ')} must be a usage error: ${r.stdout}`)
  }
})

test('pool-placed Opus reviewer: unpinned pick, and a typed 503 outage comes back as opusOutage', async t => {
  const outage = `
process.stdout.write('API Error: 503 {"type":"error","error":{"type":"pinned_account_unavailable"}}\\n')
process.exitCode = 1
`
  const { argv, env, pool } = loopFixture(t, outage)
  const lines: string[] = []
  const res = await runPooledRedblue({ argv: argv(), env, pool, say: l => void lines.push(l) })
  assert.equal(res.opusOutage, 'http=503 type=pinned_account_unavailable', lines.join('\n'))
  const picks = readFileSync(env.KOVO_FAKE_POOL_LOG, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(l => JSON.parse(l) as string[])
    .filter(a => a[0] === 'pick')
  assert.ok(picks.length > 0)
  assert.equal(picks[0]!.includes('--node-name'), false)
  assert.ok(lines.some(l => l.includes('R305_OPUS_REVIEWER_OUTAGE role=reviewer')))
})

test('a verdict clears a tier outage only when its session started after the outage opened', t => {
  const dir = stateDir(t)
  end(dir, 'k0', { kind: 'opus' }, OUTAGE, T0)
  const verdict = (startedAt: number) =>
    ({ kind: 'verdict', status: 'approved', startedAt }) as const
  // A session already running when the outage opened (or started that very ms) proves nothing about it.
  for (const startedAt of [T0 - 60_000, T0]) {
    const note = end(dir, 'k1', { kind: 'opus' }, verdict(startedAt), T0 + 1000)
    assert.match(note, /^tier=opus verdict opus_outage_kept \(session started /)
    assert.equal(readRoute(dir).opusOutage.since, new Date(T0).toISOString())
  }
  // Its safety stops still drop; the outage stays.
  end(dir, 'k2', { kind: 'opus' }, STOP, T0 + 2000)
  end(dir, 'k2', { kind: 'cyber' }, verdict(T0 - 1), T0 + 3000)
  assert.deepEqual(readRoute(dir).safetyStops, {})
  assert.notEqual(readRoute(dir).opusOutage, null)
  // The hourly probe's session started after `since`: its verdict clears the outage.
  const probe = T0 + R305_GEMINI_SPILLOVER_OPUS_RETRY_MS
  assert.equal(
    end(dir, 'k3', { kind: 'opus' }, verdict(probe), probe + 1000),
    'tier=opus verdict opus_outage_cleared',
  )
  assert.equal(readRoute(dir).opusOutage, null)
})

test('a Cyber launch whose custody file pins another model fails closed (proxy-model-mismatch)', t => {
  const { env, loop } = loopFixture(t, 'process.exitCode = 0\n')
  const custody = (model: string) =>
    writeFileSync(
      env.KOVO_CYBER_ENV_FILE,
      `ANTHROPIC_BASE_URL=http://127.0.0.1:9\nANTHROPIC_AUTH_TOKEN=t\nKOVO_CYBER_OPUS56_MODEL=${model}\n`,
    )
  custody('claude-sonnet-5-5')
  const plan = JSON.parse(loop('--reviewer-route', 'cyber', '--dry-run').stdout)
  assert.match(
    plan.dispatchRoute.refusal,
    /^proxy-model-mismatch: proxy pins claude-sonnet-5-5, reviewer model is claude-opus-5-6$/,
  )
  // The real loop refuses before any session starts: no pool pick, no stand-in run.
  const run = loop('--reviewer-route', 'cyber')
  assert.equal(run.status, 1, run.stdout)
  assert.match(run.stdout, /DONE status=error/)
  assert.match(
    run.stdout,
    /review dispatch refused: proxy-model-mismatch: proxy pins claude-sonnet-5-5/,
  )
  assert.equal(existsSync(env.KOVO_FAKE_POOL_LOG), false)
  // A matching pin, or no custody file here (the node refuses cyber-env-missing), is not a refusal.
  custody('claude-opus-5-6')
  assert.equal(
    JSON.parse(loop('--reviewer-route', 'cyber', '--dry-run').stdout).dispatchRoute.refusal,
    null,
  )
  rmSync(env.KOVO_CYBER_ENV_FILE)
  assert.equal(
    JSON.parse(loop('--reviewer-route', 'cyber', '--dry-run').stdout).dispatchRoute.refusal,
    null,
  )
})

test('a host fuzz-red rejection (no reviewer session) leaves the route outage and auth health untouched', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kr-host-red-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const gate = join(dir, 'gate')
  mkdirSync(join(repo, 'tests'), { recursive: true })
  mkdirSync(gate, { recursive: true })
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't' },
    ...{
      GIT_COMMITTER_EMAIL: 't@example.invalid',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
    },
    HOME: dir,
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: gate,
    KOVO_R305_POOL_SCHEDULER_BIN: FAKE_POOL,
    KOVO_REDBLUE_DISPATCH_BIN: join(dir, 'never-runs.mjs'),
  }
  // The node-side `node --test` must run as a top-level runner, not a child of this test's runner.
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
  writeFileSync(
    join(repo, 'tests/kernel-property-fn-fp-fuzzer.test.ts'),
    "import { test } from 'node:test'\ntest('fp case red', () => { throw new Error('confirmed on a clean twin') })\n",
  )
  git('add', '-A')
  git('commit', '-q', '-m', 'kernel change')
  const head = git('rev-parse', 'HEAD')
  const opusOutage = {
    since: new Date(T0).toISOString(),
    checkedAt: new Date(T0).toISOString(),
    detail: 'http=503',
  }
  const routeDoc = `${JSON.stringify({ schema: 'kovo.kernel-review-route.v1', opusOutage, cyberOutage: null, safetyStops: {}, last: null })}\n`
  writeFileSync(join(gate, KERNEL_REVIEW_ROUTE_FILE), routeDoc)
  recordReviewerAuthOutage(
    gate,
    {
      kind: 'model',
      reviewId: 'kernel-k0',
      error: 'auth-missing',
      now: new Date(T0).toISOString(),
    },
    () => {},
  )
  const health = () => readReviewerHealth(gate, 'model').status
  const before = health()
  assert.notEqual(before, 'ok')
  const r = spawnSync(
    process.execPath,
    [
      join(ROOT, 'scripts/lib/kernel-post-merge-review.mts'),
      ...[
        'run',
        '--review-id',
        'k-host-red',
        '--pending-sha',
        head,
        '--base',
        base,
        '--head',
        head,
      ],
      ...['--repo-dir', repo, '--state-dir', gate, '--reviewer', 'opus'],
    ],
    { cwd: repo, encoding: 'utf8', env },
  )
  assert.match(
    r.stderr,
    /R305_POST_MERGE_HOST_VERDICT id=k-host-red no reviewer session ran/,
    r.stderr,
  )
  assert.equal(
    readFileSync(join(gate, KERNEL_REVIEW_ROUTE_FILE), 'utf8'),
    routeDoc,
    'route doc untouched',
  )
  assert.equal(health(), before, 'auth health untouched')
  assert.equal(existsSync(join(dir, 'never-runs.mjs')), false)
})
