/**
 * Post-merge review must never go silently blind on a missing Claude login:
 *   - the review child always spawns, even with no local Claude credential (opus-diff-review.mjs routes to
 *     authenticated pool nodes); a reviewer outcome with `authMissing` or the CLI login prompt is
 *     `review_error { errorClass: 'auth_missing' }`, any other failure `review_failed`;
 *   - `merge-queue-daemon --status` (collectSilentFailures) reports POST_MERGE_REVIEW_BLIND for >= 3 consecutive
 *     errors or an auth_missing error newer than the latest review_done, and clears after a later review_done;
 *   - `check-post-merge-review.mts --replay-errors` (real process) re-runs only ranges whose latest outcome is an
 *     error, resolving branch shas from the merge-train queue, and replays without probing local Claude auth;
 *   - a review child killed with the consumer's cgroup (started, no outcome, no live log past its backstop) is
 *     ledgered once as `review_error { errorClass: 'review_orphaned' }` by the first reader; the child is spawned in
 *     its own `systemd-run --user --scope` unit when user systemd is usable, else as a plain detached child.
 * Hermetic: temp git repo + state dir, KOVO_OPUS_REVIEW_CMD stub reviewer (never real `claude`), KOVO_POOL_OFF=1.
 */
import assert from 'node:assert/strict'
import { spawnSync, type spawn } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { planReplay } from '../scripts/check-post-merge-review.mts'
import {
  collectSilentFailures,
  silentFailureLines,
} from '../scripts/lib/merge-queue-silent-failures.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import * as pmr from '../scripts/lib/post-merge-review.mts'
import { claudeAuthWarning } from '../scripts/lib/dispatch-claude-auth.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK = join(ROOT, 'scripts', 'check-post-merge-review.mts')
process.env.KOVO_POST_MERGE_P0_AUTODISPATCH = '0'
const LOGIN = 'Not logged in · Please run /login'
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pmr-test',
  GIT_AUTHOR_EMAIL: 'pmr@test.local',
  GIT_COMMITTER_NAME: 'pmr-test',
  GIT_COMMITTER_EMAIL: 'pmr@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-pmr-replay-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-pmr-replay-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (f: string, c: string) => {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), c)
    git('add', '-A')
    git('commit', '-q', '-m', `edit ${f}`)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit('src/base.ts', 'export {}\n')
  const head = commit('src/x.ts', 'export const x = 1\n')
  const range = {
    repo,
    baseSha: base,
    headSha: head,
    branches: [{ name: 'agents/x', sha: head }],
    stateDir,
    queueFile: join(stateDir, 'review-queue.json'),
  }
  return { repo, stateDir, base, head, range }
}

const records = (stateDir: string) => ledger.readLedger(ledger.ledgerPath(stateDir)).records
const ev = (
  kind: 'review_started' | 'review_done' | 'review_error',
  n: number,
  ts: string,
  errorClass: ledger.ReviewErrorClass = 'review_failed',
): ledger.LedgerRecord => {
  const ctx = {
    reviewId: `rv-${n}`,
    base: `${n}`.repeat(40),
    head: `${n + 1}`.repeat(40),
    landed: [`agents/b${n}`],
    ts,
  }
  if (kind === 'review_started') return { kind, ...ctx, backstopSec: pmr.REVIEW_BACKSTOP_SEC }
  if (kind === 'review_done') return { kind, ...ctx, verdict: 'PASS', findings: 0, openP0: 0 }
  return {
    kind,
    ...ctx,
    reason: errorClass === 'auth_missing' ? `auth-missing: ${LOGIN}` : 'x',
    errorClass,
  }
}

describe('post-merge review: typed auth_missing errors', () => {
  test('a login-prompt reviewer result is auth_missing; a generic failure is review_failed', async t => {
    const env = setup(t)
    await pmr.runPostMergeReview(env.range, {
      review: async () => ({
        verdict: 'DEGRADED_ASYNC',
        reason: `reviewer failed: ${LOGIN}\nmore`,
      }),
      say: () => {},
    })
    await pmr.runPostMergeReview(env.range, {
      review: async () => ({
        verdict: 'DEGRADED_ASYNC',
        reason: 'reviewer exit 1 (is_error:success)',
      }),
      say: () => {},
    })
    const errs = records(env.stateDir).flatMap(r =>
      r.kind === 'review_error' ? [[r.errorClass, r.reason]] : [],
    )
    assert.deepEqual(errs, [
      ['auth_missing', `auth-missing: reviewer failed: ${LOGIN}`],
      ['review_failed', 'reviewer exit 1 (is_error:success)'],
    ])
  })

  test('reviewer outcome authMissing (no authenticated reviewer anywhere) ledgers auth_missing', async t => {
    const env = setup(t)
    await pmr.runPostMergeReview(env.range, {
      review: async () => ({
        verdict: 'DEGRADED_ASYNC',
        reason: 'auth_missing: no authenticated reviewer (local: none; pool: 0 nodes)',
        authMissing: true,
      }),
      say: () => {},
    })
    await pmr.runPostMergeReview(env.range, {
      review: async () => ({
        verdict: 'DEGRADED_ASYNC',
        reason: 'reviewer timed out',
        authMissing: false,
      }),
      say: () => {},
    })
    const errs = records(env.stateDir).flatMap(r =>
      r.kind === 'review_error' ? [[r.errorClass, r.reason]] : [],
    )
    assert.deepEqual(errs, [
      [
        'auth_missing',
        'auth-missing: auth_missing: no authenticated reviewer (local: none; pool: 0 nodes)',
      ],
      ['review_failed', 'reviewer timed out'],
    ])
  })

  test('no local Claude credential: the review child still spawns (reviewer routes to pool nodes)', t => {
    const env = setup(t)
    const home = mkdtempSync(join(tmpdir(), 'kovo-pmr-nocred-home-'))
    const saved = { ...process.env }
    t.after(() => {
      for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k]
      Object.assign(process.env, saved)
      rmSync(home, { recursive: true, force: true })
    })
    for (const k of Object.keys(process.env))
      if (/^(ANTHROPIC_|CLAUDE_CODE_|CLAUDE_CONFIG_DIR$|KOVO_OPUS_REVIEW_CMD$)/.test(k))
        delete process.env[k]
    Object.assign(process.env, { HOME: home, KOVO_POOL_OFF: '1' })
    assert.notEqual(
      claudeAuthWarning(process.env),
      null,
      'fixture env has no local credential',
    )
    const spawned: string[][] = []
    const out = pmr.startPostMergeReview(env.range, {
      spawnChild: ((_c: string, args: string[]) => {
        spawned.push(args)
        return Object.assign(new EventEmitter(), { pid: 1, unref() {} })
      }) as unknown as typeof spawn,
    })
    assert.deepEqual([out.started, out.error], [true, undefined])
    assert.equal(spawned.length, 1)
    assert.deepEqual(
      records(env.stateDir).map(r => r.kind),
      ['review_started'],
    )
  })

  test('a legacy review_error without errorClass reads back as review_failed', t => {
    const env = setup(t)
    const legacy = {
      kind: 'review_error',
      reviewId: 'rv-1',
      base: 'a',
      head: 'b',
      landed: [],
      ts: 't',
      reason: 'x',
    }
    writeFileSync(ledger.ledgerPath(env.stateDir), `${JSON.stringify(legacy)}\n`)
    const [r] = records(env.stateDir)
    assert.equal(r?.kind === 'review_error' && r.errorClass, 'review_failed')
  })
})

describe('merge-queue --status: POST_MERGE_REVIEW_BLIND', () => {
  const status = (stateDir: string) =>
    collectSilentFailures({
      stateDir,
      repo: '/nonexistent',
      base: 'main',
      entries: [],
      queueLock: { held: false, ownerPid: null },
      nowMs: Date.now(),
      git: args => ({ ok: true, out: args[0] === 'rev-list' ? '0' : '', err: '' }),
      consumerTable: () => [],
      dispatchTable: () => [],
      claimHeld: () => false,
    })

  test('3 consecutive errors are BLIND; a later review_done (replay) clears it', t => {
    const { stateDir } = setup(t)
    const file = ledger.ledgerPath(stateDir)
    ledger.appendLedger(file, [
      ev('review_done', 0, '2026-12-10T12:00:00Z'),
      ev('review_error', 1, '2026-12-10T12:13:00Z'),
      ev('review_error', 2, '2026-12-10T12:20:00Z'),
    ])
    assert.equal(status(stateDir).postMergeReviewBlind, null, 'two errors are not a streak')
    ledger.appendLedger(file, [ev('review_error', 3, '2026-12-10T12:30:00Z')])
    const s = status(stateDir)
    assert.deepEqual(s.postMergeReviewBlind, {
      why: ['error_streak'],
      unreplayedErrored: 3,
      orphaned: 0,
      firstErrorAt: '2026-12-10T12:13:00Z',
    })
    assert.ok(silentFailureLines(s).some(l => l.includes('POST_MERGE_REVIEW_BLIND: error_streak')))
    assert.equal(s.silentFailureCount, 1)
    ledger.appendLedger(file, [ev('review_done', 3, '2026-12-10T15:00:00Z')])
    assert.equal(status(stateDir).postMergeReviewBlind, null)
  })

  test('one auth_missing error newer than the latest review_done is BLIND', t => {
    const { stateDir } = setup(t)
    ledger.appendLedger(ledger.ledgerPath(stateDir), [
      ev('review_done', 0, '2026-12-10T12:00:00Z'),
      ev('review_error', 1, '2026-12-10T12:13:00Z', 'auth_missing'),
    ])
    assert.deepEqual(status(stateDir).postMergeReviewBlind?.why, ['auth_missing_since_done'])
  })
})

describe('check-post-merge-review --replay-errors', () => {
  test('planReplay selects only ranges whose latest outcome is an error; shas from the queue', () => {
    const recs = [
      ev('review_started', 1, '2026-12-10T12:00:00Z'),
      ev('review_error', 1, '2026-12-10T12:00:01Z'),
      ev('review_error', 2, '2026-12-10T11:00:00Z'),
      ev('review_done', 2, '2026-12-10T13:00:00Z'),
      ev('review_done', 3, '2026-12-10T12:00:00Z'),
      ev('review_error', 4, '2026-12-10T10:00:00Z'),
    ]
    const entries = [
      {
        branch: 'agents/b1',
        sha: 'f'.repeat(40),
        state: 'landed',
        updatedAt: '2026-12-09T12:00:00Z',
      },
      {
        branch: 'agents/b1',
        sha: 'c'.repeat(40),
        state: 'landed',
        updatedAt: '2026-12-10T11:59:00Z',
      },
      {
        branch: 'agents/b1',
        sha: 'd'.repeat(40),
        state: 'failed',
        updatedAt: '2026-12-10T12:00:00Z',
      },
    ]
    const plans = planReplay(recs, entries)
    assert.deepEqual(
      plans.map(p => [p.review.reviewId, p.branches]),
      [
        ['rv-4', [{ name: 'agents/b4', sha: '5'.repeat(40), source: 'head' }]],
        ['rv-1', [{ name: 'agents/b1', sha: 'c'.repeat(40), source: 'queue' }]],
      ],
    )
  })

  const cleanEnv = (extra: Record<string, string>) => {
    const env: Record<string, string | undefined> = { ...process.env, KOVO_POOL_OFF: '1', ...extra }
    for (const k of Object.keys(env))
      if (/^(ANTHROPIC_|CLAUDE_CODE_|CLAUDE_CONFIG_DIR$|KOVO_OPUS_REVIEW_CMD$)/.test(k))
        delete env[k]
    return { ...env, ...extra }
  }

  test('real process: replays the errored range through the review child; review_done supersedes it', t => {
    const env = setup(t)
    const file = ledger.ledgerPath(env.stateDir)
    const ctx = { reviewId: ledger.reviewIdFor(env.base, env.head), base: env.base, head: env.head }
    ledger.appendLedger(file, [
      {
        kind: 'review_started',
        ...ctx,
        landed: ['agents/x'],
        ts: '2026-12-10T12:13:00Z',
        backstopSec: pmr.REVIEW_BACKSTOP_SEC,
      },
      {
        kind: 'review_error',
        ...ctx,
        landed: ['agents/x'],
        ts: '2026-12-10T12:13:01Z',
        reason: 'x',
        errorClass: 'auth_missing',
      },
    ])
    const queueFile = join(env.stateDir, 'merge-train-queue.json')
    writeFileSync(
      queueFile,
      JSON.stringify({
        schema: 'kovo.merge-train-queue/v1',
        updatedAt: null,
        entries: [
          { branch: 'agents/x', sha: env.head, state: 'landed', updatedAt: '2026-12-10T12:12:00Z' },
        ],
      }),
    )
    const args = [
      CHECK,
      '--replay-errors',
      '--state-dir',
      env.stateDir,
      '--root',
      env.repo,
      '--queue',
      queueFile,
    ]
    const home = mkdtempSync(join(tmpdir(), 'kovo-pmr-replay-home-'))
    t.after(() => rmSync(home, { recursive: true, force: true }))
    // No local login (the coordinator by design) and no pool node: the child still spawns and the reviewer's own
    // outcome re-ledgers auth_missing (a remote pool node would have reviewed it).
    const before = records(env.stateDir).length
    const noLogin = spawnSync(process.execPath, [...args, '--concurrency', '1'], {
      encoding: 'utf8',
      env: cleanEnv({ HOME: home }),
      timeout: 20_000,
    })
    assert.equal(noLogin.status, 1, noLogin.stderr)
    assert.doesNotMatch(noLogin.stderr, /replay refused/)
    assert.match(noLogin.stdout, new RegExp(`REPLAY ${ctx.reviewId} .* -> error auth_missing`))
    assert.deepEqual(
      records(env.stateDir)
        .slice(before)
        .map(r => [r.kind, 'errorClass' in r ? r.errorClass : null]),
      [['review_error', 'auth_missing']],
      'the review child ran and ledgered its own outcome',
    )
    const dry = spawnSync(process.execPath, [...args, '--dry-run'], {
      encoding: 'utf8',
      env: cleanEnv({ HOME: home }),
    })
    assert.equal(dry.status, 0, dry.stderr)
    assert.match(
      dry.stdout,
      new RegExp(`WOULD_REPLAY ${ctx.reviewId} .*agents/x@${env.head.slice(0, 8)}\\(queue\\)`),
    )
    const stub = `echo '{"verdict":"PASS","findings":[]}'`
    const r = spawnSync(process.execPath, [...args, '--concurrency', '1'], {
      encoding: 'utf8',
      env: cleanEnv({ HOME: home, KOVO_OPUS_REVIEW_CMD: stub }),
      timeout: 20_000,
    })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stdout, new RegExp(`REPLAY ${ctx.reviewId} .* -> done verdict=PASS`))
    const { reviews } = ledger.foldLedger(records(env.stateDir))
    assert.deepEqual(
      reviews.map(rv => [rv.reviewId, rv.state, rv.errorClass]),
      [[ctx.reviewId, 'done', null]],
    )
    const again = spawnSync(process.execPath, [...args, '--dry-run'], {
      encoding: 'utf8',
      env: cleanEnv({ HOME: home }),
    })
    assert.equal(again.stdout, '', 'a replayed range is no longer selected')
  })
})

describe('post-merge review child survives a consumer restart', () => {
  const fakeChild = (spawned: Array<[string, string[]]>) =>
    ((c: string, args: string[]) => {
      spawned.push([c, args])
      return Object.assign(new EventEmitter(), { pid: 1, unref() {} })
    }) as unknown as typeof spawn
  const systemdRun =
    (ok: boolean, calls: string[] = []): pmr.SystemRun =>
    (cmd, args) => {
      calls.push(`${cmd} ${args.join(' ')}`)
      if (!ok) return { status: null, error: new Error('spawn systemd-run ENOENT') }
      return { status: 0, stdout: cmd === 'systemctl' ? 'MemoryMax=infinity\n' : 'systemd 257\n' }
    }

  test('(a) user systemd available outside node --test: the child runs in its own kovo-pmr scope', t => {
    const env = setup(t)
    const spawned: Array<[string, string[]]> = []
    const out = pmr.startPostMergeReview(env.range, {
      spawnChild: fakeChild(spawned),
      scopeProbe: { env: { KOVO_POOL_OFF: '1' }, run: systemdRun(true), platform: 'linux' },
    })
    assert.equal(out.started, true)
    const [[cmd, args]] = spawned as [[string, string[]]]
    assert.equal(cmd, 'systemd-run')
    assert.deepEqual(args.slice(0, args.indexOf('--') + 2), [
      ...['--user', '--scope', '--quiet', '--collect', `--unit=kovo-pmr-${out.reviewId}`],
      ...['--slice=kovo-workers.slice', '--', process.execPath],
    ])
    assert.ok(args.includes('run') && args.includes(env.head))
  })

  test('(b) systemd-run unavailable or under node --test: plain detached spawn', t => {
    const env = setup(t)
    const spawned: Array<[string, string[]]> = []
    const calls: string[] = []
    pmr.startPostMergeReview(env.range, {
      spawnChild: fakeChild(spawned),
      scopeProbe: { env: { KOVO_POOL_OFF: '1' }, run: systemdRun(false), platform: 'linux' },
    })
    pmr.startPostMergeReview(env.range, {
      spawnChild: fakeChild(spawned),
      scopeProbe: {
        env: { NODE_TEST_CONTEXT: 'child-v8' },
        run: systemdRun(true, calls),
        platform: 'linux',
      },
    })
    assert.deepEqual(
      spawned.map(([c]) => c),
      [process.execPath, process.execPath],
    )
    assert.deepEqual(calls, [], 'the hermetic test context never probes systemd')
  })

  const NOW = Date.parse('2026-12-10T16:00:00Z')
  const agoIso = (sec: number) => new Date(NOW - sec * 1000).toISOString()
  const started = (n: number, ageSec: number) => ({
    ...(ev('review_started', n, agoIso(ageSec)) as ledger.ReviewStartedRecord),
  })
  const orphanRows = (stateDir: string) =>
    records(stateDir).filter(r => r.kind === 'review_error' && r.errorClass === 'review_orphaned')
  const status = (stateDir: string) =>
    collectSilentFailures({
      stateDir,
      repo: '/nonexistent',
      base: 'main',
      entries: [],
      queueLock: { held: false, ownerPid: null },
      nowMs: NOW,
      git: args => ({ ok: true, out: args[0] === 'rev-list' ? '0' : '', err: '' }),
      consumerTable: () => [],
      dispatchTable: () => [],
      claimHeld: () => false,
    })

  test('(c) a started review past its backstop with no outcome and no log is a ledgered, replayable orphan', t => {
    const { stateDir } = setup(t)
    const file = ledger.ledgerPath(stateDir)
    ledger.appendLedger(file, [
      ev('review_done', 0, agoIso(9000)),
      started(1, pmr.REVIEW_BACKSTOP_SEC + 60),
    ])
    const s = status(stateDir)
    assert.deepEqual(s.postMergeReviewBlind, {
      why: ['review_orphaned'],
      unreplayedErrored: 1,
      orphaned: 1,
      firstErrorAt: new Date(NOW).toISOString(),
    })
    assert.ok(silentFailureLines(s).some(l => /POST_MERGE_REVIEW_BLIND: .*orphaned=1/.test(l)))
    const rows = orphanRows(stateDir)
    assert.equal(rows.length, 1)
    assert.equal(
      rows[0]?.kind === 'review_error' && rows[0].reason,
      `orphaned: no outcome within ${pmr.REVIEW_BACKSTOP_SEC}s`,
    )
    status(stateDir)
    assert.equal(ledger.recordOrphanedReviews(stateDir, NOW + 60_000).orphaned.length, 0)
    assert.equal(orphanRows(stateDir).length, 1, 'a second read appends nothing')
    assert.deepEqual(
      planReplay(records(stateDir), []).map(p => [p.review.reviewId, p.review.errorClass]),
      [['rv-1', 'review_orphaned']],
    )
  })

  test('(c) real process: --replay-errors --dry-run ledgers the orphan and selects it', t => {
    const env = setup(t)
    const ctx = { reviewId: ledger.reviewIdFor(env.base, env.head), base: env.base, head: env.head }
    const old = new Date(Date.now() - (pmr.REVIEW_BACKSTOP_SEC + 60) * 1000).toISOString()
    // Legacy row (no backstopSec) from before this field existed: normalized to the pinned legacy backstop.
    writeFileSync(
      ledger.ledgerPath(env.stateDir),
      `${JSON.stringify({ kind: 'review_started', ...ctx, landed: ['agents/x'], ts: old })}\n`,
    )
    const queueFile = join(env.stateDir, 'merge-train-queue.json')
    writeFileSync(queueFile, JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries: [] }))
    const r = spawnSync(
      process.execPath,
      [CHECK, '--replay-errors', '--dry-run', '--state-dir', env.stateDir, '--root', env.repo],
      {
        encoding: 'utf8',
        env: { ...process.env, KOVO_POOL_OFF: '1' },
        timeout: 20_000,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, new RegExp(`WOULD_REPLAY ${ctx.reviewId} `))
    assert.equal(orphanRows(env.stateDir).length, 1)
  })

  test('(d) inside the backstop, or with a live log, a started review is not an orphan', t => {
    const { stateDir } = setup(t)
    const file = ledger.ledgerPath(stateDir)
    ledger.appendLedger(file, [started(1, 60), started(2, pmr.REVIEW_BACKSTOP_SEC + 60)])
    const log = ledger.reviewLogPath(stateDir, 'rv-2')
    mkdirSync(dirname(log), { recursive: true })
    writeFileSync(log, 'reviewing\n')
    utimesSync(log, new Date(NOW - 10_000), new Date(NOW - 10_000))
    assert.equal(status(stateDir).postMergeReviewBlind, null)
    assert.equal(orphanRows(stateDir).length, 0)
    utimesSync(log, new Date(0), new Date(0))
    assert.deepEqual(
      ledger.recordOrphanedReviews(stateDir, NOW).orphaned.map(r => r.reviewId),
      ['rv-2'],
      'a log untouched past the backstop is no live child',
    )
  })

  test('(e) a started review with a later outcome is not an orphan; legacy backstop pinned', t => {
    const { stateDir } = setup(t)
    const old = pmr.REVIEW_BACKSTOP_SEC + 600
    ledger.appendLedger(ledger.ledgerPath(stateDir), [
      started(1, old),
      ev('review_done', 1, agoIso(old - 10)),
      started(2, old),
      ev('review_error', 2, agoIso(old - 10)),
    ])
    assert.deepEqual(ledger.recordOrphanedReviews(stateDir, NOW).orphaned, [])
    assert.equal(ledger.LEGACY_REVIEW_BACKSTOP_SEC, pmr.REVIEW_BACKSTOP_SEC)
  })
})
