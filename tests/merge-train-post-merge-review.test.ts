/**
 * Merge train: the general Opus seam review runs POST-merge (async, ledgered), never as a pre-merge block.
 *   (i)   a batch whose review yields a P0 still lands; the ledger keeps the full finding (proof, edge, blame);
 *   (ii)  a crashed / degraded review is a `review_error` ledger record, a spawn failure too (never silent);
 *   (iii) scripts/check-post-merge-review.mts --fail-on-open exits 1 on an open P0 and 0 after --close (real process);
 *   (ii') a partial-shard BLOCK and a terminated review child stay replayable review_error ranges;
 *   (iii') --fail-on-open also fails while any range is errored or pending (blind review);
 *   (iv)  a kernel branch without a passing R3-05 review is still BLOCKED_KERNEL_REVIEW pre-merge.
 * Hermetic: temp git repos + temp state dirs + a private subsystem-lock dir, injected gate / kernel review / reviewer.
 */
// Before any env spread: `--dispatch-open` locks `src/x.ts` keys here, never in the host-global
// ~/.config/kovo/subsystem-locks where a concurrent copy of this suite holds them (exit 0 COALESCED).
import './helpers/subsystem-lock-dir.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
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
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import * as pmr from '../scripts/lib/post-merge-review.mts'
import { collectSilentFailures } from '../scripts/lib/merge-queue-silent-failures.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { withReviewHostUnit } from './helpers/review-host-unit.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// P0 fix-forward dispatch has its own suite (merge-train-post-merge-review-p0-dispatch.test.ts).
process.env.KOVO_POST_MERGE_P0_AUTODISPATCH = '0'
const CHECK = join(ROOT, 'scripts', 'check-post-merge-review.mts')
const MERGE_BATCH = join(ROOT, 'scripts', 'merge-batch.mjs')
const mb = await import(pathToFileURL(MERGE_BATCH).href)
const queue = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pmr-test',
  GIT_AUTHOR_EMAIL: 'pmr@test.local',
  GIT_COMMITTER_NAME: 'pmr-test',
  GIT_COMMITTER_EMAIL: 'pmr@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function setup(t: TestContext, branches: Record<string, Record<string, string>>) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-pmr-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-pmr-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit({ 'src/base.ts': 'export {}\n' }, 'base')
  for (const [name, files] of Object.entries(branches)) {
    git('checkout', '-q', '-b', name, 'main')
    commit(files, `work on ${name}`)
  }
  git('checkout', '-q', 'main')
  return { repo, stateDir, git }
}
type Env = ReturnType<typeof setup>

const readFolded = (stateDir: string) =>
  ledger.foldLedger(ledger.readLedger(ledger.ledgerPath(stateDir)).records)

async function batch(
  env: Env,
  branches: string[],
  review: pmr.ReviewFn,
  deps: Record<string, unknown> = {},
) {
  const prev = process.env.KOVO_NO_OPUS_REVIEW
  delete process.env.KOVO_NO_OPUS_REVIEW
  let pending: Promise<unknown> = Promise.resolve()
  let starts = 0
  try {
    const s = await mb.runMergeBatch(
      { repo: env.repo, branches, base: 'main', remoteGate: 'off', stateDir: env.stateDir },
      {
        gate: async () => ({ ok: true }),
        kernelReview: () => ({ ok: true }),
        skipSync: true,
        postMergeReview: (range: pmr.ReviewRange) => {
          starts += 1
          pending = pmr.runPostMergeReview(range, { review, say: () => {} })
          return { started: true }
        },
        ...deps,
      },
    )
    await pending
    return { s, starts }
  } finally {
    if (prev !== undefined) process.env.KOVO_NO_OPUS_REVIEW = prev
  }
}

const P0 = {
  severity: 'P0',
  ruleId: 'R6',
  file: 'src/feature.ts',
  line: 1,
  edge: 'caller -> callee',
  proof: 'catch {} swallows the probe error: full proof text kept verbatim',
}

describe('post-merge review: landing never waits on Opus', () => {
  test('(i) a P0-producing review still lands; the ledger keeps the full finding', async t => {
    const env = setup(t, { 'agents/feat': { 'src/feature.ts': 'export const f = 1\n' } })
    const before = env.git('rev-parse', 'main')
    const { s, starts } = await batch(env, ['agents/feat'], async () => ({
      verdict: 'BLOCK',
      findings: [P0, { ...P0, severity: 'P1', ruleId: 'R8', line: null, proof: 'advisory' }],
    }))
    assert.deepEqual(s.merged, ['agents/feat'])
    assert.ok(!s.results.some((r: { status: string }) => r.status === 'BLOCKED_OPUS_REVIEW'))
    assert.equal(starts, 1)
    const head = env.git('rev-parse', 'main')
    assert.notEqual(head, before)
    const { findings, reviews } = readFolded(env.stateDir)
    const p0 = findings.find(f => f.severity === 'P0')!
    assert.deepEqual(
      [p0.ruleId, p0.file, p0.line, p0.edge, p0.proof, p0.branch, p0.status, p0.base, p0.head],
      [
        'R6',
        'src/feature.ts',
        1,
        'caller -> callee',
        P0.proof,
        'agents/feat',
        'open',
        before,
        head,
      ],
    )
    assert.equal(findings.find(f => f.severity === 'P1')?.status, 'open')
    assert.deepEqual(
      reviews.map(r => r.state),
      ['done'],
    )
    const p0Log = readFileSync(ledger.p0LogPath(env.stateDir), 'utf8')
    assert.deepEqual(p0Log.trim().split(' ').slice(1), [
      'POST_MERGE_P0',
      `id=${p0.id}`,
      'branch=agents/feat',
      'file=src/feature.ts:1',
    ])
  })

  test('overridden findings are ledgered as overridden, not open', async t => {
    const env = setup(t, { 'agents/o': { 'src/feature.ts': 'export const o = 1\n' } })
    await batch(env, ['agents/o'], async () => ({
      verdict: 'PASS',
      findings: [{ ...P0, overridden: true }],
    }))
    assert.deepEqual(
      readFolded(env.stateDir).findings.map(f => f.status),
      ['overridden'],
    )
  })

  test('KOVO_NO_OPUS_REVIEW=1 lands without starting a post-merge review', async t => {
    const env = setup(t, { 'agents/n': { 'src/n.ts': 'export {}\n' } })
    const { s, starts } = await batch(env, ['agents/n'], async () => ({ verdict: 'PASS' }), {})
    assert.equal(starts, 1)
    assert.equal(s.postMergeReview.started, true)
    const env2 = setup(t, { 'agents/m': { 'src/m.ts': 'export {}\n' } })
    const prev = process.env.KOVO_NO_OPUS_REVIEW
    process.env.KOVO_NO_OPUS_REVIEW = '1'
    try {
      const s2 = await mb.runMergeBatch(
        {
          repo: env2.repo,
          branches: ['agents/m'],
          base: 'main',
          remoteGate: 'off',
          stateDir: env2.stateDir,
        },
        {
          gate: async () => ({ ok: true }),
          kernelReview: () => ({ ok: true }),
          skipSync: true,
          postMergeReview: () => assert.fail('review must not start'),
        },
      )
      assert.deepEqual(s2.merged, ['agents/m'])
      assert.equal(s2.postMergeReview.started, false)
      assert.equal(
        s2.postMergeReview.skipped,
        'opus_disabled',
        'the skip is reported, not a null summary field',
      )
    } finally {
      if (prev === undefined) delete process.env.KOVO_NO_OPUS_REVIEW
      else process.env.KOVO_NO_OPUS_REVIEW = prev
    }
  })
})

describe('post-merge review: failures are review_error records', () => {
  const range = (env: Env) => ({
    repo: env.repo,
    baseSha: env.git('rev-parse', 'main'),
    headSha: env.git('rev-parse', 'agents/x'),
    branches: [{ name: 'agents/x', sha: env.git('rev-parse', 'agents/x') }],
    stateDir: env.stateDir,
    queueFile: join(env.stateDir, 'review-queue.json'),
  })

  test('(ii) a crashed review records review_error', async t => {
    const env = setup(t, { 'agents/x': { 'src/x.ts': 'export {}\n' } })
    const { records } = await pmr.runPostMergeReview(range(env), {
      review: async () => {
        throw new Error('reviewer exploded')
      },
      say: () => {},
    })
    assert.deepEqual(
      records.map(r => r.kind),
      ['review_error'],
    )
    const [rv] = readFolded(env.stateDir).reviews
    assert.equal(rv!.state, 'error')
    assert.equal(rv!.reason, 'review crashed: reviewer exploded')
  })

  test('(ii) a degraded (timeout) review records review_error with its reason', async t => {
    const env = setup(t, { 'agents/x': { 'src/x.ts': 'export {}\n' } })
    await pmr.runPostMergeReview(range(env), {
      review: async () => ({
        verdict: 'DEGRADED_ASYNC',
        reason: 'review process exceeded its timeout grace',
      }),
      say: () => {},
    })
    const [rv] = readFolded(env.stateDir).reviews
    assert.deepEqual(
      [rv!.state, rv!.reason],
      ['error', 'review process exceeded its timeout grace'],
    )
  })

  test('a review killed by a scope / consumer stop is a replayable transport_failed error', async t => {
    const env = setup(t, { 'agents/x': { 'src/x.ts': 'export {}\n' } })
    const abort = new AbortController()
    await pmr.runPostMergeReview(range(env), {
      review: async () => {
        abort.abort('review child terminated by SIGTERM')
        return { verdict: 'DEGRADED_ASYNC', reason: 'review driver killed' }
      },
      signal: abort.signal,
      say: () => {},
    })
    const [rv] = readFolded(env.stateDir).reviews
    assert.deepEqual(
      [rv!.state, rv!.errorClass, rv!.reason],
      ['error', 'transport_failed', 'review driver killed'],
    )
  })

  test('a partial-shard BLOCK ledgers its findings AND a replayable partial review_error', async t => {
    const env = setup(t, { 'agents/x': { 'src/x.ts': 'export {}\n' } })
    const reason = 'shard 2/2 (src/y.ts): reviewer exited 4'
    const { records } = await pmr.runPostMergeReview(range(env), {
      review: async () => ({ verdict: 'BLOCK', reason, findings: [{ ...P0, file: 'src/x.ts' }] }),
      say: () => {},
    })
    assert.deepEqual(
      records.map(r => r.kind),
      ['finding', 'review_done', 'review_error'],
    )
    const all = ledger.readLedger(ledger.ledgerPath(env.stateDir)).records
    const { errored } = ledger.reviewBlindness(all)
    assert.deepEqual(
      errored.map(r => [r.reviewId, r.errorClass, r.reason]),
      [
        [
          ledger.reviewIdFor(range(env).baseSha, range(env).headSha),
          'review_failed',
          `partial: ${reason}`,
        ],
      ],
    )
    assert.equal(readFolded(env.stateDir).findings[0]!.status, 'open', 'the found P0 still counts')
  })

  test('a spawn failure records review_started + transport_failed; a test-only range is skipped', async t => {
    const env = setup(t, { 'agents/x': { 'src/x.ts': 'export {}\n' } })
    const out = pmr.startPostMergeReview(range(env), {
      spawnChild: () => {
        throw new Error('EAGAIN')
      },
    })
    assert.equal(out.started, false)
    const recs = ledger.readLedger(ledger.ledgerPath(env.stateDir)).records
    assert.deepEqual(
      recs.map(r => [r.kind, 'errorClass' in r ? r.errorClass : null]),
      [
        ['review_started', null],
        ['review_error', 'transport_failed'],
      ],
      'a spawn failure is reviewer infra: replayable, never review_failed',
    )
    const docs = setup(t, { 'agents/x': { 'docs/x.md': '# x\n' } })
    assert.equal(pmr.startPostMergeReview(range(docs)).skipped, 'no_prod_files')
    const [skip] = ledger.readLedger(ledger.ledgerPath(docs.stateDir)).records
    assert.deepEqual(skip?.kind === 'review_skipped' && [skip.reason, skip.landed], [
      'no_prod_files',
      ['agents/x'],
    ])
    assert.deepEqual(readFolded(docs.stateDir).reviews, [])
  })
})

/** Every intentional skip is ledgered `review_skipped`, so `--status` never reports it as a silent gap. */
describe('post-merge review: intentional skips are ledgered, not silent gaps', () => {
  const skips = (stateDir: string) =>
    ledger
      .readLedger(ledger.ledgerPath(stateDir))
      .records.flatMap(r => (r.kind === 'review_skipped' ? [[r.reason, r.landed]] : []))
  const gapsFor = (stateDir: string, branches: string[]) =>
    collectSilentFailures({
      stateDir,
      repo: '/nonexistent',
      base: 'main',
      entries: branches.map(branch => ({
        branch,
        sha: 'a'.repeat(40),
        state: 'landed',
        status: 'MERGED',
        reason: '',
        updatedAt: new Date().toISOString(),
      })),
      queueLock: { held: false, ownerPid: null },
      nowMs: Date.now(),
      git: args => ({ ok: true, out: args[0] === 'rev-list' ? '0' : '', err: '' }),
      consumerTable: () => [],
      dispatchTable: () => [],
      claimHeld: () => false,
    }).postMergeReviewGaps.map(g => g.branch)

  test('premerge-notes landing: review_skipped written, no review started, no gap', async t => {
    const env = setup(t, { 'agents/feat': { 'src/feature.ts': 'export const f = 1\n' } })
    const sha = env.git('rev-parse', 'agents/feat')
    const note = queue.formatPremergeReviewNote({
      verdict: 'PASS',
      tree: env.git('rev-parse', 'agents/feat^{tree}'),
      base: env.git('rev-parse', 'main'),
      reviewer: 'claude-opus-5-5',
    })
    env.git('notes', `--ref=${queue.PREMERGE_NOTES_REF}`, 'add', '-f', '-m', note, sha)
    const { s, starts } = await batch(env, ['agents/feat'], async () => ({ verdict: 'PASS' }))
    assert.deepEqual(
      [s.merged, starts, s.postMergeReview?.skipped],
      [['agents/feat'], 0, 'premerge_notes'],
    )
    assert.deepEqual(skips(env.stateDir), [['premerge_notes', ['agents/feat']]])
    assert.deepEqual(gapsFor(env.stateDir, ['agents/feat', 'agents/unrecorded']), [
      'agents/unrecorded',
    ])
  })

  test('opus disabled (real merge-batch process): review_skipped opus_disabled, no gap', t => {
    const env = setup(t, { 'agents/feat': { 'src/feature.ts': 'export const f = 1\n' } })
    const r = spawnSync(
      process.execPath,
      [MERGE_BATCH, 'agents/feat', '--remote-gate', 'off', '--json'],
      {
        cwd: env.repo,
        encoding: 'utf8',
        timeout: 15_000, // hang ceiling only; typical run ~2.5s
        env: {
          ...GIT_ENV,
          KOVO_TMPDIR: env.stateDir,
          KOVO_GATE_STATE_DIR: env.stateDir,
          KOVO_STATE_DIR: env.stateDir,
          KOVO_GATE_CACHE_BYPASS: '1',
          KOVO_MERGE_BATCH_GATE_CMD: 'true',
          KOVO_NO_OPUS_REVIEW: '1',
          KOVO_MERGE_AUTO_PUSH: '0',
          KOVO_MERGE_AUTO_SYNC_FARM: '0',
        },
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal(env.git('rev-parse', 'main'), env.git('rev-parse', 'agents/feat'))
    assert.deepEqual(skips(env.stateDir), [['opus_disabled', ['agents/feat']]])
    assert.deepEqual(gapsFor(env.stateDir, ['agents/feat']), [])
  })

  test('a review-skip ledger write failure never throws out of a landed batch (pmr-99a6b627f638)', t => {
    const env = setup(t, { 'agents/feat': { 'src/feature.ts': 'export const f = 1\n' } })
    mkdirSync(ledger.ledgerPath(env.stateDir), { recursive: true }) // the ledger file is a directory: EISDIR
    const r = spawnSync(
      process.execPath,
      [MERGE_BATCH, 'agents/feat', '--remote-gate', 'off', '--json'],
      {
        cwd: env.repo,
        encoding: 'utf8',
        timeout: 15_000,
        env: {
          ...GIT_ENV,
          KOVO_TMPDIR: env.stateDir,
          KOVO_GATE_STATE_DIR: env.stateDir,
          KOVO_STATE_DIR: env.stateDir,
          KOVO_GATE_CACHE_BYPASS: '1',
          KOVO_MERGE_BATCH_GATE_CMD: 'true',
          KOVO_NO_OPUS_REVIEW: '1',
          KOVO_MERGE_AUTO_PUSH: '0',
          KOVO_MERGE_AUTO_SYNC_FARM: '0',
        },
      },
    )
    assert.equal(r.status, 0, r.stderr)
    const s = JSON.parse(r.stdout)
    assert.deepEqual(s.merged, ['agents/feat'])
    assert.equal(s.postMergeReview.skipped, 'opus_disabled')
    assert.ok(String(s.postMergeReview.error).includes('EISDIR'), s.postMergeReview.error)
    assert.ok(r.stderr.includes('POST_MERGE_REVIEW_NOT_STARTED opus_disabled'), r.stderr)
  })

  test('a landing with no ledger record at all stays a gap', t => {
    const env = setup(t, {})
    assert.deepEqual(gapsFor(env.stateDir, ['agents/feat']), ['agents/feat'])
  })
})

describe('check-post-merge-review backstop (real process)', () => {
  const cli = (stateDir: string, args: string[], cwd = ROOT) =>
    spawnSync(process.execPath, [CHECK, '--state-dir', stateDir, ...args], {
      cwd,
      encoding: 'utf8',
      timeout: 4000,
    })

  test('(iii) --fail-on-open exits 1 with an open P0 and 0 after --close <id> --by <sha>', async t => {
    const env = setup(t, { 'agents/x': { 'src/x.ts': 'export {}\n' } })
    const baseSha = env.git('rev-parse', 'main')
    await pmr.runPostMergeReview(
      {
        repo: env.repo,
        baseSha,
        headSha: env.git('rev-parse', 'agents/x'),
        branches: [{ name: 'agents/x', sha: env.git('rev-parse', 'agents/x') }],
        stateDir: env.stateDir,
        queueFile: join(env.stateDir, 'q.json'),
      },
      {
        review: async () => ({ verdict: 'BLOCK', findings: [{ ...P0, file: 'src/x.ts' }] }),
        say: () => {},
      },
    )
    const open = cli(env.stateDir, ['--fail-on-open', '--json'])
    assert.equal(open.status, 1, open.stderr)
    const scan = JSON.parse(open.stdout)
    assert.equal(scan.openP0Count, 1)
    assert.equal(scan.openP0[0].proof, P0.proof)
    const id = scan.openP0[0].id
    assert.equal(cli(env.stateDir, ['--list-open']).status, 0)

    const bogus = cli(env.stateDir, ['--close', id, '--by', 'deadbeef', '--root', env.repo])
    assert.equal(bogus.status, 1, 'a --by that is not a commit is rejected')
    assert.ok(bogus.stderr.includes('does not resolve to a commit'), bogus.stderr)
    const closed = cli(env.stateDir, ['--close', id, '--by', baseSha, '--root', env.repo])
    assert.equal(closed.status, 0, closed.stderr)
    assert.equal(cli(env.stateDir, ['--close', id, '--by', baseSha, '--root', env.repo]).status, 1)
    const after = cli(env.stateDir, ['--fail-on-open', '--json'])
    assert.equal(after.status, 0, after.stderr)
    assert.equal(JSON.parse(after.stdout).closedCount, 1)
  })

  test('an errored or still-pending review range fails --fail-on-open (a blind review never passes)', t => {
    const stateDir = mkdtempSync(join(tmpdir(), 'kovo-pmr-blind-'))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const file = ledger.ledgerPath(stateDir)
    const ctx = {
      reviewId: 'rv-blind',
      base: 'a'.repeat(40),
      head: 'b'.repeat(40),
      landed: ['agents/x'],
    }
    const started = {
      kind: 'review_started' as const,
      ...ctx,
      backstopSec: pmr.REVIEW_BACKSTOP_SEC,
    }
    ledger.appendLedger(file, [{ ...started, ts: new Date().toISOString() }])
    const pending = cli(stateDir, ['--fail-on-open', '--json'])
    assert.equal(pending.status, 1, pending.stderr)
    assert.deepEqual(
      [JSON.parse(pending.stdout).ok, JSON.parse(pending.stdout).pending.length],
      [false, 1],
    )
    ledger.appendLedger(file, [
      {
        kind: 'review_error',
        gateFailures: [],
        ...ctx,
        ts: new Date().toISOString(),
        reason: 'auth-missing: Not logged in',
        errorClass: 'auth_missing',
      },
    ])
    const errored = cli(stateDir, ['--fail-on-open', '--json'])
    assert.equal(errored.status, 1, errored.stderr)
    const scan = JSON.parse(errored.stdout)
    assert.deepEqual(
      [scan.ok, scan.openP0Count, scan.reviewErrors.map((r: { reviewId: string }) => r.reviewId)],
      [false, 0, ['rv-blind']],
    )
    ledger.appendLedger(file, [
      {
        kind: 'review_done',
        ...ctx,
        ts: new Date().toISOString(),
        verdict: 'PASS',
        findings: 0,
        openP0: 0,
      },
    ])
    const replayed = cli(stateDir, ['--fail-on-open', '--json'])
    assert.equal(replayed.status, 0, replayed.stderr)
    assert.equal(JSON.parse(replayed.stdout).ok, true)
  })

  test('--dispatch-open --json reports ok:false whenever it exits 1 (a P0 left unowned)', async t => {
    const env = setup(t, { 'agents/x': { 'src/x.ts': 'export {}\n' } })
    await pmr.runPostMergeReview(
      {
        repo: env.repo,
        baseSha: env.git('rev-parse', 'main'),
        headSha: env.git('rev-parse', 'agents/x'),
        branches: [{ name: 'agents/x', sha: env.git('rev-parse', 'agents/x') }],
        stateDir: env.stateDir,
        queueFile: join(env.stateDir, 'q.json'),
      },
      {
        review: async () => ({ verdict: 'BLOCK', findings: [{ ...P0, file: 'src/x.ts' }] }),
        say: () => {},
      },
    )
    // The temp repo has no dispatcher inputs (scripts/kernel-manifest.json), so the dispatch errors.
    const r = spawnSync(
      process.execPath,
      [CHECK, '--dispatch-open', '--json', '--state-dir', env.stateDir, '--root', env.repo],
      {
        encoding: 'utf8',
        env: { ...process.env, KOVO_POST_MERGE_P0_AUTODISPATCH: '1' },
        timeout: 4000,
      },
    )
    assert.equal(r.status, 1, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.deepEqual(
      [out.ok, out.outcomes.map((o: { status: string }) => o.status)],
      [false, ['error']],
    )
  })

  test('an unparsable ledger line fails closed; usage errors exit 2', t => {
    const stateDir = mkdtempSync(join(tmpdir(), 'kovo-pmr-bad-'))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    writeFileSync(ledger.ledgerPath(stateDir), '{"kind":"finding",\n')
    const r = cli(stateDir, ['--fail-on-open'])
    assert.equal(r.status, 1)
    assert.ok(r.stderr.includes('unparsable ledger line'), r.stderr)
    assert.equal(cli(stateDir, ['--close', 'x']).status, 2)
    assert.equal(cli(stateDir, ['--bogus']).status, 2)
  })
})

describe('post-merge review child termination (real process)', () => {
  test('SIGTERM kills the review driver + reviewer groups, removes the worktree, ledgers review_error, exits 143', async t => {
    const env = setup(t, { 'agents/x': { 'src/x.ts': 'export const x = 1\n' } })
    const marker = join(env.stateDir, 'reviewer-started')
    const head = env.git('rev-parse', 'agents/x')
    const args = [
      join(ROOT, 'scripts', 'lib', 'post-merge-review.mts'),
      'run',
      ...['--repo', env.repo, '--base', env.git('rev-parse', 'main'), '--head', head],
      ...['--state-dir', env.stateDir, '--queue-file', join(env.stateDir, 'q.json')],
      ...['--branch', `agents/x=${head}`],
    ]
    const { child } = spawnDisposable(t, process.execPath, args, {
      cwd: env.repo,
      stdio: 'ignore',
      env: withReviewHostUnit(t, {
        ...GIT_ENV,
        KOVO_POOL_OFF: '1',
        KOVO_OPUS_REVIEW_CMD: `echo $$ > ${JSON.stringify(marker)}; exec sleep 30`,
      }),
    })
    const exited = new Promise<number | null>(done => child.on('close', code => done(code)))
    const deadline = Date.now() + 15_000
    while (!existsSync(marker) || !readFileSync(marker, 'utf8').trim()) {
      assert.ok(Date.now() < deadline, 'reviewer stub never started')
      await delay(50)
    }
    const reviewerPid = Number(readFileSync(marker, 'utf8').trim())
    child.kill('SIGTERM')
    assert.equal(await exited, 143)
    const [rv] = readFolded(env.stateDir).reviews
    assert.deepEqual(
      [rv!.state, rv!.reason, rv!.errorClass],
      ['error', 'review child terminated by SIGTERM', 'transport_failed'],
    )
    // pmr-f6117761dca6: one review_error row (the backstop never double-ledgers a settled review).
    const errors = ledger
      .readLedger(ledger.ledgerPath(env.stateDir))
      .records.filter(r => r.kind === 'review_error')
    assert.equal(errors.length, 1)
    assert.deepEqual(
      env
        .git('worktree', 'list', '--porcelain')
        .split('\n')
        .filter(l => l.startsWith('worktree ')),
      [`worktree ${realpathSync(env.repo)}`],
      'the review worktree is removed',
    )
    assert.throws(() => process.kill(reviewerPid, 0), /ESRCH/, 'the reviewer process is gone')
  })
})

describe('R3-05 kernel lane stays a hard pre-merge gate', () => {
  test('(iv) a kernel branch without a passing review is BLOCKED_KERNEL_REVIEW and never reaches the gate', async t => {
    const env = setup(t, {
      'agents/kernel': { 'src/server/kernel/k.ts': 'export {}\n' },
      'agents/plain': { 'src/plain.ts': 'export {}\n' },
    })
    const gated: string[][] = []
    const { s, starts } = await batch(
      env,
      ['agents/kernel', 'agents/plain'],
      async () => ({ verdict: 'PASS' }),
      {
        kernelReview: ({ branch }: { branch: string }) =>
          branch === 'agents/kernel'
            ? { ok: false, note: 'kernel review rc=1: no Reviewed-by' }
            : { ok: true },
        gate: async ({ branches }: { branches: string[] }) => {
          gated.push(branches)
          return { ok: true }
        },
      },
    )
    const row = s.results.find((r: { branch: string }) => r.branch === 'agents/kernel')
    assert.equal(row.status, 'BLOCKED_KERNEL_REVIEW')
    assert.equal(row.note, 'kernel review rc=1: no Reviewed-by')
    assert.deepEqual(s.merged, ['agents/plain'])
    assert.deepEqual(gated, [['agents/plain']])
    assert.equal(starts, 1, 'the landed non-kernel branch is reviewed post-merge')
    assert.deepEqual(s.postMergeReview, { started: true })
  })
})
