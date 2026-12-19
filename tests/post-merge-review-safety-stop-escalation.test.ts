/**
 * A post-merge review whose reviewer stream ends in `safety_stops:<n>` escalates ONCE per tier along
 * kovo-dispatch's ladder (`--mode review`: opus -> opus-cyber, then stop) instead of erroring forever:
 *   - stubbed Tier-1 safety stop + healthy cyber tier -> review_done recorded with `tier: 'opus-cyber'`;
 *   - every tier stopping (or no cyber custody file) stays a blocking review_error `safety_stop_exhausted`;
 *   - the cyber tier runs the local reviewer with the custody file's proxy auth, never inherited Claude auth;
 *   - real process: `check-post-merge-review.mts --replay-errors` resolves a safety-stopped range via the cyber tier.
 * Hermetic: temp git repo + state dir, KOVO_OPUS_REVIEW_CMD stub reviewer (never real `claude`), KOVO_POOL_OFF=1.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import * as pmr from '../scripts/lib/post-merge-review.mts'
import { withReviewHostUnit } from './helpers/review-host-unit.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK = join(ROOT, 'scripts', 'check-post-merge-review.mts')
process.env.KOVO_POST_MERGE_P0_AUTODISPATCH = '0'
const STOP = 'reviewer stream violation: safety_stops:1'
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
  const repo = mkdtempSync(join(tmpdir(), 'kovo-pmr-stop-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-pmr-stop-state-'))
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
const outcomes = (stateDir: string) =>
  records(stateDir).filter(
    (r): r is ledger.ReviewDoneRecord | ledger.ReviewErrorRecord =>
      r.kind === 'review_done' || r.kind === 'review_error',
  )
/** Stub reviewer: answers per tier from `byTier`, recording the tiers it ran. */
const tieredReview =
  (byTier: Record<string, pmr.ReviewOutcome>, tiers: string[]): pmr.ReviewFn =>
  async ({ tier }) => {
    tiers.push(tier)
    return byTier[tier] ?? { verdict: 'DEGRADED_ASYNC', reason: `no stub for ${tier}` }
  }

describe('post-merge review: safety-stop escalation to the cyber tier', () => {
  test('a Tier-1 safety stop escalates once and records review_done from opus-cyber', async t => {
    const env = setup(t)
    const tiers: string[] = []
    const said: string[] = []
    await pmr.runPostMergeReview(env.range, {
      review: tieredReview(
        {
          opus: { verdict: 'DEGRADED_ASYNC', reason: STOP },
          'opus-cyber': { verdict: 'PASS', findings: [] },
        },
        tiers,
      ),
      cyberReady: () => true,
      say: m => said.push(m),
    })
    assert.deepEqual(tiers, ['opus', 'opus-cyber'])
    assert.deepEqual(
      outcomes(env.stateDir).map(r => [r.kind, r.tier]),
      [['review_done', 'opus-cyber']],
    )
    assert.ok(said.some(m => /POST_MERGE_REVIEW_ESCALATE .*from=opus to=opus-cyber/.test(m)))
    const { reviews } = ledger.foldLedger(records(env.stateDir))
    assert.deepEqual(
      reviews.map(r => [r.state, r.tier]),
      [['done', 'opus-cyber']],
    )
    assert.deepEqual(ledger.reviewBlindness(records(env.stateDir)).errored, [])
  })

  test('every tier stopping stays a blocking safety_stop_exhausted review_error', async t => {
    const env = setup(t)
    const tiers: string[] = []
    const stop = { verdict: 'DEGRADED_ASYNC', reason: STOP }
    await pmr.runPostMergeReview(env.range, {
      review: tieredReview({ opus: stop, 'opus-cyber': stop }, tiers),
      cyberReady: () => true,
      say: () => {},
    })
    assert.deepEqual(tiers, ['opus', 'opus-cyber'], 'each tier retried exactly once')
    const [err] = outcomes(env.stateDir) as [ledger.ReviewErrorRecord]
    assert.equal(outcomes(env.stateDir).length, 1)
    assert.deepEqual(
      [err.kind, err.errorClass, err.tier],
      ['review_error', 'review_failed', 'opus-cyber'],
    )
    assert.match(
      err.reason,
      /^safety_stop_exhausted: tiers=opus,opus-cyber; reviewer stream violation/,
    )
    assert.deepEqual(
      ledger.reviewBlindness(records(env.stateDir)).errored.map(r => r.reviewId),
      [err.reviewId],
      'still blocks --fail-on-open and is replayable',
    )
  })

  test('no cyber custody file: the single Opus stop is exhausted without a hop', async t => {
    const env = setup(t)
    const tiers: string[] = []
    await pmr.runPostMergeReview(env.range, {
      review: tieredReview({ opus: { verdict: 'DEGRADED_ASYNC', reason: STOP } }, tiers),
      cyberReady: () => false,
      say: () => {},
    })
    assert.deepEqual(tiers, ['opus'])
    const [err] = outcomes(env.stateDir) as [ledger.ReviewErrorRecord]
    assert.match(err.reason, /^safety_stop_exhausted: tiers=opus; /)
  })

  test('a partial BLOCK with a safety-stopped shard escalates; ordinary failures never do', async t => {
    const env = setup(t)
    const tiers: string[] = []
    const P0 = { severity: 'P0', ruleId: 'R3', file: 'src/x.ts', line: 1, proof: 'cap' }
    await pmr.runPostMergeReview(env.range, {
      review: tieredReview(
        {
          opus: { verdict: 'BLOCK', reason: `shard 2/2 (src/y.ts): ${STOP}`, findings: [P0] },
          'opus-cyber': { verdict: 'BLOCK', findings: [P0] },
        },
        tiers,
      ),
      cyberReady: () => true,
      say: () => {},
    })
    assert.deepEqual(tiers, ['opus', 'opus-cyber'])
    assert.deepEqual(
      outcomes(env.stateDir).map(r => [r.kind, r.tier]),
      [['review_done', 'opus-cyber']],
    )

    const plain = setup(t)
    const plainTiers: string[] = []
    await pmr.runPostMergeReview(plain.range, {
      review: tieredReview(
        { opus: { verdict: 'DEGRADED_ASYNC', reason: 'reviewer exit 1' } },
        plainTiers,
      ),
      cyberReady: () => true,
      say: () => {},
    })
    assert.deepEqual(plainTiers, ['opus'])
    const [err] = outcomes(plain.stateDir) as [ledger.ReviewErrorRecord]
    assert.deepEqual([err.reason, err.tier], ['reviewer exit 1', 'opus'])
  })

  test('cyber tier env: local reviewer, custody proxy auth replaces inherited auth; model must match', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-pmr-cyber-env-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const file = join(dir, 'anthropic-cyber.env')
    writeFileSync(file, 'ANTHROPIC_BASE_URL=http://127.0.0.1:9\nANTHROPIC_API_KEY=k-test\n', {
      mode: 0o600,
    })
    const base = { KOVO_CYBER_ENV_FILE: file, CLAUDE_CODE_OAUTH_TOKEN: 'inherited', PATH: '/bin' }
    assert.deepEqual(pmr.reviewTierEnv('opus', base), { env: base, reason: null })
    const cyber = pmr.reviewTierEnv('opus-cyber', base)
    assert.equal(cyber.reason, null)
    assert.equal(cyber.env?.CLAUDE_CODE_OAUTH_TOKEN, undefined)
    assert.deepEqual(
      [
        cyber.env?.KOVO_OPUS_REVIEW_LOCAL,
        cyber.env?.ANTHROPIC_BASE_URL,
        cyber.env?.ANTHROPIC_API_KEY,
      ],
      ['1', 'http://127.0.0.1:9', 'k-test'],
    )
    writeFileSync(
      file,
      'ANTHROPIC_BASE_URL=http://127.0.0.1:9\nANTHROPIC_API_KEY=k\nKOVO_CYBER_OPUS_MODEL=x-1\n',
    )
    assert.match(
      String(pmr.reviewTierEnv('opus-cyber', base).reason),
      /pins x-1, not reviewer model/,
    )
    rmSync(file)
    assert.match(String(pmr.reviewTierEnv('opus-cyber', base).reason), /cyber-env-missing/)
  })

  test('real process: --replay-errors resolves a safety-stopped range through the cyber tier', t => {
    const env = setup(t)
    const aux = mkdtempSync(join(tmpdir(), 'kovo-pmr-stop-aux-'))
    t.after(() => rmSync(aux, { recursive: true, force: true }))
    const ctx = { reviewId: ledger.reviewIdFor(env.base, env.head), base: env.base, head: env.head }
    ledger.appendLedger(ledger.ledgerPath(env.stateDir), [
      {
        kind: 'review_started',
        ...ctx,
        landed: ['agents/x'],
        ts: '2026-12-10T12:13:00Z',
        backstopSec: 1830,
      },
      {
        kind: 'review_error',
        gateFailures: [],
        ...ctx,
        landed: ['agents/x'],
        ts: '2026-12-10T12:13:01Z',
        reason: STOP,
        errorClass: 'review_failed',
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
    const cyberFile = join(aux, 'anthropic-cyber.env')
    writeFileSync(
      cyberFile,
      'ANTHROPIC_BASE_URL=http://127.0.0.1:9\nANTHROPIC_AUTH_TOKEN=t-test\n',
      { mode: 0o600 },
    )
    // Stub reviewer: a safety-stopped stream on inherited auth, a PASS verdict only behind the cyber proxy.
    const calls = join(aux, 'calls.txt')
    const stub = join(aux, 'stub.mjs')
    writeFileSync(
      stub,
      `import { appendFileSync } from 'node:fs'
const cyber = Boolean(process.env.ANTHROPIC_BASE_URL)
appendFileSync(${JSON.stringify(calls)}, (cyber ? 'cyber' : 'base') + '\\n')
const frame = { type: 'result', subtype: 'success', result: 'stopped', usage: { safety_stops: 1 } }
console.log(cyber ? JSON.stringify({ verdict: 'PASS', findings: [] }) : JSON.stringify(frame))
`,
    )
    const home = mkdtempSync(join(tmpdir(), 'kovo-pmr-stop-home-'))
    t.after(() => rmSync(home, { recursive: true, force: true }))
    const childEnv: Record<string, string | undefined> = { ...process.env }
    for (const k of Object.keys(childEnv))
      if (/^(ANTHROPIC_|CLAUDE_CODE_|CLAUDE_CONFIG_DIR$|KOVO_OPUS_REVIEW_)/.test(k))
        delete childEnv[k]
    Object.assign(childEnv, {
      HOME: home,
      KOVO_POOL_OFF: '1',
      KOVO_CYBER_ENV_FILE: cyberFile,
      KOVO_OPUS_REVIEW_CMD: `${process.execPath} ${stub}`,
      KOVO_OPUS_REVIEW_CACHE_DIR: join(aux, 'cache'),
    })
    const r = spawnSync(
      process.execPath,
      [
        CHECK,
        '--replay-errors',
        '--state-dir',
        env.stateDir,
        '--root',
        env.repo,
        '--queue',
        queueFile,
      ],
      { encoding: 'utf8', env: withReviewHostUnit(t, childEnv), timeout: 20_000 },
    )
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(
      r.stdout,
      new RegExp(`REPLAY ${ctx.reviewId} .* -> done verdict=PASS tier=opus-cyber`),
    )
    assert.deepEqual(readFileSync(calls, 'utf8').trim().split('\n'), ['base', 'cyber'])
    const last = outcomes(env.stateDir).at(-1)
    assert.deepEqual([last?.kind, last?.tier], ['review_done', 'opus-cyber'])
    assert.doesNotMatch(
      readFileSync(ledger.ledgerPath(env.stateDir), 'utf8'),
      /t-test/,
      'no proxy credential ledgered',
    )
  })
})
