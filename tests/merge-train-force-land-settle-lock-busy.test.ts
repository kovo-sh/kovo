/**
 * QA f79484f9e P1 (forceLandCli, prosecutor-promoted): `markLanded` throwing QUEUE_LOCK_BUSY after main is pushed
 * must never escape the landing or leave the ticket re-landable. The settle runs inside the publisher's `onLanded`;
 * a busy flock there is `FORCE_LAND_SETTLE_DEFERRED` (exit 0, ledger row + bus event still written), and re-running
 * the real CLI with the lock free reconciles the ticket `landed` at the pushed tip (`FORCE_LAND_RECONCILED`), never a
 * second landing. Hermetic: temp repo + bare origin, temp queue / gate state dirs; in-process CLI with an injected
 * busy `markLanded` (a real held flock waits LOCK_WAIT_SEC), then the real spawned CLI.
 *
 * And after the landing: its range always has a row in the review ledger (infra-72c4f29858), by the step a batch
 * landing takes. It moved main unreviewed before, and the release check saw nothing missing. No test starts a review.
 */
import { type TestContext, test } from 'node:test'
import assert from 'node:assert/strict'
import type { spawn } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { buildTip } from '../scripts/lib/merge-batch-build-tip.mts'
import { scanLedger } from '../scripts/check-post-merge-review.mts'
import type { PostMergeReview } from '../scripts/lib/merge-batch-finish.mts'
import {
  type ForceLandDeps,
  forceLandCli,
  readForceLandRows,
} from '../scripts/lib/merge-train-force-land.mts'
import { startPostMergeReview } from '../scripts/lib/post-merge-review.mts'
import { ledgerPath, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'
import { forceLandFixture } from './helpers/force-land-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// Full ticket rows (`landedSha`, ...) beyond the typed `.d.mts` surface.
const { QUEUE_LOCK_BUSY, readQueue } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
)
const { trainPush } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-git-facts.mts')).href
)

const BRANCH = 'agents/tool'

/** A fixture whose queue holds one failed ticket that may force-land, its branch changing `files`. */
function failedTicket(t: TestContext, files: Record<string, string>) {
  const s = forceLandFixture(t)
  const sha = s.head(BRANCH, files)
  const ticket = {
    branch: BRANCH,
    sha,
    state: 'failed',
    status: 'GATE_FAILED',
    logPath: s.redLog,
    failure: { logPath: s.redLog, failedTests: ['tests/sometimes-red.test.ts'] },
  }
  const q = { schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries: [ticket] }
  writeFileSync(s.queueFile, `${JSON.stringify(q, null, 2)}\n`)
  return { ...s, sha, base: s.git(s.repo, 'rev-parse', 'main') }
}
type Fixture = ReturnType<typeof failedTicket>

/** The real post-merge review start with only its child's spawn injected: `children` holds what it would run. */
function reviewStart() {
  const children: string[][] = []
  const spawnChild = ((_cmd: string, args: string[]) => {
    children.push(args)
    return Object.assign(new EventEmitter(), { unref: () => {}, pid: 4242 })
  }) as unknown as typeof spawn
  const run = () => ({ status: 1, stdout: '', stderr: '' })
  const scopeProbe = { env: {}, run, platform: 'darwin' as const }
  const start: PostMergeReview = range => startPostMergeReview(range, { spawnChild, scopeProbe })
  return { children, start }
}

/** The force-land verb in-process, with its env and its captured stderr. */
async function forceLand(
  s: Fixture,
  deps: Pick<ForceLandDeps, 'markLanded' | 'postMergeReview'>,
): Promise<{ code: number; err: string }> {
  const env: NodeJS.ProcessEnv = {
    ...{ KOVO_GATE_STATE_DIR: s.stateDir, KOVO_STATE_DIR: s.queueDir },
    ...{ KOVO_NO_OPUS_REVIEW: undefined, KOVO_REVIEW_QUEUE_FILE: undefined },
  }
  const saved = Object.fromEntries(Object.keys(env).map(k => [k, process.env[k]]))
  const setEnv = (to: NodeJS.ProcessEnv) => {
    for (const [k, v] of Object.entries(to))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  }
  setEnv(env)
  const lines: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => (
    lines.push(String(chunk)),
    true
  )) as never
  try {
    const code = await forceLandCli(
      { branch: BRANCH, by: 'oncall', reason: 'r', repo: s.repo },
      {
        ...{ queueFile: s.queueFile, queueDir: s.queueDir, readQueue, push: trainPush },
        ...{ loadBuildTip: async () => buildTip, ...deps },
      },
    )
    return { code, err: lines.join('') }
  } finally {
    process.stderr.write = write
    setEnv(saved)
  }
}
const settled = { markLanded: () => true }
const reviewRows = (s: Fixture) =>
  readLedger(ledgerPath(s.stateDir)).records.filter(r => r.kind.startsWith('review_'))

test('a busy queue lock at settle time defers the settle; a re-run reconciles it landed', async t => {
  const s = failedTicket(t, { 'scripts/tool.mts': 'export const a = 2\n' })
  const { sha } = s
  let settles = 0
  const { code, err } = await forceLand(s, {
    markLanded: () => {
      settles++
      throw Object.assign(new Error('merge-train queue lock busy for 15s'), {
        code: QUEUE_LOCK_BUSY,
      })
    },
    postMergeReview: reviewStart().start,
  })
  assert.equal(code, 0, err)
  assert.equal(settles, 1)
  assert.equal(s.git(s.origin, 'rev-parse', 'main'), sha, 'the landing was pushed')
  assert.match(err, /FORCE_LAND_SETTLE_DEFERRED branch=agents\/tool .*lock busy/)
  assert.match(err, /FORCE_LANDED branch=agents\/tool/)
  assert.equal(readForceLandRows(s.stateDir).rows.length, 1, 'ledgered after the landing')
  assert.ok(existsSync(join(s.queueDir, 'main-landings.jsonl')), 'announced')
  const stuck = readQueue(s.queueFile).entries[0]
  assert.deepEqual(
    [stuck.state, stuck.landedSha],
    ['failed', undefined],
    'settle deferred, not lost',
  )

  // The lock is free again: the real CLI reconciles the pushed landing, it never lands a second time.
  const r = s.cli(BRANCH)
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stderr, /FORCE_LAND_RECONCILED branch=agents\/tool/)
  assert.doesNotMatch(r.stderr, /FORCE_LANDED/)
  const e = JSON.parse(readFileSync(s.queueFile, 'utf8')).entries[0]
  assert.deepEqual([e.state, e.landedSha], ['landed', sha])
  assert.equal(readForceLandRows(s.stateDir).rows.length, 1, 'one landing, one row')
})

test('a force-land starts the review of exactly the range it landed', async t => {
  const s = failedTicket(t, { 'scripts/tool.mts': 'export const a = 2\n' })
  const review = reviewStart()
  const { code, err } = await forceLand(s, { ...settled, postMergeReview: review.start })
  assert.equal(code, 0, err)
  assert.match(err, /FORCE_LANDED .* review=started/)
  const head = s.git(s.origin, 'rev-parse', 'main')
  const [row, ...more] = reviewRows(s)
  assert.deepEqual(more, [])
  assert.ok(row?.kind === 'review_started', JSON.stringify(row))
  assert.deepEqual([row.base, row.head, row.landed], [s.base, head, [BRANCH]])
  const [child, ...others] = review.children
  assert.deepEqual(others, [])
  for (const [flag, value] of [
    ['--base', s.base],
    ['--head', head],
    ['--branch', `${BRANCH}=${s.sha}`],
    ['--queue-file', join(s.stateDir, 'review-queue.json')],
  ] as const)
    assert.equal(child?.[child.indexOf(flag) + 1], value, flag)
})

test('a force-land without production files, or with reviews off, is ledgered as skipped', async t => {
  const tests = failedTicket(t, { 'tests/tool.test.ts': 'export {}\n' })
  const review = reviewStart()
  const { code, err } = await forceLand(tests, { ...settled, postMergeReview: review.start })
  assert.equal(code, 0, err)
  assert.match(err, /FORCE_LANDED .* review=skipped:no_prod_files/)
  assert.deepEqual(review.children, [])
  const off = failedTicket(t, { 'scripts/tool.mts': 'export const a = 2\n' })
  const cli = off.cli(BRANCH)
  assert.equal(cli.status, 0, cli.stderr)
  assert.match(cli.stderr, /FORCE_LANDED .* review=skipped:opus_disabled/)
  for (const [s, reason] of [
    [tests, 'no_prod_files'],
    [off, 'opus_disabled'],
  ] as const) {
    const [row, ...more] = reviewRows(s)
    assert.deepEqual(more, [])
    assert.ok(row?.kind === 'review_skipped', JSON.stringify(row))
    const head = s.git(s.origin, 'rev-parse', 'main')
    assert.deepEqual([row.base, row.head, row.landed, row.reason], [s.base, head, [BRANCH], reason])
  }
})

test('a review that fails to start is a review error of the landed range, and the landing stands', async t => {
  const boom = (): never => {
    throw new Error('git diff: index file corrupt')
  }
  const starts: Record<string, PostMergeReview> = {
    before: boom,
    'after its review_started row': range => (reviewStart().start(range), boom()),
  }
  for (const [when, postMergeReview] of Object.entries(starts)) {
    const s = failedTicket(t, { 'scripts/tool.mts': 'export const a = 2\n' })
    const { code, err } = await forceLand(s, { ...settled, postMergeReview })
    assert.equal(code, 0, err)
    assert.match(err, /POST_MERGE_REVIEW_NOT_STARTED .*index file corrupt/)
    assert.match(err, /FORCE_LANDED .* review=error/)
    const scan = scanLedger(ledgerPath(s.stateDir))
    assert.deepEqual([scan.ok, scan.pending], [false, []], when)
    const [e, ...more] = scan.reviewErrors
    assert.deepEqual(more, [])
    const head = s.git(s.origin, 'rev-parse', 'main')
    assert.deepEqual([e?.base, e?.head, e?.landed], [s.base, head, [BRANCH]])
    assert.equal(e?.errorClass, 'transport_failed', 'the class auto-replay runs again')
    assert.match(e?.reason ?? '', /not started: git diff: index file corrupt/)
  }
})
