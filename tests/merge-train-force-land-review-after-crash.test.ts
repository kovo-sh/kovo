/**
 * infra-30a6438f17: a force-land that died after origin took its push left main's new range unreviewed, and its re-run
 * settled the ticket without a review too. The re-run starts the review of exactly that range, unless the review ledger
 * already has a row for it. Hermetic: temp repo + bare origin, the real CLI killed inside its push, then the verb
 * in-process with the real review start (only its child's spawn is faked: no test starts a review).
 */
import { type TestContext, test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { markLandedIn } from '../scripts/lib/merge-train-settlement.mts'
import { ledgerPath, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'
import {
  FORCE_LAND_BRANCH as BRANCH,
  failedTicket,
  forceLand,
  reviewStart,
} from './helpers/force-land-in-process.ts'

const TOOL = { 'scripts/tool.mts': 'export const a = 2\n' }
type Fixture = ReturnType<typeof failedTicket>
const reviewRows = (s: Fixture) =>
  readLedger(ledgerPath(s.stateDir)).records.filter(r => r.kind.startsWith('review_'))

/** The real CLI, killed by origin's own post-receive hook; the pool sync then brings main here. */
function diedAfterPush(t: TestContext, prepare: (s: Fixture) => string) {
  const s = failedTicket(t, TOOL)
  const sha = prepare(s)
  // hook < receive-pack < git push < the force-land process. Where /bin/sh is dash (Ubuntu) one more shell stands between
  // the first two of them and git push, so climb to the process that runs the verb instead of counting.
  const verb = '*merge-train-queue.mjs" "force-land*'
  const up = `p=$$; until case "$(ps -ww -o args= -p "$p")" in ${verb}) true;; *) [ "$p" -le 1 ];; esac; do p=$(ps -o ppid= -p "$p" | tr -d " "); done; [ "$p" -gt 1 ] || exit 1`
  const hook = join(s.origin, 'hooks', 'post-receive')
  writeFileSync(hook, `#!/bin/sh\n${up}\nkill -9 $p\n`, { mode: 0o755 })
  const dead = s.cli(BRANCH)
  assert.equal(dead.signal, 'SIGKILL', dead.stderr)
  rmSync(hook)
  const tip = s.git(s.origin, 'rev-parse', 'main')
  assert.notEqual(tip, s.base, 'origin has the landing')
  assert.deepEqual(reviewRows(s), [], 'and nothing reviews it')
  s.git(s.repo, 'pull', '-q', '--ff-only', 'origin', 'main')
  return { ...s, sha, tip }
}

test('the re-run of a force-land that died after its push starts the review of its range, once', async t => {
  const landings: Record<string, (s: Fixture) => string> = {
    // Main's own line gets both commits of the branch: only its reflog says where the landing began.
    fast_forward: s => {
      s.git(s.repo, 'checkout', '-q', BRANCH)
      writeFileSync(join(s.repo, 'scripts', 'more.mts'), 'export {}\n')
      s.git(s.repo, 'add', '-A')
      s.git(s.repo, 'commit', '-q', '-m', 'more')
      s.git(s.repo, 'checkout', '-q', 'main')
      const sha = s.git(s.repo, 'rev-parse', BRANCH)
      s.receipt(BRANCH, sha)
      return sha
    },
    merge: s => {
      writeFileSync(join(s.repo, 'README.md'), 'moved\n')
      s.git(s.repo, 'commit', '-q', '-a', '-m', 'main moved')
      s.git(s.repo, 'push', '-q', 'origin', 'main')
      return s.sha
    },
  }
  for (const [kind, prepare] of Object.entries(landings)) {
    let base = ''
    const s = diedAfterPush(t, f => {
      const sha = prepare(f)
      base = f.git(f.repo, 'rev-parse', 'main')
      const q = JSON.parse(readFileSync(f.queueFile, 'utf8'))
      q.entries[0].sha = sha
      writeFileSync(f.queueFile, JSON.stringify(q))
      return sha
    })
    assert.equal(s.tip === s.sha, kind === 'fast_forward')
    const failed = readFileSync(s.queueFile, 'utf8')
    const review = reviewStart()
    const rerun = () => forceLand(s, { markLanded: markLandedIn, postMergeReview: review.start })
    const first = await rerun()
    assert.equal(first.code, 0, first.err)
    assert.match(first.err, /FORCE_LAND_RECONCILED branch=agents\/tool .* review=started/)
    const [row, ...more] = reviewRows(s)
    assert.deepEqual(more, [])
    assert.ok(row?.kind === 'review_started', JSON.stringify(row))
    assert.deepEqual([row.base, row.head, row.landed], [base, s.tip, [BRANCH]], kind)
    assert.equal(review.children.length, 1)

    // It died again, between the review's start and the settle; and a batch's wider range counts as its review too.
    for (const range of [null, { base: s.base, head: s.tip, landed: ['agents/other'] }]) {
      writeFileSync(s.queueFile, failed)
      if (range) writeFileSync(ledgerPath(s.stateDir), `${JSON.stringify({ ...row, ...range })}\n`)
      const again = await rerun()
      assert.equal(again.code, 0, again.err)
      assert.match(again.err, /FORCE_LAND_RECONCILED .* review=already_ledgered/)
      assert.deepEqual([reviewRows(s).length, review.children.length], [1, 1])
      const [e] = JSON.parse(readFileSync(s.queueFile, 'utf8')).entries
      assert.deepEqual([e.state, e.landedSha], ['landed', s.tip])
    }
  }
})
