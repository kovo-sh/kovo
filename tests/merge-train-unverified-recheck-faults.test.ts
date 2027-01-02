/**
 * The background re-check of `unverified` tickets (merge-train-unverified-recheck.mts) never ejects or parks a ticket
 * on a fault that is not a verdict:
 *   - pmr-869087055e99: a verdict row that cannot be read back (an I/O fault: here EISDIR) is no FAIL: the queued
 *     ticket stays `unverified` and no ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL row is ledgered;
 *   - pmr-44b737736710: an EMERGENCY critical `unverified` ticket is never turned `recheck_pending`: the emergency
 *     lane (`criticalClaimable(…, 'emergency')`) still claims it while the pass re-checks the others.
 *   - pmr-9bbc3eda84dc: a host fault of the checking node (`host-deps`, `node-runtime`) is no verdict on the branch: the
 *     ticket stays queued and `unverified`, so the orphan repair sweep never dispatches an LLM repair on a clean head.
 * Hermetic: temp queue dir, the real queue lib + verdict ledger.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { deferredResult, recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'
import { recheckUnverifiedTickets } from '../scripts/lib/merge-train-unverified-recheck.mts'

const GREEN_MAIN = async () => ({ kind: 'green', main: 'f'.repeat(40) }) as const

const q = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url).href)),
}

const MAIN = 'f'.repeat(40)
const NO_HOST = deferredResult('setup', 'pre-enqueue unplaced: local_disabled', 0)
const FAIL: PreEnqueueResult = {
  ok: false,
  reason: 'fast-test',
  detail: 'tests/a.test.ts failed',
  failedFiles: ['tests/a.test.ts'],
  firstError: 'not ok 1',
  elapsedMs: 0,
  selected: 1,
  deferredBuild: 0,
  selection: 'test',
}
type Entry = {
  branch: string
  sha: string
  state: string
  preEnqueue?: { kind: string }
  priority?: string
  laneAdmission?: unknown
}
const shaOf = (i: number) => i.toString(16).padStart(40, '0')

function unverifiedQueue(t: TestContext, n: number) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-unverified-recheck-faults-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const branches = Array.from({ length: n }, (_, i) => {
    const branch = `agents/t${i}`
    recordPreEnqueueVerdict(dir, {
      branch,
      sha: shaOf(i + 1),
      result: NO_HOST,
      askedAt: new Date().toISOString(),
    })
    const now = () => new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString()
    q.enqueueBranch({ branch, sha: shaOf(i + 1), nonKernel: true }, { file, now })
    return branch
  })
  return { dir, file, branches }
}
const entry = (file: string, branch: string): Entry =>
  (q.readQueue(file).entries as Entry[]).find(e => e.branch === branch)!

test('an unreadable verdict row after a re-check leaves the queued ticket unverified, never ejected', async t => {
  const { dir, file, branches } = unverifiedQueue(t, 1)
  const lines: string[] = []
  const tally = await recheckUnverifiedTickets({
    file,
    mainHealth: GREEN_MAIN,
    mainSha: MAIN,
    say: l => lines.push(l),
    check: () => FAIL,
    flake: head => {
      // The ledgered FAIL row turns unreadable (EISDIR, the same read-error arm as EACCES / EIO).
      const rows = readdirSync(dir, { recursive: true, encoding: 'utf8' })
      const rel = rows.find(p => p.endsWith(`@${head.sha}.json`))!
      rmSync(join(dir, rel))
      mkdirSync(join(dir, rel))
      return { kind: 'still-failing', files: ['tests/a.test.ts'], detail: 'not ok 1' }
    },
  })
  assert.deepEqual([tally.refused, tally.stillUnverified], [0, 1], lines.join('\n'))
  const e = entry(file, branches[0]!)
  assert.equal(e.state, 'queued')
  assert.equal(e.preEnqueue?.kind, 'unverified')
  const ledger = join(dir, 'dispatch-rejections.jsonl')
  const rows = existsSync(ledger) ? readFileSync(ledger, 'utf8') : ''
  assert.doesNotMatch(rows, /ENQUEUE_REFUSED_PRE_ENQUEUE_FAIL/)
})

test('an emergency critical unverified ticket stays claimable by the emergency lane during the pass', async t => {
  const { file, branches } = unverifiedQueue(t, 2)
  const [emergency, other] = branches as [string, string]
  q.withQueue(file, (s: { entries: Entry[] }) => {
    const e = s.entries.find(x => x.branch === emergency)!
    e.priority = 'critical'
    e.laneAdmission = { kind: 'critical', via: { kind: 'main_red' } }
  })
  const seen: string[] = []
  let claimableDuringPass: boolean | null = null
  await recheckUnverifiedTickets({
    file,
    mainHealth: GREEN_MAIN,
    mainSha: MAIN,
    say: () => {},
    flake: () => ({ kind: 'still-failing', files: [], detail: '' }),
    check: head => {
      seen.push(head.branch)
      claimableDuringPass = q.criticalClaimable(file, 'emergency')
      return NO_HOST
    },
  })
  assert.deepEqual(seen, [other], 'only the non-emergency ticket is re-checked')
  assert.equal(claimableDuringPass, true, 'the emergency lane is never parked behind a re-check')
  assert.equal(entry(file, emergency).preEnqueue?.kind, 'unverified')
})

for (const reason of ['host-deps', 'node-runtime'] as const)
  test(`a ${reason} host fault leaves the queued ticket unverified, never failed for the repair sweep`, async t => {
    const { dir, file, branches } = unverifiedQueue(t, 1)
    let retried = 0
    const recheck = (check: () => PreEnqueueResult) =>
      recheckUnverifiedTickets({
        file,
        mainHealth: GREEN_MAIN,
        mainSha: MAIN,
        say: () => {},
        flake: () => {
          retried++
          return { kind: 'still-failing', files: [], detail: '' }
        },
        check,
      })
    const tally = await recheck(() => ({
      ...FAIL,
      reason,
      failedFiles: [],
      firstError: 'node is off',
    }))
    assert.deepEqual([tally.refused, tally.stillUnverified, retried], [0, 1, 0])
    const e = entry(file, branches[0]!)
    assert.equal(e.state, 'queued')
    assert.deepEqual(e.preEnqueue, {
      kind: 'unverified',
      diagnostic: `setup ${reason}: node is off`,
    })
    assert.equal(existsSync(join(dir, 'dispatch-rejections.jsonl')), false)
    // The next pass still refuses a real FAIL of the same head: the fault hides no verdict.
    assert.equal((await recheck(() => FAIL)).refused, 1)
    assert.equal(entry(file, branches[0]!).state, 'failed')
  })
