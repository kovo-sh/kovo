/**
 * The p1 advisory backlog row is keyed on review id + range + advisory content: a retry of the same review files
 * one row (`existing` the second time, never reported as filed); a re-review recording different P1s files a new
 * row instead of being silently dropped behind the first review's row.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { BACKLOG_FILENAME, readBacklog } from '../scripts/lib/coord-backlog.mts'
import {
  advisoryBacklogLine,
  advisoryKernelReview,
  rejectKernelReview,
} from '../scripts/lib/post-merge-review-kernel-settle.mts'
import { type RedblueFinding, parseVerdict } from '../scripts/lib/redblue-verdict.mts'

function settleEnv(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-adv-rereview-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const state = join(root, 'state')
  mkdirSync(state)
  const env = { ...process.env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
  const o = {
    ...{
      id: 'r305-adv-rr',
      pendingSha: 'c'.repeat(40),
      base: 'a'.repeat(40),
      head: 'b'.repeat(40),
    },
    ...{ repoDir: root, stateDir: state, env, say: () => {} },
  }
  const range = { reviewId: `kernel-${o.id}`, base: o.base, head: o.head, landed: [o.pendingSha] }
  return { o, range, backlog: () => readBacklog(join(state, BACKLOG_FILENAME)) }
}

function advisory(file: string, summary: string): RedblueFinding {
  const p = parseVerdict({
    verdictFileText: JSON.stringify({
      verdict: 'REJECTED',
      findings: [{ file, summary, classification: 'hardening_advisory' }],
    }),
  })!
  return [...p.findings, ...p.advisories][0]!
}

test('same review twice files one row; the retry reports existing, not filed', t => {
  const s = settleEnv(t)
  const adv = [advisory('src/server/kernel/a.ts', 'first')]
  const first = advisoryKernelReview(s.o, s.range, adv).value
  assert.equal(first.kind === 'advisory' && first.backlog.kind, 'filed')
  const again = advisoryKernelReview(s.o, s.range, adv).value
  assert.equal(again.kind === 'advisory' && again.backlog.kind, 'existing')
  assert.equal(s.backlog().length, 1)
  assert.match(
    again.kind === 'advisory' ? advisoryBacklogLine(again.backlog) : '',
    /^existing:r305-p1-/,
  )
})

test('a re-review of the same post-review with new P1s files a second row', t => {
  const s = settleEnv(t)
  advisoryKernelReview(s.o, s.range, [advisory('src/server/kernel/a.ts', 'first')])
  const re = advisoryKernelReview(s.o, s.range, [
    advisory('src/server/kernel/b.ts', 'second'),
  ]).value
  assert.equal(re.kind === 'advisory' && re.backlog.kind, 'filed')
  const rows = s.backlog()
  assert.equal(rows.length, 2)
  assert.match(rows.map(r => r.summary).join('\n'), /b\.ts: second/)
})

test('a rejection carries the typed p1 result; no advisories is none', t => {
  const s = settleEnv(t)
  const rej = rejectKernelReview(s.o, s.range, [], [], []).value
  assert.equal(rej.kind === 'rejected' && advisoryBacklogLine(rej.p1Backlog), 'none')
})
