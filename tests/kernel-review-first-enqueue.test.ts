/**
 * What passes the review before landing (KERNEL-REVIEW-FIRST a) reaches the merge queue: a kernel change whose claims this
 * host could not reproduce, a change without kernel files, and formatting. Real chain and enqueue CLI
 * (tests/helpers/kernel-review-first-repo.ts); a file of its own because each case runs both.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  kernelRepo,
  ORACLE,
  oracle,
  OTHER,
  verdictLine,
  OWN_PAGE,
  FOREIGN_PAGE,
  HARMLESS,
  finding,
} from './helpers/kernel-review-first-repo.ts'
import { runReviewScriptsInProcess } from './helpers/kernel-review-rig.ts'
import { enqueueBothWays, enqueueInProcess } from './helpers/kernel-review-rig-enqueue.ts'

runReviewScriptsInProcess()

test('the clean twin: claims the host cannot reproduce are notes; it passes and enqueues with nothing pending', async t => {
  const s = kernelRepo(t)
  s.write(ORACLE, HARMLESS)
  s.commit('feat: a 204 never confirms')
  const { r, log, prompts } = s.review([
    () =>
      verdictLine('reject', [
        finding('blocking_fp_regression', OWN_PAGE), // refuted at HEAD
        finding('blocking_fp_regression', FOREIGN_PAGE), // the base confirms it too
        finding('lost_real_catch', FOREIGN_PAGE), // still caught
        finding('hardening_advisory', FOREIGN_PAGE),
        { file: ORACLE, summary: 'could fail', classification: 'new_oracle_fp' }, // no script
      ]),
    () => (s.pin(), verdictLine('pass')),
  ])
  assert.equal(r.ok, true, `${r.reason}\n${log}`)
  assert.equal(log.match(/KERNEL_REVIEW_NOTE /g)?.length, 5, log)
  assert.match(log, /pre_existing_monotone/)
  assert.match(prompts[1]!, /the host reproduced none of it/)
  assert.match(s.trailers(), /^Reviewed-by: claude-opus-5-6 fp-review-first-case$/m)
  assert.doesNotMatch(s.trailers(), /Post-review:/)

  const q = await enqueueBothWays(s)
  assert.equal(q.status, 0, q.stderr)
  assert.equal(q.ticket?.sha, s.tip())
  assert.doesNotMatch(s.trailers(), /Post-review:/)
})

test('a non-kernel branch enqueues its own head, with no review and no checker', async t => {
  const s = kernelRepo(t)
  s.write('src/server/plain.ts', 'export const a = 1\n')
  const head = s.commit('feat: no kernel file')
  const { r, log } = s.review([])
  assert.equal(r.ok, true)
  assert.match(log, /KERNEL_REVIEW_SKIP .*no confirmation-kernel files touched/)
  const q = await enqueueInProcess(s)
  assert.equal(q.status, 0, q.stderr)
  assert.equal(q.ticket?.sha, head)
  assert.doesNotMatch(q.stderr, /KERNEL_REVIEW_ENQUEUE/)
})

test('format-only and emit-equivalent kernel edits skip the review and still enqueue', async t => {
  for (const [name, text] of [
    ['comment only', `// what it confirms\n${oracle()}`],
    ['type only', oracle().replace('owner: string', 'owner: string; note?: string')],
  ] as const) {
    const s = kernelRepo(t)
    s.write(ORACLE, text)
    s.commit(name)
    const { r, log } = s.review([])
    assert.equal(r.ok, true, `${name}: ${log}`)
    assert.match(log, /KERNEL_REVIEW_SKIP/, name)
    const q = await enqueueInProcess(s)
    assert.equal(q.status, 0, `${name}: ${q.stderr}`)
  }
  const s = kernelRepo(t)
  s.onMain({ [OTHER]: 'export const other = 0;\n' }) // main holds an unformatted file
  s.git('merge', '-q', '--ff-only', 'main')
  s.write(OTHER, 'export const other = 0\n')
  s.commit('style: format')
  const { r, log } = s.review([])
  assert.equal(r.ok, true, log)
  assert.match(log, /KERNEL_REVIEW_SKIP .*format-equivalent/)
})
