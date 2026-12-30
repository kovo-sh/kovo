/**
 * A passed kernel review (KERNEL-REVIEW-FIRST a) goes stale when main changes behaviour in a kernel file the branch imports,
 * and only then. Real chain and checker (tests/helpers/kernel-review-first-repo.ts).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  kernelRepo,
  ORACLE,
  OTHER,
  SHARED,
  verdictLine,
  HARMLESS,
} from './helpers/kernel-review-first-repo.ts'
import { runReviewScriptsInProcess } from './helpers/kernel-review-rig.ts'

runReviewScriptsInProcess()

/** A branch with a passed review. */
function reviewed(t: Parameters<typeof kernelRepo>[0]) {
  const s = kernelRepo(t)
  s.write(ORACLE, HARMLESS)
  s.commit('feat')
  const first = s.review([() => (s.pin(), verdictLine('pass'))])
  assert.equal(first.r.ok, true, first.log)
  return s
}

test('main changing behaviour in a transitively imported kernel file makes the review stale: only the delta is reviewed', t => {
  const s = reviewed(t)
  const before = s.tip()
  s.onMain({ [SHARED]: `export const isForeign = (owner: string): boolean => owner !== 'us'\n` })
  const { r, log, prompts } = s.review([() => verdictLine('pass')])
  assert.equal(r.ok, true, `${r.reason}\n${log}`)
  assert.match(log, /stale review: main changed src\/server\/proof\/shared\.ts/)
  assert.match(log, /KERNEL_REVIEW_DELTA_ELIGIBILITY .*pass=delta .*stale=1/)
  assert.match(prompts[0]!, /Scope: pass=delta/)
  assert.match(prompts[0]!, /git diff \w+ \w+ -- src\/server\/proof\/shared\.ts/)
  assert.notEqual(s.tip(), before, 'the delta review is stamped at a head of its own')

  const again = s.review([])
  assert.equal(again.r.ok, true, again.log)
  assert.match(again.log, /KERNEL_REVIEW_MEMO_HIT/, 'the same edit is not reviewed twice')
})

test('the review stays fresh when main only reformats that file or edits one the branch never imports', t => {
  const s = reviewed(t)
  s.onMain({
    [SHARED]: `// who owns it\nexport const isForeign = (owner: string): boolean => owner !== 'me'\n`,
    [OTHER]: 'export const other = 1\n',
  })
  const { r, log } = s.review([])
  assert.equal(r.ok, true, log)
  assert.match(log, /KERNEL_REVIEW_MEMO_HIT/)
})
