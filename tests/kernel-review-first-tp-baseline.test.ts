/**
 * A true-positive case the reviewer adds (KERNEL-REVIEW-FIRST a): the host refreshes the fuzzer baseline itself, before its
 * review commit, or fails the review. Real chain (tests/helpers/kernel-review-first-repo.ts) with the repo's planted fuzzer.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  kernelRepo,
  ORACLE,
  verdictLine,
  NO_REPAIR,
  HARMLESS,
} from './helpers/kernel-review-first-repo.ts'
import { runReviewScriptsInProcess } from './helpers/kernel-review-rig.ts'
import { enqueueInProcess } from './helpers/kernel-review-rig-enqueue.ts'

runReviewScriptsInProcess()

const TP_BASELINE = 'scripts/tp-invariance-baseline.json'
/** A fuzzer with the real one's contract: it records each TP corpus case, or refuses with exit 1 and writes nothing. */
const FUZZER = `import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
const dir = 'tests/parity/corpus/'
const docs = readdirSync(dir).map(f => JSON.parse(readFileSync(dir + f, 'utf8')))
const tps = docs.filter(d => d.side === 'tp')
if (tps.some(d => d.dropped)) {
  console.error('kernel-tp-invariance-fuzzer: baseline not written: 1 TP cell dropped')
  process.exit(1)
}
if (tps.some(d => d.incomplete)) process.exit(2)
writeFileSync('${TP_BASELINE}', JSON.stringify(tps.map(d => d.id)))
`
/** A kernel branch whose reviewer pins its FP case and, with `tp`, a noisy-TP twin beside it. */
function tpBranch(t: Parameters<typeof kernelRepo>[0], baseline = '[]') {
  const s = kernelRepo(t)
  s.onMain({ 'scripts/kernel-tp-invariance-fuzzer.mts': FUZZER, [TP_BASELINE]: baseline })
  s.git('merge', '-q', '--ff-only', 'main')
  s.write(ORACLE, HARMLESS)
  s.commit('feat')
  const tpPin = (fields: object = {}) => {
    const doc = { id: 'noisy-tp', side: 'tp', expected: { confirmed: true }, ...fields }
    s.write('tests/parity/corpus/noisy-tp.json', JSON.stringify(doc))
    s.commit('review: noisy TP\n\nAuthor-model: claude-opus-5-6')
  }
  const subjects = () => s.git('log', '--format=%s', 'main..HEAD').split('\n')
  return { ...s, tpPin, subjects }
}
const REFRESH = 'chore(tp-invariance): refresh the baseline for the new TP corpus case'

test('a TP case the reviewer adds: the host commits the refreshed baseline alone, before its review commit', async t => {
  const s = tpBranch(t)
  const { r, log } = s.review([() => (s.pin(), s.tpPin(), verdictLine('pass'))])
  assert.equal(r.ok, true, `${r.reason}\n${log}`)
  const [review, refresh] = s.subjects()
  assert.match(review!, /^review: independent kernel review pin /)
  assert.equal(refresh, REFRESH)
  assert.equal(s.git('show', '--format=', '--name-only', 'HEAD~1'), TP_BASELINE)
  assert.equal(s.git('show', `HEAD:${TP_BASELINE}`), '["noisy-tp"]')
  assert.match(s.git('log', '-1', '--format=%B', 'HEAD~1'), /^Author-model: claude-opus-5-6$/m)
  assert.equal(s.git('status', '--porcelain'), '')
  // The recorded review ends at the tip: the same branch is not reviewed again, and it enqueues.
  assert.match(s.review([]).log, /KERNEL_REVIEW_MEMO_HIT/)
  const q = await enqueueInProcess(s)
  assert.equal(q.status, 0, q.stderr)
  assert.equal(q.ticket?.sha, s.tip())
})

test('no baseline commit without a new TP case, or when the baseline already records it', t => {
  const fpOnly = tpBranch(t, '["stale"]')
  const first = fpOnly.review([() => (fpOnly.pin(), verdictLine('pass'))])
  assert.equal(first.r.ok, true, first.log)
  assert.ok(!fpOnly.subjects().includes(REFRESH))
  assert.doesNotMatch(first.log, /--update-baseline/)

  const current = tpBranch(t, '["noisy-tp"]')
  const second = current.review([() => (current.pin(), current.tpPin(), verdictLine('pass'))])
  assert.equal(second.r.ok, true, second.log)
  assert.match(second.log, /--update-baseline/)
  assert.ok(!current.subjects().includes(REFRESH))
})

test('a refused or incomplete baseline refresh fails the review closed, with nothing committed', t => {
  for (const [fields, why] of [
    [{ dropped: true }, /baseline not written: 1 TP cell dropped/],
    [{ incomplete: true }, /--update-baseline: exited 2, not a verdict exit/],
  ] as const) {
    const s = tpBranch(t)
    const { r, log } = s.review([() => (s.pin(), s.tpPin(fields), verdictLine('pass'))], NO_REPAIR)
    assert.equal(r.ok, false, log)
    assert.match(r.reason ?? '', why)
    assert.equal(s.subjects()[0], 'review: noisy TP')
    assert.equal(s.git('status', '--porcelain'), '')
  }
})
