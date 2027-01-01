/**
 * Kernel changes are reviewed before they land (KERNEL-REVIEW-FIRST a): only a finding whose script this host saw answer
 * differently with and without the change stops a branch, and nothing is stamped for a later review. Real chain, checker,
 * repro gate and enqueue CLI (tests/helpers/kernel-review-first-repo.ts); only the reviewer session is answered here. The
 * slower halves are in kernel-review-first-{enqueue,main-moves,tp-baseline}.test.ts, so no file nears the wall cap.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  attestedReviewerModel,
  buildKernelReviewPrompt,
  selectKernelReviewer,
} from '../scripts/lib/kovo-dispatch-kernel-review-brief.mts'
import {
  kernelRepo,
  ORACLE,
  verdictLine,
  NO_REPAIR,
  OWN_PAGE,
  FOREIGN_PAGE,
  PLANTED_FP,
  HARMLESS,
  OVER_VETO,
  finding,
} from './helpers/kernel-review-first-repo.ts'
import { runReviewScriptsInProcess } from './helpers/kernel-review-rig.ts'
import { enqueueBothWays, enqueueInProcess } from './helpers/kernel-review-rig-enqueue.ts'

runReviewScriptsInProcess()

test('a planted FP its script reproduces stops the branch: rejected, unreviewed, refused at enqueue', async t => {
  const s = kernelRepo(t)
  s.write(ORACLE, PLANTED_FP)
  const head = s.commit('feat: equal texts confirm')
  const { r, log, prompts } = s.review(
    [() => verdictLine('reject', [finding('blocking_fp_regression', OWN_PAGE)])],
    NO_REPAIR,
  )
  assert.equal(r.ok, false, log)
  assert.match(r.reason ?? '', /reviewer rejected/)
  assert.equal(prompts.length, 1, 'a reproduced finding needs no second opinion')
  assert.doesNotMatch(log, /KERNEL_REVIEW_UNREPRODUCED_REJECT|KERNEL_REVIEW_PASS/)
  assert.equal(s.tip(), head)

  const q = await enqueueBothWays(s)
  assert.equal(q.status, 1, q.stderr)
  assert.match(q.stderr, /KERNEL_REVIEW_ENQUEUE_REFUSED .*retryable=0/)
  assert.equal(q.ticket, undefined)
})

test('a reviewer that passes a change with a reproduced FP is overruled', t => {
  const s = kernelRepo(t)
  s.write(ORACLE, PLANTED_FP)
  s.commit('feat: equal texts confirm')
  const { r, log } = s.review(
    [() => (s.pin(), verdictLine('pass', [finding('new_oracle_fp', OWN_PAGE)]))],
    NO_REPAIR,
  )
  assert.equal(r.ok, false, log)
  assert.match(r.reason ?? '', /host-verified blocking finding/)
})

test('a long review never loses its findings: the FP it reproduced blocks whether it rejects or passes', t => {
  const prose = Array.from({ length: 60 }, (_, i) => `audited rule ${i}: ${'x'.repeat(80)}`)
  for (const verdict of ['reject', 'pass'] as const) {
    const s = kernelRepo(t)
    s.write(ORACLE, PLANTED_FP)
    s.commit('feat: equal texts confirm')
    const line = verdictLine(verdict, [finding('new_oracle_fp', OWN_PAGE)])
    const message = [...(verdict === 'reject' ? ['KERNEL_REVIEW_REJECT'] : []), ...prose, line]
    const { r, log, prompts } = s.review([() => (s.pin(), message.join('\n'))], NO_REPAIR)
    assert.equal(r.ok, false, log)
    assert.match(r.reason ?? '', /reviewer rejected: |host-verified blocking finding/)
    assert.doesNotMatch(log, /KERNEL_REVIEW_UNREPRODUCED_REJECT|KERNEL_REVIEW_PASS/)
    assert.equal(prompts.length, 1)
  }
})

test('a rejection without a readable verdict line stands: no follow-up session may pass it', t => {
  const s = kernelRepo(t)
  s.write(ORACLE, HARMLESS)
  s.commit('feat')
  const { r, log, prompts } = s.review(
    [() => 'KERNEL_REVIEW_REJECT\nan own page confirms'],
    NO_REPAIR,
  )
  assert.equal(r.ok, false, log)
  assert.match(r.reason ?? '', /reviewer rejected, verdict line absent/)
  assert.equal(prompts.length, 1)
})

test('a reproduced FP blocks under any class name: calling its app contrived does not make it a note', t => {
  const s = kernelRepo(t)
  s.write(ORACLE, PLANTED_FP)
  s.commit('feat: equal texts confirm')
  const { r, log } = s.review(
    [() => (s.pin(), verdictLine('pass', [finding('contrived_app_fp', OWN_PAGE)]))],
    NO_REPAIR,
  )
  assert.equal(r.ok, false, log)
  assert.match(r.reason ?? '', /host-verified blocking finding/)
})

test('a change that loses a real catch stops too', t => {
  const s = kernelRepo(t)
  s.write(ORACLE, OVER_VETO)
  s.commit('feat: veto short texts')
  const { r, log } = s.review(
    [() => verdictLine('reject', [finding('lost_real_catch', FOREIGN_PAGE)])],
    NO_REPAIR,
  )
  assert.equal(r.ok, false, log)
  assert.doesNotMatch(log, /KERNEL_REVIEW_UNREPRODUCED_REJECT/)
})

test('two rejections without a reproduced finding fail closed, with no third session', t => {
  const s = kernelRepo(t)
  s.write(ORACLE, HARMLESS)
  s.commit('feat')
  const { r, prompts } = s.review([() => verdictLine('reject'), () => verdictLine('reject')])
  assert.equal(r.ok, false)
  assert.match(r.reason ?? '', /rejected twice without a host-verified repro/)
  assert.equal(prompts.length, 2)
})

test('a stamped `Post-review: pending` is no review: the chain and the enqueue both refuse it', async t => {
  const s = kernelRepo(t)
  s.write(ORACLE, HARMLESS)
  s.commit('feat\n\nPost-review: pending r305-feat-0123456789ab')
  const { r } = s.review([() => 'done, no verdict line'])
  assert.equal(r.ok, false)
  assert.match(r.reason ?? '', /"Post-review: pending" trailer is no review/)
  const q = await enqueueInProcess(s)
  assert.equal(q.status, 1, q.stderr)
  assert.match(q.stderr, /"Post-review: pending" trailer is no review/)
})

test('Opus reviews every kernel change; what Neon signed before stays valid', () => {
  const opus = 'claude-opus-5-6'
  assert.deepEqual(selectKernelReviewer(undefined), { model: opus, reason: 'default_opus' })
  assert.deepEqual(selectKernelReviewer('opus'), { model: opus, reason: 'explicit_opus' })
  for (const signed of [opus, 'gemini-4-neon-high'])
    assert.equal(attestedReviewerModel([signed]), signed)
  assert.equal(
    attestedReviewerModel(['gemini-4-neon-high'], opus),
    null,
    'not in a review of today',
  )
})

test('the reviewer brief states the three blocking criteria and the default repair', () => {
  const brief = buildKernelReviewPrompt({
    stream: 'feat',
    branch: 'agents/feat',
    kernelFiles: [ORACLE],
    fixesTrailers: [],
    worktree: '/w',
  }).replace(/\s+/g, ' ')
  for (const clause of [
    'A script reproduces it',
    'a safe app reported (however unlikely the app is), or a real catch of the base that the change loses',
    'This change causes it',
    'opens no P0, no backlog row and no emergency fix',
    'delete the rule that misfires, or let it stay silent',
    'APPROVED unless you construct a concrete clean-twin FP counterexample or a `lost_real_catch` repro',
    'must confirm at the merge-base and not at HEAD',
    'A noisy TP that confirms at the merge-base but rejects at HEAD is a lost real catch',
  ])
    assert.ok(brief.includes(clause), clause)
})
