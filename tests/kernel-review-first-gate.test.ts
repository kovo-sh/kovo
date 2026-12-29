/**
 * Kernel changes are reviewed before they land (KERNEL-REVIEW-FIRST a): only a finding whose script this host saw answer
 * differently with and without the change stops a branch, nothing is stamped for a later review, and a passed review goes
 * stale when main changes behaviour in a kernel file the branch imports. Real chain, checker, repro gate and enqueue CLI
 * (tests/helpers/kernel-review-first-repo.ts); only the reviewer session is answered here.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AgyNodeRecord } from '../scripts/lib/agy-node-registry.mts'
import {
  KERNEL_REVIEWER_SETTING,
  neonSessionFallback,
  settingReviewer,
  spilloverNodeFallback,
} from '../scripts/lib/kernel-review-spillover-fallback.mts'
import {
  buildKernelReviewPrompt,
  selectKernelReviewer,
} from '../scripts/lib/kovo-dispatch-kernel-review-brief.mts'
import {
  kernelRepo,
  ORACLE,
  oracle,
  OTHER,
  repro,
  SHARED,
  verdictLine,
} from './helpers/kernel-review-first-repo.ts'

/** No author revision: the first rejection is the outcome. */
const NO_REPAIR = { allowKernel: false }
/** An ordinary app's own page; the planted rule reads two equal texts as a hit. */
const OWN_PAGE = { status: 200, owner: 'me', text: 'same' }
const FOREIGN_PAGE = { status: 200, owner: 'you', text: 'x' }
const PLANTED_FP = oracle(`  if (t.text === 'same') return true\n`)
const HARMLESS = oracle(`  if (t.status === 204) return false\n`)
const OVER_VETO = oracle(`  if (t.text === 'x') return false\n`)
const finding = (classification: string, t: object, file = ORACLE) => ({
  file,
  line: 4,
  summary: 'an own page confirms',
  classification,
  reproScript: repro(t as typeof OWN_PAGE),
})

test('a planted FP its script reproduces stops the branch: rejected, unreviewed, refused at enqueue', t => {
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

  const q = s.enqueue()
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

test('the clean twin: claims the host cannot reproduce are notes; it passes and enqueues with nothing pending', t => {
  const s = kernelRepo(t)
  s.write(ORACLE, HARMLESS)
  s.commit('feat: a 204 never confirms')
  const { r, log, prompts } = s.review([
    () =>
      verdictLine('reject', [
        finding('blocking_fp_regression', OWN_PAGE), // refuted at HEAD
        finding('blocking_fp_regression', FOREIGN_PAGE), // the base confirms it too
        finding('lost_real_catch', FOREIGN_PAGE), // still caught
        finding('contrived_app_fp', FOREIGN_PAGE),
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

  const q = s.enqueue()
  assert.equal(q.status, 0, q.stderr)
  assert.equal(q.ticket?.sha, s.tip())
  assert.doesNotMatch(s.trailers(), /Post-review:/)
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

test('a stamped `Post-review: pending` is no review: the chain and the enqueue both refuse it', t => {
  const s = kernelRepo(t)
  s.write(ORACLE, HARMLESS)
  s.commit('feat\n\nPost-review: pending r305-feat-0123456789ab')
  const { r } = s.review([() => 'done, no verdict line'])
  assert.equal(r.ok, false)
  assert.match(r.reason ?? '', /"Post-review: pending" trailer is no review/)
  const q = s.enqueue()
  assert.equal(q.status, 1, q.stderr)
  assert.match(q.stderr, /"Post-review: pending" trailer is no review/)
})

test('a non-kernel branch enqueues its own head, with no review and no checker', t => {
  const s = kernelRepo(t)
  s.write('src/server/plain.ts', 'export const a = 1\n')
  const head = s.commit('feat: no kernel file')
  const { r, log } = s.review([])
  assert.equal(r.ok, true)
  assert.match(log, /KERNEL_REVIEW_SKIP .*no confirmation-kernel files touched/)
  const q = s.enqueue()
  assert.equal(q.status, 0, q.stderr)
  assert.equal(q.ticket?.sha, head)
  assert.doesNotMatch(q.stderr, /KERNEL_REVIEW_ENQUEUE/)
})

test('format-only and emit-equivalent kernel edits skip the review and still enqueue', t => {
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
    const q = s.enqueue()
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

const agy = (node: string, geminiRemainingPct: number): AgyNodeRecord => ({
  node,
  online: true,
  agyVersion: '1',
  signedIn: true,
  account: `${node}-account`,
  accountMasked: null,
  geminiRemainingPct,
  updatedAt: '2026-01-01T00:00:00Z',
})

test('one reviewer setting: Opus today; Neon High when switched, with Opus only when Neon is unavailable', () => {
  assert.equal(KERNEL_REVIEWER_SETTING, 'opus')
  const unread = () => assert.fail('the Opus setting never reads the AgY registry')
  assert.equal(selectKernelReviewer(undefined, unread).model, 'claude-opus-5-6')

  assert.equal(settingReviewer('neon', () => []).model, 'claude-opus-5-6')
  const nodes = [agy('w1', 80)]
  const neon = selectKernelReviewer(undefined, () => nodes, 'neon')
  assert.deepEqual([neon.kind, neon.model, neon.node], ['neon', 'gemini-4-neon-high', 'w1'])
  assert.equal(selectKernelReviewer('opus', () => nodes, 'neon').kind, 'opus')

  const deps = { nodes: () => nodes, localRefusal: () => 'saturated' }
  const opus = 'claude-opus-5-6'
  const pinLost = { status: 1, stderr: 'POST_JOB_NODE_PIN_UNAVAILABLE node=w1 reason=pick: full' }
  assert.equal(spilloverNodeFallback('s', neon, pinLost, opus, deps)?.reviewer.model, opus)
  assert.equal(neonSessionFallback('s', neon, { status: 1 }, opus)?.reviewer.model, opus)
  // A Neon session that finished is the one review: Opus never runs beside it.
  assert.equal(neonSessionFallback('s', neon, { status: 0 }, opus), null)
  assert.equal(spilloverNodeFallback('s', neon, { status: 0 }, opus, deps), null)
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
    'The app in the script behaves as ordinary apps do, or the change loses a real catch the base has',
    'This change causes it',
    'opens no P0, no backlog row and no emergency fix',
    'delete the rule that misfires, or let it stay silent',
  ])
    assert.ok(brief.includes(clause), clause)
})
