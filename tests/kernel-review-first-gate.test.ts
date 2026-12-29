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

test('a TP case the reviewer adds: the host commits the refreshed baseline alone, before its review commit', t => {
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
  const q = s.enqueue()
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
