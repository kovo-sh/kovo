/**
 * `check-post-merge-review.mts --prove-absent`: what a recorded absence proof clears, and what is refused before one is
 * made. Real git repositories and a real ledger; the check is its own process. The tests' outcomes and the reviewer are
 * given as functions here; tests/check-post-merge-review-absence-proof-run.test.ts really runs them.
 */
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { test } from 'node:test'
import type { AskReviewer } from '../scripts/lib/post-merge-review-absence-proof-review.mts'
import type { RunTests, TreeRun } from '../scripts/lib/post-merge-review-absence-proof-run.mts'
import {
  findOrphanedReviews,
  foldLedger,
  type LedgerRecord,
  readLedger,
  reviewBlindness,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { releaseBlockers } from '../scripts/lib/release-readiness.mts'
import {
  CATCHES,
  CONTROL,
  FAULTY,
  GOOD,
  passing,
  scenario,
  TEST_FILE,
} from './helpers/absence-proof-rig.ts'
import { closed, fixture, p0, reasons } from './helpers/release-scope-rig.ts'

type Outcomes = Record<string, 'passed' | 'failed' | 'skipped' | 'todo' | 'cancelled'>
const run = (outcomes: Outcomes): TreeRun => ({
  tests: new Map(Object.entries(outcomes).map(([id, o]) => [id, [o]])),
  broken: [],
})
const PASS: Outcomes = { [CATCHES]: 'passed', [CONTROL]: 'passed' }
const CAUGHT: Outcomes = { [CATCHES]: 'failed', [CONTROL]: 'passed' }

/** Outcomes by the order the trees are asked in: the fault, the fix, the release. */
const scripted = (fault = CAUGHT, fix = PASS, release = PASS): RunTests => {
  const left = [fault, fix, release]
  return () => run(left.shift()!)
}
const never: RunTests = () => assert.fail('no test may run')
const ledgerOf = (f: ReturnType<typeof scenario>) => readFileSync(f.ledger, 'utf8')

test('a proof clears its finding on its release only, and the output names it', t => {
  const f = scenario(t)
  assert.deepEqual(reasons(f.check('--commit', f.release).json), [['p0', 'restored_by_revert']])
  const done = f.prove({ runTests: scripted() })
  assert.equal(done.code, 0, done.err)
  const [proof] = readLedger(f.ledger).absenceProofs
  assert.ok(proof)
  assert.deepEqual([proof.id, proof.release, proof.closing], ['p0', f.release, f.fix])
  assert.deepEqual([proof.tests, proof.control, proof.adaptation], [[CATCHES], CONTROL, null])
  assert.deepEqual(
    proof.files.map(x => x.path),
    [TEST_FILE],
  )
  assert.deepEqual([proof.review.model, proof.review.verdict], ['gemini-test', 'PASS'])

  const { code, json } = f.check('--commit', f.release)
  assert.deepEqual([code, json.ok, json.releaseScope.blocking], [0, true, []])
  assert.deepEqual(json.releaseScope.provenAbsent, [proof])
  assert.equal(json.releaseScope.closedBlockingCount, 0)
  // An older commit of the same history and the next one have no proof of their own.
  const next = f.land('release/v2', 'next', { 'notes.txt': 'v2.1\n' })
  for (const commit of [f.old, next]) {
    const other = f.check('--commit', commit)
    assert.deepEqual([other.code, other.json.releaseScope.provenAbsent], [1, []])
    assert.deepEqual(reasons(other.json), [['p0', 'restored_by_revert']])
  }
  // Another finding with the same history stays blocked on the same release.
  f.file(p0('p1', f.between, f.revert), closed('p1', f.fix))
  assert.deepEqual(reasons(f.check('--commit', f.release).json), [['p1', 'restored_by_revert']])
})

test('a new closing commit makes a proof worthless', t => {
  const f = scenario(t)
  assert.equal(f.prove({ runTests: scripted() }).code, 0)
  const again = f.commit('another fix')
  f.file(closed('p0', again))
  assert.deepEqual(reasons(f.check('--commit', f.release).json), [['p0', 'restored_by_revert']])
})

test('a finding that is open again blocks', t => {
  const f = scenario(t)
  // The one kind of finding a new filing opens again.
  const quarantine = p0('q', f.between, f.revert, { ruleId: 'QUARANTINE-EXPIRY' })
  const left = { kind: 'quarantine_left_main', mainSha: f.fix } as const
  f.file(quarantine, { kind: 'close', id: 'q', by: f.fix, verdict: left, ts: quarantine.ts })
  for (const id of ['p0', 'q']) assert.equal(f.prove({ runTests: scripted() }, { id }).code, 0)
  assert.equal(f.check('--commit', f.release).code, 0)
  f.file(quarantine)
  const { code, json } = f.check('--commit', f.release)
  assert.deepEqual([code, reasons(json)], [1, [['q', 'restored_by_revert']]])
})

test('every case git decides is refused before any test runs', t => {
  const f = scenario(t)
  const { between, revert, fix } = f
  const gone = 'e'.repeat(40)
  const undone = f.land('main', `undo\n\nRevert-of: ${fix}`, { 'lib.mjs': FAULTY })
  f.file(p0('open', between, revert))
  f.file(p0('minor', between, revert, { severity: 'P1' }), closed('minor', fix))
  f.file(p0('lost', gone, revert), closed('lost', fix))
  f.file(p0('range', f.feature, revert), closed('range', fix))
  f.file(p0('nofix', between, revert), closed('nofix', gone))
  const refused = [
    ['p0', revert, /blocks as fix_not_in_release/],
    ['range', between, /blocks as fix_not_in_release/], // `partly_in_release`, as a closed finding reports it
    ['p0', undone, /blocks as fix_reverted/],
    ['lost', f.release, /blocks as unknown_ancestry/],
    ['p0', fix, /does not block/],
    ['p0', between, /does not block/],
    ['minor', f.release, /does not block/],
    ['open', f.release, /is open/],
    ['nofix', f.release, /is not in/],
    ['nobody', f.release, /unknown finding/],
  ] as const
  const before = ledgerOf(f)
  for (const [id, commit, why] of refused) {
    const r = f.prove({ runTests: never }, { id, commit })
    assert.equal(r.code, 1, id)
    assert.match(r.err, why)
  }
  writeFileSync(f.ledger, `${before}{"torn\n`)
  assert.match(f.prove({ runTests: never }).err, /unparsable ledger line/)
})

test('a proof does not touch a verdict of another reason', t => {
  const f = scenario(t)
  assert.equal(f.prove({ runTests: scripted() }).code, 0)
  const line = JSON.parse(ledgerOf(f).trim().split('\n').at(-1)!)
  // The same proof for a release that holds the faulty commit itself.
  f.file({ ...line, release: f.revert })
  assert.deepEqual(reasons(f.check('--commit', f.revert).json), [['p0', 'fix_not_in_release']])
})

test('on every tree the tests must do what the proof says', t => {
  const f = scenario(t)
  const without = (id: string): Outcomes =>
    Object.fromEntries(Object.entries(PASS).filter(([k]) => k !== id))
  const cases: ReadonlyArray<readonly [RunTests, RegExp]> = [
    [scripted(PASS), /no test of .* fails without the fix/],
    [scripted(without(CATCHES)), /no test of/],
    [scripted({ ...PASS, [CATCHES]: 'cancelled' }), /no test of/],
    [scripted(CAUGHT, { ...PASS, [CATCHES]: 'skipped' }), /no test of/],
    ...(['failed', 'skipped', 'todo', 'cancelled'] as const).map(
      o =>
        [scripted(CAUGHT, PASS, { ...PASS, [CATCHES]: o }), new RegExp(`objects is ${o}`)] as const,
    ),
    [scripted(CAUGHT, PASS, without(CATCHES)), /objects is missing/],
    [scripted({ [CATCHES]: 'failed' }), /control did not pass on the fault: .*missing/],
    [scripted({ [CATCHES]: 'failed', [CONTROL]: 'failed' }), /control did not pass on the fault/],
    [scripted(CAUGHT, { ...PASS, [CONTROL]: 'failed' }), /control did not pass on the fix/],
    [scripted(CAUGHT, without(CONTROL)), /did not run on the fix/],
    [
      scripted(CAUGHT, PASS, { ...PASS, [CONTROL]: 'skipped' }),
      /control did not pass on the release/,
    ],
    [scripted(CAUGHT, PASS, without(CONTROL)), /control did not pass on the release: .*missing/],
  ]
  const before = ledgerOf(f)
  const unasked: AskReviewer = () => assert.fail('no review without the runs')
  for (const [runTests, why] of cases) {
    const r = f.prove({ runTests, askReviewer: unasked })
    assert.equal(r.code, 1, String(why))
    assert.match(r.err, why)
  }
  // A test that ran twice on the fix and once on the release is not the same test there.
  const twice = [
    run(CAUGHT),
    {
      tests: new Map([
        [CATCHES, ['passed', 'passed']],
        [CONTROL, ['passed']],
      ]),
      broken: [],
    },
    run(PASS),
  ] as TreeRun[]
  assert.equal(f.prove({ runTests: () => twice.shift()!, askReviewer: unasked }).code, 1)
  const other = `${TEST_FILE} > nothing`
  assert.match(f.prove({ runTests: scripted() }, { control: other }).err, /did not run on the fix/)
  assert.match(f.prove({ runTests: scripted() }, { control: CATCHES }).err, /control did not pass/)
  assert.equal(ledgerOf(f), before)
})

test('only one clear PASS of this very review counts', t => {
  const f = scenario(t)
  const line = (id: string, over: object = {}) =>
    `ABSENCE_REVIEW ${id} ${JSON.stringify({ verdict: 'PASS', testsCoverFinding: true, releaseMayHoldFault: false, ...over })}`
  const says =
    (text: (id: string) => string): AskReviewer =>
    ({ reviewId }) => ({ kind: 'answered', model: 'gemini-test', text: text(reviewId) })
  const cases: ReadonlyArray<readonly [AskReviewer, RegExp]> = [
    [says(id => line(id, { verdict: 'FAIL' })), /did not pass/],
    [says(id => line(id, { testsCoverFinding: false })), /did not pass/],
    [says(id => line(id, { releaseMayHoldFault: true })), /did not pass/],
    [says(id => line(id, { releaseMayHoldFault: 'unlikely' })), /did not pass/],
    [says(() => 'It looks fine to me. PASS'), /no answer line/],
    [says(() => ''), /no answer line/],
    [says(id => `ABSENCE_REVIEW ${id} PASS`), /unreadable/],
    [says(id => `ABSENCE_REVIEW ${id} null`), /did not pass/],
    [says(id => `${line(id)}\n${line(id, { verdict: 'FAIL' })}`), /more than one/],
    [says(() => line('absence-review-000000000000')), /not of this review/],
    [() => ({ kind: 'no_answer', why: 'no node' }), /no review: no node/],
  ]
  const before = ledgerOf(f)
  for (const [askReviewer, why] of cases) {
    const r = f.prove({ runTests: scripted(), askReviewer })
    assert.equal(r.code, 1, String(why))
    assert.match(r.err, why)
  }
  assert.equal(ledgerOf(f), before)
  assert.equal(f.prove({ runTests: scripted(), askReviewer: says(line) }).code, 0)
})

test('the reviewer gets the finding, the fix, the release and every result', t => {
  const f = scenario(t)
  let asked: Parameters<AskReviewer>[0] | null = null
  const askReviewer: AskReviewer = q => passing((asked = q))
  assert.equal(f.prove({ runTests: scripted(), askReviewer }).code, 0)
  const { prompt } = asked!
  for (const text of [
    ...['lib.mjs forgets org', '-export const same = (a, b) => a.id === b.id\n', GOOD],
    ...['lib.mjs in the release', f.fix, f.release],
    ...['absence-review/release/', 'absence-review/fault/', 'absence-review/fix/'],
    `[proves] ${CATCHES}: fault failed, fix passed, release passed`,
    `[control] ${CONTROL}: fault passed, fix passed, release passed`,
  ])
    assert.ok(prompt.includes(text), text)
})

test('--dry-run prints the record and writes nothing', t => {
  const f = scenario(t)
  const before = ledgerOf(f)
  const r = f.prove({ runTests: scripted() }, { dryRun: true })
  assert.equal(r.code, 0, r.err)
  assert.equal(JSON.parse(r.out).kind, 'absence_proof')
  assert.equal(ledgerOf(f), before)
  assert.equal(f.check('--commit', f.release).code, 1)
})

test('a P0 that only a revert may have brought back can have an exception until it is proven absent', t => {
  const f = scenario(t)
  const except = (...more: string[]) =>
    f.check(
      ...['--except', 'p0', '--commit', f.release, '--decision', 'DEC-7', '--by', 'the owner'],
      ...['--reason', 'The fault needs a setup nobody ships.', ...more],
    )
  assert.equal(except('--dry-run').code, 0)
  assert.equal(f.prove({ runTests: scripted() }).code, 0)
  const before = ledgerOf(f)
  const r = except()
  assert.equal(r.code, 1)
  assert.match(r.stderr, /is proven absent/)
  assert.equal(ledgerOf(f), before)
})

test('a malformed record blocks', t => {
  const f = scenario(t)
  const before = ledgerOf(f)
  const dry = f.prove({ runTests: scripted() }, { dryRun: true })
  const good = JSON.parse(dry.out)
  const { control: _control, ...missing } = good
  const odd = [
    missing,
    { ...good, by: 'hand' },
    { ...good, tests: [] },
    { ...good, tests: [CONTROL] },
    { ...good, files: [{ path: TEST_FILE, sha256: 'x' }] },
    { ...good, release: f.release.slice(0, 12) },
    { ...good, adaptation: '' },
    { ...good, review: { ...good.review, verdict: 'pass' } },
    { ...good, review: { ...good.review, model: '' } },
    { ...good, ts: 'today' },
  ]
  for (const record of odd) {
    writeFileSync(f.ledger, `${before}${JSON.stringify(record)}\n`)
    assert.deepEqual(readLedger(f.ledger).absenceProofs, [], JSON.stringify(record))
    assert.equal(readLedger(f.ledger).malformed, 1)
  }
  const { code, json } = f.check('--commit', f.release)
  assert.deepEqual([code, json.malformed, reasons(json)], [1, 1, [['p0', 'restored_by_revert']]])
  // A good proof beside a malformed line does not pass the release either.
  writeFileSync(f.ledger, `${before}${JSON.stringify(good)}\n${JSON.stringify(missing)}\n`)
  assert.equal(f.check('--commit', f.release).code, 1)
  writeFileSync(f.ledger, `${before}${JSON.stringify(good)}\n`)
  assert.equal(f.check('--commit', f.release).code, 0)
})

test('code from before this record, which gets it among the others, reads the same ledger', t => {
  const f = fixture(t)
  const [m0, m1, m2] = f.m
  const s = scenario(t)
  const proof = JSON.parse(s.prove({ runTests: scripted() }, { dryRun: true }).out) as LedgerRecord
  const records: LedgerRecord[] = [p0('p0', m0, m1), closed('p0', m2)]
  const later = [...records, proof]
  assert.deepEqual(foldLedger(later), foldLedger(records))
  assert.deepEqual(reviewBlindness(later), reviewBlindness(records))
  assert.deepEqual(
    findOrphanedReviews(later, Date.now(), () => null),
    [],
  )
  const ledger = { openP0: [], backlogP0: [], reviewErrors: [], pending: [], malformed: 0 }
  // The proof's release is no reviewed head.
  const blockers = releaseBlockers({ main: s.release, ledger, records: later })
  assert.deepEqual(blockers, [{ kind: 'unreviewed_head', sha: s.release }])
})
