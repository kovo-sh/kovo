/**
 * `check-post-merge-review.mts --except`: the owner's recorded decision to ship one release commit with one known P0.
 * Real git repositories, a real ledger, and the check as its own process.
 */
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { ABSENT, closed, fixture, p0, reasons, TS } from './helpers/release-scope-rig.ts'

const [TAG, BY, REASON] = ['DEC-7', 'the owner', 'The fault needs a setup nobody ships.']

/** `release/v1` holds the open P0 `p0`. */
function setUp(t: TestContext) {
  const f = fixture(t)
  f.file(p0('p0', f.m[0], f.m[1]))
  const args = (over: Record<string, string> = {}) =>
    Object.entries({
      ...{ '--except': 'p0', '--commit': f.release, '--decision': TAG },
      ...{ '--by': BY, '--reason': REASON, ...over },
    }).flat()
  return {
    ...f,
    args,
    except: (over: Record<string, string> = {}, ...more: string[]) =>
      f.check(...args(over), ...more),
    text: () => readFileSync(f.ledger, 'utf8'),
    rows: (kind: string) =>
      readFileSync(f.ledger, 'utf8')
        .split('\n')
        .flatMap(line => (line === '' ? [] : [JSON.parse(line)]))
        .filter(r => r.kind === kind),
  }
}
const exceptedLine = (release: string) =>
  `EXCEPTED p0 in release commit ${release} by decision ${TAG} of ${BY}: ${REASON}`
const elsewhereLine = (release: string, here: string) =>
  `EXCEPTION p0 has an exception for release commit ${release} only, by decision ${TAG} of ${BY}: ${here}`

test('an exception lets exactly its release commit pass, and the output names it', t => {
  const f = setUp(t)
  assert.equal(f.check('--commit', f.release).code, 1)
  const done = f.checkText(...f.args())
  assert.deepEqual(done, { code: 0, lines: [exceptedLine(f.release)] })
  const [record, ...others] = f.rows('release_exception')
  assert.ok(record)
  assert.deepEqual(others, [])
  const { ts, ...fields } = record
  assert.ok(Number.isFinite(Date.parse(ts)))
  assert.deepEqual(fields, {
    ...{ kind: 'release_exception', id: 'p0', release: f.release },
    ...{ decision: TAG, by: BY, reason: REASON },
  })

  const { code, json } = f.check('--commit', f.release)
  assert.deepEqual([code, json.ok, json.openP0Count, reasons(json)], [0, true, 0, []])
  assert.deepEqual(json.releaseScope.excepted, [record])
  assert.deepEqual([json.releaseScope.provenAbsent, json.exceptionsElsewhere], [[], []])
  assert.equal(f.check('--commit', f.release, '--snapshot-pending-wait').code, 0)
  const text = f.checkText('--commit', f.release)
  assert.equal(text.code, 0)
  assert.equal(text.lines.filter(l => l === exceptedLine(f.release)).length, 1)
  assert.match(text.lines.at(-1)!, /, 1 P0 excepted by a decision$/)
  assert.deepEqual(f.rows('close'), [], 'it stays open')
})

test('the finding blocks every other commit and every run without one, and each run names the exception', t => {
  const f = setUp(t)
  assert.equal(f.except().code, 0)
  const child = f.write('release/v1', 'next.txt', 'next\n', 'next')
  const line = elsewhereLine(f.release, 'it still counts here')
  const [record] = f.rows('release_exception')
  const runs = [f.m[2], child, f.m[4]].map(commit => ['--commit', commit])
  for (const args of [...runs, [], ['--snapshot-pending-wait'], ['--list-open']]) {
    const code = args[0] === '--list-open' ? 0 : 1
    const { json, ...run } = f.check(...args)
    assert.deepEqual([run.code, json.ok, json.openP0Count], [code, false, 1], args.join(' '))
    assert.deepEqual(json.exceptionsElsewhere, [{ ...record, countsHere: true }])
    assert.deepEqual(json.releaseScope?.excepted ?? [], [])
    const text = f.checkText(...args)
    assert.equal(text.code, code)
    assert.equal(text.lines.filter(l => l === line).length, 1, args.join(' '))
    assert.ok(!text.lines.some(l => l.startsWith('EXCEPTED ')))
  }
  // A commit without the code: git leaves the finding out there, with or without an exception.
  const before = f.checkText('--commit', f.m[0])
  assert.equal(before.code, 0)
  assert.ok(before.lines.includes(elsewhereLine(f.release, 'it does not block here')))
})

test('everything else still blocks the excepted commit', t => {
  const f = setUp(t)
  assert.equal(f.except().code, 0)
  f.file(p0('p1', f.m[0], f.m[1]))
  const { code, json } = f.check('--commit', f.release)
  assert.deepEqual([code, json.openP0Count, reasons(json)], [1, 1, [['p1', 'in_release']]])
  assert.equal(f.except({ '--except': 'p1' }).code, 0, 'one record each')
  assert.equal(f.check('--commit', f.release).json.releaseScope.excepted.length, 2)
  const range = { reviewId: 'rv-x', base: f.m[0], head: f.m[1], landed: ['agents/a'], ts: TS }
  f.file({ kind: 'review_started', ...range, backstopSec: 1 })
  assert.equal(f.check('--commit', f.release).code, 1, 'a pending review')
})

test('a finding closed later: the exception holds for its commit and changes no other', t => {
  const f = setUp(t)
  const fix = f.commit('fix of p0')
  const child = f.write('release/v1', 'next.txt', 'next\n', 'next')
  f.file(closed('p0', fix))
  const commits = [f.m[2], child, fix]
  const judge = () =>
    [...commits.map(c => ['--commit', c]), []].map(args => {
      const { code, json } = f.check(...args)
      return [code, json.releaseScope?.blocking ?? null]
    })
  const without = judge()
  assert.equal(f.check('--commit', f.release).code, 1)
  // The same ledger, had the decision come before the close.
  writeFileSync(f.ledger, `${f.text().split('\n')[0]}\n`)
  assert.equal(f.except().code, 0)
  f.file(closed('p0', fix))
  assert.deepEqual(judge(), without)
  const { code, json } = f.check('--commit', f.release)
  assert.deepEqual([code, json.releaseScope.excepted.length], [0, 1])
  assert.equal(json.releaseScope.closedBlockingCount, 0)
  assert.equal(f.check('--commit', child).json.exceptionsElsewhere[0].countsHere, true)
  assert.equal(f.check().json.exceptionsElsewhere[0].countsHere, false, 'nothing is open')
})

test('a finding main closed after the release branched can have an exception, for that commit alone', t => {
  const f = setUp(t)
  const fix = f.commit('fix of p0')
  const child = f.write('release/v1', 'next.txt', 'next\n', 'next')
  f.file(closed('p0', fix))
  const blocked = (commit: string) => {
    const { code, json } = f.check('--commit', commit)
    return [code, reasons(json)]
  }
  const lacksFix = [1, [['p0', 'fix_not_in_release']]]
  assert.deepEqual([blocked(f.release), blocked(child)], [lacksFix, lacksFix], 'never silent')
  assert.match(f.except({ '--commit': fix }).stderr, /does not block/, 'this commit holds the fix')
  const done = f.checkText(...f.args())
  assert.deepEqual(done, { code: 0, lines: [exceptedLine(f.release)] })
  const { code, json } = f.check('--commit', f.release)
  assert.deepEqual([code, json.releaseScope.excepted.length], [0, 1])
  assert.deepEqual(blocked(child), lacksFix, 'the next commit needs a decision of its own')
  assert.equal(f.rows('close').length, 1, 'it stays closed by the fix of main')
})

test('--dry-run prints the record and writes nothing', t => {
  const f = setUp(t)
  const before = f.text()
  const { code, lines } = f.checkText(...f.args(), '--dry-run')
  assert.equal(code, 0)
  assert.deepEqual([lines.length, JSON.parse(lines[0]!).kind], [1, 'release_exception'])
  const json = f.except({}, '--dry-run').json
  assert.deepEqual([json.ok, json.dryRun, json.exception.release], [true, true, f.release])
  assert.equal(f.text(), before)
})

test('what cannot be excepted is refused and nothing is written', t => {
  const f = setUp(t)
  f.file(p0('done', f.m[0], f.m[1]), closed('done', f.m[2])) // the release holds this fix
  f.file(p0('minor', f.m[0], f.m[1], { severity: 'P1' }), p0('late', f.m[3], f.m[4]))
  f.file(p0('waived', f.m[0], f.m[1], { status: 'overridden' }))
  f.git('tag', '-a', 'v1', '-m', 'v1', f.release)
  const row = { id: 'row-1', source: 's', track: 'kernel', priority: 'p0', urgency: 'interrupt' }
  const rest = { files: ['a.ts'], summary: 's', status: 'open', createdAt: TS, updatedAt: TS }
  const backlog = join(f.dir, 'state', 'coord-backlog.jsonl')
  writeFileSync(backlog, `${JSON.stringify({ ...row, ...rest })}\n`)
  const before = f.text()
  const refused: Array<[Record<string, string>, number, RegExp]> = [
    [{ '--except': 'nobody' }, 1, /unknown finding id nobody/],
    [{ '--except': '*' }, 1, /unknown finding id/],
    [{ '--except': 'p0,late' }, 1, /unknown finding id/],
    [{ '--except': 'row-1' }, 1, /only the backlog names.*--file row-1 --findings/],
    [{ '--except': 'done' }, 1, /does not block/],
    [{ '--except': 'minor' }, 1, /is a P1/],
    [{ '--except': 'late' }, 1, /does not block/],
    [{ '--except': 'waived' }, 1, /is overridden/],
    [{ '--commit': f.release.slice(0, 12) }, 1, /full sha/],
    [{ '--commit': 'release/v1' }, 1, /full sha/],
    [{ '--commit': 'v1' }, 1, /full sha/],
    [{ '--commit': f.git('rev-parse', 'v1') }, 1, /full sha/], // the tag object, not the commit
    [{ '--commit': ABSENT }, 1, /does not resolve/],
    [{ '--reason': 'one line\nEXCEPTED another' }, 1, /one line/],
    ...['--commit', '--decision', '--by', '--reason'].flatMap(
      (flag): Array<[Record<string, string>, number, RegExp]> => [
        [{ [flag]: '' }, 2, /requires/],
        [{ [flag]: ' ' }, 2, /requires/],
      ],
    ),
    [{ '--except': ' ' }, 2, /requires/],
  ]
  for (const [over, code, why] of refused) {
    const r = f.except(over)
    assert.equal(r.code, code, JSON.stringify(over))
    assert.match(r.stderr, why)
    if (code === 1) assert.equal(r.json.ok, false)
    assert.equal(f.text(), before)
  }
  for (const flag of ['--commit', '--decision', '--by', '--reason']) {
    const args = f.args()
    args.splice(args.indexOf(flag), 2)
    assert.equal(f.check(...args).code, 2, `without ${flag}`)
  }
  assert.equal(f.check('--decision', TAG).code, 2, 'no other mode takes a decision')
  assert.match(
    f.check('--commit', ' ').stderr,
    /does not resolve/,
    'never a check without a commit',
  )
  assert.equal(f.text(), before)

  assert.equal(f.except().code, 0)
  const once = f.text()
  const again = f.except({ '--decision': 'DEC-8' })
  assert.equal(again.code, 1)
  assert.match(again.stderr, /already has an exception for .* DEC-7/)
  assert.equal(f.text(), once)
  const torn = `${before}{"torn\n`
  writeFileSync(f.ledger, torn)
  const r = f.except()
  assert.equal(r.code, 1)
  assert.match(r.stderr, /1 unparsable ledger line/)
  assert.equal(f.text(), torn)
})

test('a damaged record is an unparsable line and blocks', t => {
  const f = setUp(t)
  const before = f.text()
  const good = f.except({}, '--dry-run').json.exception
  const missing = Object.keys(good)
    .filter(k => k !== 'kind')
    .map(k => Object.fromEntries(Object.entries(good).filter(([key]) => key !== k)))
  const odd = [
    ...missing,
    { ...good, until: 'v2' },
    { ...good, release: f.release.slice(0, 12) },
    { ...good, release: [f.release] },
    { ...good, id: ['p0'] },
    { ...good, decision: '' },
    { ...good, by: ' ' },
    { ...good, reason: 'two\nlines' },
    { ...good, ts: 'today' },
  ]
  for (const record of odd) {
    writeFileSync(f.ledger, `${before}${JSON.stringify(record)}\n`)
    const { json } = f.check()
    assert.deepEqual([json.malformed, json.exceptionsElsewhere], [1, []], JSON.stringify(record))
  }
  const { code, json } = f.check('--commit', f.release)
  assert.deepEqual([code, json.malformed, reasons(json)], [1, 1, [['p0', 'in_release']]])
  // A good record beside a damaged one does not pass the release either.
  writeFileSync(f.ledger, `${before}${[good, odd[0]].map(r => JSON.stringify(r)).join('\n')}\n`)
  assert.equal(f.check('--commit', f.release).code, 1)
  writeFileSync(f.ledger, `${before}${JSON.stringify(good)}\n`)
  assert.equal(f.check('--commit', f.release).code, 0)
})

test('the automatic repair still takes an excepted finding', t => {
  const f = setUp(t)
  writeFileSync(f.ledger, '')
  mkdirSync(join(f.repo, 'scripts'))
  const fake = "console.log('[kovo-dispatch] start fake')\n"
  writeFileSync(join(f.repo, 'scripts/kernel-manifest.json'), JSON.stringify({ files: [] }))
  f.write('main', 'scripts/kovo-dispatch.mjs', fake, 'a dispatcher that only says it started')
  const id = 'pmr-0123456789ab' // the repair takes no other form
  f.file(p0(id, f.m[0], f.m[1]))
  assert.equal(f.except({ '--except': id }).code, 0)
  const { code, json, stderr } = f.check('--dispatch-open')
  assert.equal(code, 0, stderr + JSON.stringify(json))
  assert.deepEqual(
    json.outcomes.map((o: { id: string; status: string }) => [o.id, o.status]),
    [[id, 'dispatched']],
  )
  assert.deepEqual(
    ['p0_claimed', 'p0_dispatched', 'close'].map(kind => f.rows(kind).map(r => r.id)),
    [[id], [id], []],
  )
})
