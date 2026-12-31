/**
 * `check-post-merge-review.mts`: a P0 that only the coordinator's backlog names blocks a release, and `--file` turns it into
 * findings the release check places by their commits. Real CLI, real git history, real ledger and backlog.
 */
import assert from 'node:assert/strict'
import { readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { fpIncidentInput } from '../scripts/lib/c103-recall-fuzzer-triage.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { evaluateReleaseReadiness, releaseBlockers } from '../scripts/lib/release-readiness.mts'
import { ABSENT, closed, fixture, p0, reasons, TS } from './helpers/release-scope-rig.ts'

const row = (id: string, over: Partial<BacklogItem> = {}): BacklogItem => ({
  ...{ id, source: 'release-manager', track: 'kernel', priority: 'p0', urgency: 'interrupt' },
  ...{ files: ['a.ts'], summary: `defect ${id}`, status: 'claimed', createdAt: TS, updatedAt: TS },
  ...over,
})

/** `old` is in the release and on main; `late` is on main alone. The ledger has one closed finding. */
function setUp(t: TestContext) {
  const f = fixture(t)
  const old = f.write('release/v1', 'a.ts', 'old defect\n', 'old')
  f.git('merge', '-q', '--no-ff', '-m', 'join', 'release/v1')
  const before = f.git('rev-parse', 'main')
  const late = f.write('main', 'b.ts', 'late defect\n', 'late')
  f.file(p0('pmr-0123456789ab', f.m[0], f.m[1]), closed('pmr-0123456789ab', f.m[1]))
  const backlog = (...rows: BacklogItem[]) =>
    writeFileSync(
      join(f.dir, 'state', 'coord-backlog.jsonl'),
      rows.map(r => `${JSON.stringify(r)}\n`).join(''),
    )
  const both = [
    { base: before, head: late, file: 'b.ts', line: 1, ruleId: 'R6', proof: 'late form' },
    { base: f.m[0], head: old, file: 'a.ts', line: 1, ruleId: 'R6', proof: 'old form', edge: 'x' },
  ]
  const file = (id: string, findings: unknown, ...more: string[]) => {
    const json = join(f.dir, 'findings.json')
    writeFileSync(json, JSON.stringify(findings))
    return f.check('--file', id, '--findings', json, ...more)
  }
  return { ...f, old, late, backlog, both, file }
}
type Blocking = { backlogP0: Array<{ id: string; reason: string }> }
const waiting = (json: Blocking) => json.backlogP0.map(p => p.id)

test('an unfinished P0 that only the backlog names blocks main and every release', t => {
  const f = setUp(t)
  for (const status of ['open', 'claimed'] as const) {
    f.backlog(row('kernel-1', { status }))
    for (const args of [[], ['--commit', f.old], ['--commit', f.late, '--snapshot-pending-wait']]) {
      const { code, json } = f.check(...args)
      assert.deepEqual([code, json.ok, waiting(json)], [1, false, ['kernel-1']], args.join(' '))
    }
  }
})

test('lower priorities, missed findings and follow-ups of ledger findings block nothing, false positives do', t => {
  const f = setUp(t)
  f.backlog(
    row('p1', { priority: 'p1' }),
    row('missed', { track: 'recall', defect: 'missed_finding' }),
    ...['post-merge-reviews:rv-1', 'post-merge-p0-chain:pmr-0:a.ts'].map((ref, i) =>
      row(`follow-${i}`, { ref }),
    ),
    row('again', { ref: 'post-merge-p0-repeat-patch:a.ts' }),
  )
  const { code, json } = f.check()
  assert.deepEqual(
    [code, json.backlogMissedFindings],
    [0, [{ id: 'missed', summary: 'defect missed' }]],
    'what it leaves out is named',
  )
  assert.equal(f.check('--commit', f.old).code, 0)
  f.backlog(
    row('by-hand', { track: 'recall', defect: 'wrong_confirmation' }),
    row('twin', fpIncidentInput(f.late, [{ seed: 's', mutation: 'm' }])),
    row('says-closed', { summary: 'the fault of pmr-0123456789ab is back' }),
  )
  assert.deepEqual(waiting(f.check().json), ['by-hand', 'twin', 'says-closed'])
})

test('only what a recall row says decides: a wrong confirmation blocks, one that says nothing blocks, a missed finding is named', t => {
  const f = setUp(t)
  const recall = { track: 'recall', status: 'open' } as const
  f.backlog(
    row('wrong', { ...recall, defect: 'wrong_confirmation' }),
    row('unsaid', recall),
    row('missed', { ...recall, defect: 'missed_finding', summary: 'one bug\nlost. More text' }),
    row('elsewhere', { defect: 'missed_finding' }),
  )
  const { code, json } = f.check()
  assert.deepEqual(
    [code, (json as Blocking).backlogP0.map(p => [p.id, p.reason])],
    [
      1,
      [
        ['wrong', 'unfinished'],
        ['unsaid', 'defect_not_said'],
        ['elsewhere', 'unfinished'],
      ],
    ],
  )
  const { blockers } = evaluateReleaseReadiness(f.repo, join(f.dir, 'state'))
  assert.deepEqual(
    blockers.flatMap(b => (b.kind === 'backlog_p0' ? [b.id] : [])),
    ['wrong', 'unsaid', 'elsewhere'],
    'the readiness record agrees',
  )
  const { code: textCode, lines } = f.checkText()
  assert.equal(textCode, 1)
  const line = (id: string) => lines.filter(l => l.split(' ')[1] === id)
  const command =
    'node scripts/coord-backlog.mts defect unsaid --is missed_finding|wrong_confirmation'
  assert.match(line('unsaid').join('\n'), /^BLOCKING unsaid only_in_backlog \(defect_not_said\)/)
  assert.ok(line('unsaid')[0]?.includes(command), lines.join('\n'))
  assert.ok(!line('wrong')[0]?.includes('coord-backlog.mts defect'))
  assert.deepEqual(line('missed'), ['LEFT_OUT missed missed finding: one bug lost'])

  f.backlog(row('missed', { ...recall, defect: 'missed_finding' }))
  const alone = f.checkText()
  assert.equal(alone.code, 0, 'the rows left out do not change the exit code')
  assert.ok(alone.lines.includes('LEFT_OUT missed missed finding: defect missed'))
})

test('a done recall row counts like any other until it says missed_finding, and its line names the command', t => {
  const f = setUp(t)
  const done = { track: 'recall', status: 'done' } as const
  f.backlog(
    row('no-fix', done),
    row('fixed', { ...done, landedSha: f.late }),
    row('missed', { ...done, defect: 'missed_finding' }),
  )
  assert.deepEqual(waiting(f.check().json), ['no-fix'])
  const { lines } = f.checkText('--commit', f.old)
  for (const [id, reason] of [
    ['no-fix', 'no_fix_named'],
    ['fixed', 'fix_not_in_release'],
  ]) {
    const line = lines.find(l => l.startsWith(`BLOCKING ${id} only_in_backlog (${reason})`))
    assert.ok(line?.includes(`coord-backlog.mts defect ${id} --is`), lines.join('\n'))
  }
  assert.ok(!lines.some(l => l.includes(' missed only_in_backlog')))
})

test('--file takes a recall row that is or may be a wrong confirmation, and refuses a missed finding', t => {
  const f = setUp(t)
  const recall = { track: 'recall' } as const
  f.backlog(
    row('wrong', { ...recall, defect: 'wrong_confirmation' }),
    row('unsaid', recall),
    row('missed', { ...recall, defect: 'missed_finding' }),
    row('missed-done', { ...recall, defect: 'missed_finding', status: 'done' }),
  )
  for (const id of ['wrong', 'unsaid']) {
    const { code, stderr } = f.file(id, [{ ...f.both[0], proof: id }])
    assert.equal(code, 0, stderr)
  }
  const ledger = readFileSync(f.ledger, 'utf8')
  for (const id of ['missed', 'missed-done']) {
    const { code, stderr } = f.file(id, [f.both[0]])
    assert.equal(code, 1)
    assert.match(stderr, /says missed_finding/)
    assert.ok(stderr.includes(`coord-backlog.mts defect ${id} --is wrong_confirmation`), stderr)
  }
  assert.equal(readFileSync(f.ledger, 'utf8'), ledger)
})

test('a done row blocks each release without the fix it names, and every one when it names none', t => {
  const f = setUp(t)
  const why = (...args: string[]) =>
    (f.check(...args).json as Blocking).backlogP0.map(p => [p.id, p.reason])
  const done = (id: string, landedSha?: string) =>
    row(id, { status: 'done', ...(landedSha === undefined ? {} : { landedSha }) })
  f.backlog(done('no-fix'))
  for (const args of [[], ['--commit', f.old], ['--commit', f.late]])
    assert.deepEqual(why(...args), [['no-fix', 'no_fix_named']])

  f.backlog(done('on-main', f.late.slice(0, 10)), done('gone', ABSENT))
  assert.deepEqual(why(), [], 'without a release there is nothing to hold a fix')
  assert.deepEqual(why('--commit', f.late), [['gone', 'fix_not_in_release']])
  assert.deepEqual(why('--commit', f.old), [
    ['on-main', 'fix_not_in_release'],
    ['gone', 'fix_not_in_release'],
  ])
  f.backlog(done('on-main', f.late))
  assert.equal(f.check('--commit', f.late).code, 0)
  assert.equal(f.check('--commit', f.pick(f.late)).code, 0, 'a picked fix counts')
})

test('--file of a done row: a release without the faulty commits passes, one without the fix alone does not', t => {
  const f = setUp(t)
  const fix = f.write('main', 'b.ts', 'fixed\n', 'fix')
  f.backlog(row('kernel-1', { status: 'done', landedSha: fix.slice(0, 10) }))
  assert.equal(
    f.check('--commit', f.old).code,
    1,
    'the row alone does not say where the fault came from',
  )
  const { code, json, stderr } = f.file('kernel-1', [f.both[0]])
  assert.deepEqual([code, json.closed.map((c: { by: string }) => c.by)], [0, [fix]], stderr)
  assert.deepEqual([f.check('--commit', f.old).code, f.check('--commit', fix).code], [0, 0])
  const between = f.check('--commit', f.late)
  assert.deepEqual(
    [between.code, reasons(between.json)],
    [1, [[json.filed[0].id, 'fix_not_in_release']]],
  )

  f.backlog(row('kernel-2', { status: 'done', landedSha: ABSENT }))
  assert.match(f.file('kernel-2', [f.both[0]]).stderr, /its fix f+ is no commit/)
})

test('a missing backlog fails and is named', t => {
  const f = setUp(t)
  rmSync(join(f.dir, 'state', 'coord-backlog.jsonl'), { force: true })
  const { code, stderr } = f.check()
  assert.equal(code, 1)
  assert.match(stderr, /coord-backlog\.jsonl does not exist/)
})

test('a backlog with an unreadable line never passes', t => {
  const f = setUp(t)
  writeFileSync(join(f.dir, 'state', 'coord-backlog.jsonl'), '{"id":\n')
  const { code, stderr } = f.check()
  assert.equal(code, 1)
  assert.match(stderr, /coord-backlog\.jsonl:1:/)
})

test('--file: the ledger then places each defect by its own commits, until each is closed', t => {
  const f = setUp(t)
  f.backlog(row('kernel-1'), row('kernel-2'))
  const ledger = readFileSync(f.ledger, 'utf8')
  const dry = f.file('kernel-1', f.both, '--dry-run')
  assert.deepEqual([dry.code, dry.json.filed.length], [0, 2], dry.stderr)
  assert.equal(readFileSync(f.ledger, 'utf8'), ledger, 'a dry run writes nothing')

  const { code, json, stderr } = f.file('kernel-1', f.both)
  assert.equal(code, 0, stderr)
  const [late, old] = json.filed.map((x: { id: string }) => x.id)
  assert.match(late, /^pmr-[0-9a-f]{12}$/)
  assert.deepEqual(waiting(f.check().json), ['kernel-2'], 'the other row still waits')

  f.backlog(row('kernel-1'))
  const main = f.check('--commit', f.late)
  assert.deepEqual([main.code, reasons(main.json).map(([id]) => id)], [1, [late, old]])
  const release = f.check('--commit', f.old)
  assert.deepEqual([release.code, reasons(release.json)], [1, [[old, 'in_release']]])
  assert.equal(release.json.releaseScope.excludedCount, 1)

  // The row done, and one fix landed: the ledger still holds the other defect.
  f.backlog(row('kernel-1', { status: 'done' }))
  const fix = f.write('main', 'a.ts', 'fixed\n', 'fix')
  assert.equal(f.check('--close', old, '--by', fix).code, 0)
  assert.deepEqual(reasons(f.check('--commit', fix).json), [[late, 'in_release']])
  assert.deepEqual(reasons(f.check('--commit', f.old).json), [[old, 'fix_not_in_release']])
})

test('--file refuses what it cannot place, and writes nothing', t => {
  const f = setUp(t)
  f.backlog(row('kernel-1'), row('p1', { priority: 'p1' }))
  const ledger = readFileSync(f.ledger, 'utf8')
  const [late, old] = f.both as [(typeof f.both)[0], (typeof f.both)[1]]
  const refused: [string, unknown, RegExp][] = [
    ['unknown', f.both, /is no P0 row/],
    ['p1', f.both, /is no P0 row/],
    ['kernel-1', [], /filled array/],
    ['kernel-1', late, /filled array/],
    ['kernel-1', [late, late], /two findings are the same/],
    ['kernel-1', [old, { ...late, head: 'f'.repeat(40) }], /finding 2: head .* no commit/],
    ['kernel-1', [{ ...late, base: late.head, head: late.base }], /not in the history before/],
    ['kernel-1', [{ ...late, base: late.head }], /not in the history before/],
    ['kernel-1', [{ ...late, file: 'c.ts' }], /c\.ts is not in/],
    ['kernel-1', [{ ...late, proof: ' ' }], /proof must be a text/],
    ['kernel-1', [{ ...late, line: 0 }], /line must be/],
    ['kernel-1', [{ ...late, status: 'closed' }], /unknown key\(s\) status/],
  ]
  for (const [id, findings, why] of refused) {
    const { code, stderr } = f.file(id, findings)
    assert.equal(code, 1, stderr)
    assert.match(stderr, why)
  }
  assert.equal(readFileSync(f.ledger, 'utf8'), ledger)
  assert.equal(f.file('kernel-1', f.both).code, 0)
  assert.match(f.file('kernel-1', f.both).stderr, /is not filed yet/, 'a row is filed once')
  assert.equal(f.check('--file', 'kernel-1').code, 2, '--findings is required')
})

test('the readiness record names a P0 of the backlog', () => {
  const none = { openP0: [], reviewErrors: [], pending: [], malformed: 0 }
  const backlogP0 = [
    {
      id: 'kernel-1',
      source: 'x',
      summary: 's',
      reason: 'unfinished',
      defectUnsaid: false,
    } as const,
  ]
  const [first] = releaseBlockers({ main: 'a', ledger: { ...none, backlogP0 }, records: [] })
  assert.deepEqual(first, { kind: 'backlog_p0', id: 'kernel-1' })
})
