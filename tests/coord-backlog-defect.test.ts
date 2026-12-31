/**
 * A P0 of track `recall` says which defect it is: a missed finding or a wrong confirmation. `add` refuses one that does
 * not, `defect` states it for a row that is already there, and every automatic writer states it. Real CLIs over a real
 * store in a temp state dir.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { familyBacklogInput, fpIncidentInput } from '../scripts/lib/c103-recall-fuzzer-triage.mts'
import {
  type BacklogInput,
  type BacklogItem,
  addItem,
  readBacklog,
  validateInput,
} from '../scripts/lib/coord-backlog.mts'
import { unfiledBacklogP0s } from '../scripts/lib/post-merge-review-backlog-p0.mts'
import { kernelFpFuzzBacklogInput } from '../scripts/post-merge-kernel-fp-fuzz.mts'

const ROOT = join(import.meta.dirname, '..')
const TS = '2026-01-01T00:00:00.000Z'

const row = (id: string, over: Partial<BacklogItem> = {}): BacklogItem => ({
  ...{ id, source: 'qa', track: 'recall', priority: 'p0', urgency: 'pull', files: ['a.ts'] },
  ...{ summary: `row ${id}`, status: 'open', createdAt: TS, updatedAt: TS },
  ...over,
})
const input = (over: Partial<BacklogInput> = {}): BacklogInput => ({
  ...{ source: 'qa', track: 'recall', priority: 'p0', urgency: 'pull', files: ['a.ts'] },
  ...{ summary: 'one', ...over },
})

function fixture(t: TestContext, ...rows: BacklogItem[]) {
  const dir = mkdtempSync(join(tmpdir(), 'backlog-defect-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = join(dir, 'coord-backlog.jsonl')
  writeFileSync(store, rows.map(r => `${JSON.stringify(r)}\n`).join(''))
  const env = { ...process.env, HOME: dir, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  const run = (script: string, ...args: string[]) =>
    spawnSync(process.execPath, [join(ROOT, 'scripts', script), ...args], {
      ...{ cwd: ROOT, env, encoding: 'utf8' },
    })
  const put = (name: string, value: unknown) => {
    const path = join(dir, name)
    writeFileSync(path, JSON.stringify(value))
    return path
  }
  return {
    ...{ dir, store, put, run },
    cli: (...args: string[]) => run('coord-backlog.mts', ...args),
    text: () => readFileSync(store, 'utf8'),
    defects: () => readBacklog(store).map(r => [r.id, r.priority, r.defect]),
  }
}
const add = (priority: string, ...more: string[]) => [
  ...['add', '--source', 'qa', '--track', 'recall', '--priority', priority, '--urgency', 'pull'],
  ...['--files', 'a.ts', '--summary', 'one', ...more],
]

test('add refuses a recall P0 that does not say which defect it is, and writes nothing', t => {
  const f = fixture(t, row('other'))
  const before = f.text()
  const json = JSON.stringify(input())
  const friction = ['add', '--json', JSON.stringify(input({ track: 'systemic' }))]
  for (const args of [add('p0'), ['add', '--json', json], add('p0', '--defect', 'unknown')]) {
    const r = f.cli(...args)
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /defect\b.*missed_finding.*wrong_confirmation/)
    assert.equal(f.text(), before)
  }
  assert.match(f.cli(...add('p0')).stderr, /--defect/)
  assert.equal(f.cli(...friction).status, 0, 'another track needs no statement')
  assert.equal(f.cli(...add('p1')).status, 0, 'another priority needs none')
})

test('add keeps the statement, from the flag and from --json, on every track', t => {
  const f = fixture(t)
  assert.equal(f.cli(...add('p0', '--id', 'flag', '--defect', 'missed_finding')).status, 0)
  const other = input({ id: 'json', track: 'infra', priority: 'p2', defect: 'wrong_confirmation' })
  assert.equal(f.cli('add', '--json', JSON.stringify(other)).status, 0)
  assert.deepEqual(f.defects(), [
    ['flag', 'p0', 'missed_finding'],
    ['json', 'p2', 'wrong_confirmation'],
  ])
})

test('an add that would raise a recall p1 to p0 needs the statement too', t => {
  const f = fixture(t, row('one', { priority: 'p1', summary: 'one' }))
  const before = f.text()
  const refused = f.cli(...add('p0'))
  assert.equal(refused.status, 2, refused.stderr)
  assert.match(refused.stderr, /--defect/)
  assert.equal(f.text(), before)
  assert.equal(f.cli(...add('p0', '--defect', 'wrong_confirmation')).status, 0)
  assert.deepEqual(f.defects(), [['one', 'p0', 'wrong_confirmation']])
})

test('a merge fills a missing statement and never weakens a wrong confirmation', () => {
  const [missed, wrong] = ['missed_finding', 'wrong_confirmation'] as const
  const cases = [
    [undefined, missed, missed],
    [undefined, wrong, wrong],
    [missed, undefined, missed],
    [missed, wrong, wrong],
    [wrong, missed, wrong],
    [wrong, undefined, wrong],
  ] as const
  for (const [was, given, is] of cases) {
    const there = row('one', { summary: 'one', ...(was ? { defect: was } : {}) })
    const { item } = addItem([there], input(given ? { defect: given } : {}), TS)
    assert.deepEqual([item.id, item.defect], ['one', is], `${was} + ${given}`)
  }
})

test('a friction row must say its defect too: its words never say it, also not for a row already there', () => {
  const friction = { track: 'systemic', priority: 'p2', source: 'x' } as const
  const summary = 'QA friction: reject: some_code'
  const filed = (over: Partial<BacklogInput>, there: BacklogItem[] = []) =>
    addItem(there, input({ ...friction, summary, ...over }), TS).item
  assert.throws(() => filed({}), /--defect/)
  assert.throws(() => filed({ summary: 'recall-friction: confirmed' }), /--defect/)
  assert.throws(() => filed({}, [row('older', { summary })]), /--defect/)
  assert.deepEqual(
    [filed({ defect: 'missed_finding' }), filed({ defect: 'wrong_confirmation' })].map(i => [
      ...[i.track, i.priority, i.defect],
    ]),
    [
      ['recall', 'p0', 'missed_finding'],
      ['recall', 'p0', 'wrong_confirmation'],
    ],
  )
})

test('defect states it for open, claimed and done rows, and prints the old and the new value', t => {
  const f = fixture(
    t,
    row('open'),
    row('claimed', { status: 'claimed', claimedBy: 'a', defect: 'wrong_confirmation' }),
    row('done', { status: 'done', landedSha: 'a'.repeat(40) }),
  )
  const r = f.cli('defect', 'open', 'claimed', 'done', '--is', 'missed_finding')
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(r.stdout.trim().split('\n'), [
    'defect open not_said -> missed_finding',
    'defect claimed wrong_confirmation -> missed_finding',
    'defect done not_said -> missed_finding',
  ])
  assert.deepEqual(
    readBacklog(f.store).map(i => [i.status, i.defect]),
    ['open', 'claimed', 'done'].map(status => [status, 'missed_finding']),
  )
  const before = f.text()
  assert.equal(f.cli('defect', 'done', '--is', 'missed_finding').status, 0)
  assert.equal(f.text(), before, 'saying the same again changes nothing')
  for (const args of [
    ['open'],
    ['open', '--is', 'unknown'],
    ['open', 'nobody', '--is', 'wrong_confirmation'],
    ['--is', 'missed_finding'],
  ])
    assert.equal(f.cli('defect', ...args).status, 2, args.join(' '))
  assert.equal(f.text(), before)
})

/** Files `raw` as its writer does; what the release check then makes of the row. */
function judged(t: TestContext, raw: BacklogInput): 'blocks' | 'left_out' {
  const f = fixture(t)
  const { items } = addItem([], validateInput(raw, ROOT), TS, { preserveTrack: true })
  writeFileSync(f.store, items.map(i => `${JSON.stringify(i)}\n`).join(''))
  const { blocking, missedFindings } = unfiledBacklogP0s(f.store, [])
  assert.equal(blocking.length + missedFindings.length, 1)
  assert.ok(blocking.every(p => p.reason === 'unfinished'))
  return blocking.length === 1 ? 'blocks' : 'left_out'
}

test('the rows of the fuzzers pass add and are judged as before', t => {
  const family = {
    ...{
      rejectCode: 'code_a',
      hop: 'kernel',
      slug: 's',
      ref: 'c103-recall-killer:m:code_a:kernel',
    },
    members: [{ mutation: 'm', seeds: ['s1'] }],
  } as unknown as Parameters<typeof familyBacklogInput>[0]
  assert.equal(judged(t, familyBacklogInput(family, '/tmp/brief.md')), 'left_out')
  assert.equal(judged(t, fpIncidentInput('a'.repeat(40), [{ seed: 's', mutation: 'm' }])), 'blocks')
  const receipt = { sha: 'a'.repeat(40), failedTests: 1, node: 'n', failedNames: ['a test'] }
  const kernel = kernelFpFuzzBacklogInput(receipt as never, '/tmp/receipt.json', TS)
  assert.equal(judged(t, kernel.input), 'blocks')
})

test('the detector, the autopsy and the Proof-GT clustering file missed findings', t => {
  const f = fixture(t)
  const manifest = f.put('manifest.json', { schema: 'kovo.oss-corpus-manifest/v1', repos: {} })
  const map = f.put('map.json', { schema: 'kovo.recall-death-map/v1', targets: [] })
  const seeder = f.put('seeder.json', { cells: [{ status: 'refused', bugs: 4 }] })
  const cliffs = f.run(
    'recall-cliff-detector.mts',
    ...['--death-map', map, '--corpus-manifest', manifest, '--seeder-diagnostic', seeder],
    ...['--run-id', 'r1', '--enqueue-cliffs'],
  )
  assert.equal(cliffs.status, 0, cliffs.stderr)
  const [cliff] = readBacklog(f.store)
  assert.deepEqual([cliff?.priority, cliff?.defect], ['p0', 'missed_finding'])

  // A row from before the field: the autopsy's own add states it.
  const { defect: _, ...older } = cliff!
  writeFileSync(f.store, `${JSON.stringify(older)}\n`)
  const autopsy = f.run('recall-cliff-autopsy-to-backlog.mts')
  assert.equal(autopsy.status, 0, autopsy.stdout + autopsy.stderr)
  assert.deepEqual(f.defects(), [[older.id, 'p0', 'missed_finding']], autopsy.stdout)

  writeFileSync(f.store, '')
  const miss = (id: string) => ({ id, verdict: 'MISSING_PRIMITIVE' })
  const report = f.put('gt.json', { apps: [{ app: 'app-a', cases: [miss('1'), miss('2')] }] })
  const clusters = f.run('proof-gt-cluster-to-backlog.mts', '--input', report)
  assert.equal(clusters.status, 0, clusters.stdout + clusters.stderr)
  assert.deepEqual(
    readBacklog(f.store).map(r => [r.track, r.priority, r.defect]),
    [['recall', 'p0', 'missed_finding']],
    clusters.stdout,
  )
})
