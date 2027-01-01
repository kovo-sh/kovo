/**
 * Files that skip cases on a tests-only machine, end to end over the real fan-out CLI (helpers/tests-only-fanout-rig.ts): such a
 * file runs again on another pool node, which settles it also when it skips cases too. The record keeps the file off these
 * machines, unless both runs skipped the same named cases ("usual skips"): then it is proven there while it skips just those.
 * A second run that fails or gives no verdict is in tests-only-fanout.test.ts.
 *
 * Every fan-out is a call of that code here (`rig.fanoutHere`). Rows with names come from one run of the real suite runner.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import {
  openFiles,
  recordSecondRun,
  reportSuiteCases,
  type SuiteCases,
  suiteCasesField,
  testsOnlyRules,
} from '../scripts/lib/tests-only-failures.mts'
import { spawnAsync } from './helpers/spawn-async.ts'
import {
  ALL_FREE,
  allSkipped,
  FILES,
  fanoutRig,
  firstOnMac,
  headOf,
  LINUX,
  MAC,
  NO_LINUX,
  PRIMARY,
  passed,
  ranOn,
} from './helpers/tests-only-fanout-rig.ts'

const ROOT = resolve(import.meta.dirname, '..')

const SKIPPED_BLOCK = `describe('needs docker', { skip: true }, () => { test('boots', () => {}) })\n`
const SKIPPED_TEST = `test('needs a browser', { skip: true }, () => {})\n`
const KNOWN_GAP = `test('known gap', { todo: 'its ticket' }, () => { throw new Error('not built') })\n`

const SAME_NAME = `test('same', { skip: true }, () => {})\n`
const TWICE = SAME_NAME.repeat(2)
const RAN_TOO = `${SAME_NAME}test('same', () => {})\n`
const BLOCK_RAN_TOO = `${SKIPPED_BLOCK}describe('needs docker', () => { test('other', () => {}) })\n`

/** What the runner is asked about, each in a file of its own beside one passing case. */
const ASKED = [
  ...['', SKIPPED_BLOCK, SKIPPED_TEST, SKIPPED_BLOCK + SKIPPED_TEST, KNOWN_GAP],
  ...[KNOWN_GAP + SKIPPED_BLOCK, SKIPPED_BLOCK + KNOWN_GAP, TWICE, RAN_TOO, BLOCK_RAN_TOO],
]

/** The receipt rows of `ASKED`, in its order, from one run of the real suite runner. */
async function runnerRows(t: TestContext): Promise<readonly SuiteCases[]> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-skip-row-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [root, tests] = [join(dir, 'root'), join(dir, 'tests')]
  mkdirSync(root)
  mkdirSync(tests)
  for (const sub of ['scripts', 'node_modules']) symlinkSync(join(ROOT, sub), join(root, sub))
  for (const [i, cases] of ASKED.entries())
    writeFileSync(
      join(tests, `asked-${i}.test.ts`),
      `import { describe, test } from 'node:test'\ntest('ran', () => {})\n${cases}`,
    )
  const quarantine = join(dir, 'QUARANTINE.json')
  writeFileSync(quarantine, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
  const runner = join(root, 'scripts/run-fast-tests.sh')
  const args = ['--suites-only', '--json', '--tests-dir', tests, '--quarantine', quarantine]
  const res = await spawnAsync(t, 'bash', [runner, ...args], {
    cwd: root,
    env: {
      ...process.env,
      KOVO_FAST_TEST_JOBS: '1',
      KOVO_FAST_TEST_TIMINGS: '0',
      KOVO_FAST_TEST_COMPILE_CACHE: '0',
      KOVO_NO_FLAKE_RETRY: '1',
      KOVO_CACHE_DIR: join(dir, 'cache'),
    },
    signal: t.signal,
  })
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
  const rows = reportSuiteCases(JSON.parse(res.stdout)).suites ?? []
  assert.equal(rows.length, ASKED.length, res.stdout)
  return ASKED.map((_, i) => {
    const row = rows.find(r => basename(r.file) === `asked-${i}.test.ts`)
    assert.ok(row, res.stdout)
    return row
  })
}

let askedRows: ReturnType<typeof runnerRows> | null = null
/** The receipt row of a file with one passing case and `cases` (a skipped `describe` block), from the real suite runner. */
async function runnerRow(t: TestContext, cases = SKIPPED_BLOCK): Promise<SuiteCases> {
  const row = (await (askedRows ??= runnerRows(t)))[ASKED.indexOf(cases)]
  assert.ok(row, 'the runner was asked about these cases')
  return structuredClone(row)
}

type Rig = ReturnType<typeof fanoutRig>

/** Record that `file` was open after `mac` on the tests-only machine and that `linux` came from its second run. */
function recordRuns(rig: Rig, file: string, mac: SuiteCases, linux: SuiteCases): void {
  const named = (row: SuiteCases) => suiteCasesField([{ ...row, file }]).suites ?? []
  recordSecondRun({
    ...{ repo: rig.local, tip: rig.tip(), merged: rig.tip(), env: rig.env, say: () => {} },
    first: { node: MAC, os: 'darwin' },
    second: { node: LINUX, os: 'linux' },
    open: openFiles({ ok: mac.ok, suites: named(mac) }, [file], new Map()),
    suites: named(linux),
  })
}

describe('skipped cases on a tests-only machine and the second run', { concurrency: 4 }, () => {
  test('a file that skipped cases only there runs elsewhere and is kept off', async t => {
    const rig = fanoutRig(t)
    const a = await rig.fanoutHere({ [MAC]: { skip: 'first' } })
    passed(a.out, a.stderr)
    const [file] = headOf(a.runs, MAC)
    assert.ok(ranOn(a.runs, LINUX).includes(file))
    const [row] = rig.record()
    assert.deepEqual(
      [row?.file, row?.why, row?.reason, row?.second.skipped],
      [file, 'skipped', '1 of 2 cases skipped', 0],
    )
  })

  test('a skipped describe block beside a passing case: the real runner row keeps the file open', async t => {
    const rig = fanoutRig(t)
    const file = await firstOnMac(t)
    const row = { ...(await runnerRow(t)), file }
    const a = await rig.fanoutHere({ [MAC]: { rows: { [file]: row } } })
    passed(a.out, a.stderr)
    assert.ok(ranOn(a.runs, LINUX).includes(file), 'another machine ran it again')
    const [rec] = rig.record()
    assert.deepEqual(
      [rec?.file, rec?.why, rec?.reason, rec?.second.skipped],
      [file, 'skipped', '1 of 2 cases skipped', 0],
    )
  })

  test('a file that skipped the same on both machines runs once the next time', async t => {
    const rig = fanoutRig(t)
    const file = await firstOnMac(t)
    const skips = { skip: [file] }
    const script = { [MAC]: skips, [LINUX]: skips, [PRIMARY]: skips }
    const a = await rig.fanoutHere(script)
    passed(a.out, a.stderr)
    assert.equal(rig.record()[0]?.second.skipped, 1)
    const b = await rig.fanoutHere(script)
    passed(b.out, b.stderr)
    const times = [PRIMARY, LINUX, MAC].flatMap(n => ranOn(b.runs, n)).filter(f => f === file)
    assert.equal(times.length, 1)
    assert.equal(rig.record().length, 1)
    assert.ok(!('names' in rig.record()[0]!))
    assert.ok(!ranOn(b.runs, MAC).includes(file), 'a row without names keeps the file off')
  })

  test('the same named skips on both machines: the next time the tests-only machine proves the file', async t => {
    const rig = fanoutRig(t)
    const file = await firstOnMac(t)
    const real = await Promise.all([runnerRow(t), runnerRow(t, SKIPPED_BLOCK + SKIPPED_TEST)])
    const [usual, more] = real.map(r => ({ rows: { [file]: { ...r, file } } }))
    const a = await rig.fanoutHere({ [MAC]: usual, [LINUX]: usual, [PRIMARY]: usual })
    passed(a.out, a.stderr)
    const names = ['describe: needs docker']
    assert.deepEqual(rig.record()[0]?.names, { first: names, second: names })

    const b = await rig.fanoutHere({ [MAC]: usual, [LINUX]: usual, [PRIMARY]: usual })
    passed(b.out, b.stderr)
    assert.ok(ranOn(b.runs, MAC).includes(file))
    assert.ok(![...ranOn(b.runs, LINUX), ...ranOn(b.runs, PRIMARY)].includes(file))
    assert.equal(rig.record().length, 1)

    // It skips one more case this time: the file is open again, and then kept off.
    const c = await rig.fanoutHere({ [MAC]: more, [LINUX]: usual, [PRIMARY]: usual })
    passed(c.out, c.stderr)
    assert.ok([...ranOn(c.runs, LINUX), ...ranOn(c.runs, PRIMARY)].includes(file))
    assert.equal(rig.record().length, 2)
    const d = await rig.fanoutHere({ [MAC]: usual, [LINUX]: usual, [PRIMARY]: usual })
    passed(d.out, d.stderr)
    assert.ok(!ranOn(d.runs, MAC).includes(file))
  })

  test('the primary decides a file with usual skips: it may skip them too', async t => {
    const rig = fanoutRig(t, NO_LINUX)
    const file = await firstOnMac(t, NO_LINUX)
    const row = { ...(await runnerRow(t)), file }
    recordRuns(rig, file, row, row)
    const usual = { rows: { [file]: row } }
    const { out, stderr, runs } = await rig.fanoutHere({
      [MAC]: { fail: [file] },
      [PRIMARY]: usual,
    })
    passed(out, stderr)
    assert.ok(ranOn(runs, MAC).includes(file) && ranOn(runs, PRIMARY).includes(file))
  })

  // The second run on another pool node, and on the primary when no other node is free.
  for (const second of [LINUX, PRIMARY]) {
    const pool = second === PRIMARY ? NO_LINUX : ALL_FREE
    test(`every case skipped there and on ${second}: the check passes, and the record holds the row`, async t => {
      const rig = fanoutRig(t, pool)
      const { file, skips } = await allSkipped(t, pool)
      const { out, runs, stderr } = await rig.fanoutHere({ [MAC]: skips, [second]: skips })
      passed(out, stderr)
      assert.ok(ranOn(runs, MAC).includes(file) && ranOn(runs, second).includes(file))
      assert.deepEqual(
        rig.record().map(r => [r.file, r.why, r.reason, r.second.node, r.second.skipped]),
        [[file, 'skipped', '4 of 4 cases skipped', second, 4]],
      )
    })
  }
})

test('openFiles: a `todo` case leaves nothing open, a skipped one beside it does', async t => {
  const [gap, both] = await Promise.all([
    runnerRow(t, KNOWN_GAP),
    runnerRow(t, KNOWN_GAP + SKIPPED_BLOCK),
  ])
  assert.deepEqual([gap.pass, gap.skipped, gap.todo], [1, 1, 1])
  // A row is read once from the runner and once more from the receipt.
  const open = (row: SuiteCases) =>
    openFiles({ ok: true, ...suiteCasesField([row]) }, [row.file], new Map()).map(o => o.reason)
  assert.deepEqual(open(gap), [])
  assert.deepEqual(open(both), ['1 of 3 cases skipped'])
  assert.deepEqual(open({ ...gap, tests: 1, pass: 0 }), ['0 of 1 cases skipped'])
})

test('usual skips: one set of named cases on both machines, for this content only', async t => {
  const [file = ''] = FILES
  const [block, single, both, none, gap, twice, half, blocks] = await Promise.all(
    [
      SKIPPED_BLOCK,
      SKIPPED_TEST,
      SKIPPED_BLOCK + SKIPPED_TEST,
      '',
      SKIPPED_BLOCK + KNOWN_GAP,
      TWICE,
      RAN_TOO,
      BLOCK_RAN_TOO,
    ].map(cases => runnerRow(t, cases)),
  )
  assert.ok(block && single && both && none && gap && twice && half && blocks)
  /** Is `file` open when a tests-only machine reports `now` after these runs (its own, then Linux)? */
  const after = (runs: readonly (readonly [SuiteCases, SuiteCases])[], now: SuiteCases) => {
    const rig = fanoutRig(t)
    for (const [mac, linux] of runs) recordRuns(rig, file, mac, linux)
    assert.equal(rig.record().length, runs.length)
    const rules = () =>
      testsOnlyRules({ repo: rig.local, commit: rig.tip(), env: rig.env, say: assert.fail }, FILES)
    const suites = suiteCasesField([{ ...now, file }]).suites ?? []
    const open = () => openFiles({ ok: now.ok, suites }, [file], rules().usual).length > 0
    const was = { keptOff: rules().keptOff.has(file), open: open() }
    rig.change({ [file]: '// changed\n' })
    assert.deepEqual([rules().keptOff.size, rules().usual.size], [0, 0], 'other content, no rule')
    return was
  }
  const proven = { keptOff: false, open: false }
  const off = { keptOff: true, open: true }
  const same = [block, block] as const
  assert.deepEqual(after([same], block), proven)
  assert.deepEqual(after([same, same], block), proven)
  assert.deepEqual(after([same], gap), proven, 'a todo case is no skipped one')
  assert.deepEqual(after([[both, both]], both), proven)
  const reordered = { ...both, skippedNames: [...(both.skippedNames ?? [])].reverse() }
  assert.deepEqual(after([[both, reordered]], both), proven, 'the order says nothing')

  assert.deepEqual(after([[both, block]], both), off, 'one more on the tests-only machine')
  assert.deepEqual(after([[single, block]], single), off, 'as many, but another one')
  assert.deepEqual(after([same, [block, none]], block), off, 'a Linux run that skipped fewer')
  assert.deepEqual(after([same, [both, both]], block), off, 'two different sets')
  for (const row of [twice, half, blocks]) {
    assert.equal(row.skippedNames, null, 'the name of a skipped case does not tell it apart')
    assert.deepEqual(after([[row, row]], row), off)
  }
  const old = { ...block, skippedNames: null }
  assert.deepEqual(after([[old, block]], block), off, 'an older receipt')
  assert.deepEqual(after([[block, old]], block), off, 'a run that names nothing')
  assert.deepEqual(after([same, [block, old]], block), off, 'one row without names')
  const red = { ...block, ok: false, reason: 'boom' }
  assert.deepEqual(after([[block, red]], block), off, 'it failed on Linux')
  assert.deepEqual(after([same, [red, block]], block), off, 'it failed there once')
  const empty = { ...block, tests: 1, pass: 0 }
  assert.deepEqual(after([[empty, empty]], empty), off, 'no case passed')

  // The record says equal, and this run is not.
  const nowOpen = { keptOff: false, open: true }
  for (const now of [both, single, old, red, empty, { ...block, tests: 3 }])
    assert.deepEqual(after([same], now), nowOpen)
  assert.deepEqual(after([same], { ...both, skippedNames: block.skippedNames }), nowOpen)
  assert.deepEqual(after([same], none), proven, 'it skips nothing any more')
})
