/**
 * Pre-queue test shards on tests-only machines, end to end over the real fan-out CLI (helpers/tests-only-fanout-rig.ts):
 * a file such a machine failed or skipped cases of runs again on another pool node, and only that run counts, also when
 * it skips cases too; what it learns is recorded and keeps the file off these machines while its content stays the same.
 *
 * Two fan-outs are real processes, with every `remote-gate` they start (`rig.fanout`): between them the gates pass, fail and
 * give no verdict. The others call the same code here (`rig.fanoutHere`).
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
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
import { ownEnv } from './helpers/run-cli-in-process.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import {
  FILES,
  type Fanned,
  fanoutRig,
  headOf,
  LINUX,
  MAC,
  PRIMARY,
  ranOn,
} from './helpers/tests-only-fanout-rig.ts'

const ROOT = resolve(import.meta.dirname, '..')

const passed = (out: Fanned, why: string) => {
  assert.ok(out.kind === 'conclusive' && out.value.result.ok, why)
  assert.deepEqual([...(out.value.result.ran ?? [])].sort(), FILES)
}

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
      ...ownEnv(),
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

const ALL_FREE = {}
const NO_LINUX = { probes: { [LINUX]: null } } as const
const firstFiles = new Map<object, Promise<string>>()
/** The file the tests-only machine gets first in a new rig made with `o`. */
function firstOnMac(
  t: TestContext,
  o: Parameters<typeof fanoutRig>[1] = ALL_FREE,
): Promise<string> {
  const known = firstFiles.get(o)
  if (known) return known
  const asked = fanoutRig(t, o)
    .fanoutHere({})
    .then(({ runs }) => {
      const [file] = headOf(runs, MAC)
      assert.ok(file, 'the tests-only node got a shard')
      return file
    })
  firstFiles.set(o, asked)
  return asked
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

describe('a tests-only shard and its second run', { concurrency: 4 }, () => {
  test('fails only there: the shard passes, the file is recorded, and stays off until it changes', async t => {
    const rig = fanoutRig(t)
    const a = await rig.fanout({ [MAC]: { fail: 'first' } })
    passed(a.out, a.stderr)
    const [file] = headOf(a.runs, MAC)
    assert.ok(file, 'the tests-only node got a shard')
    const again = a.runs.filter(r => r.kind === 'retry' && r.phase === 'start')
    assert.deepEqual(
      again.map(r => [r.node, r.files]),
      [[LINUX, [file]]],
      'exactly the failed file ran again, on the other node',
    )
    const [row, ...more] = rig.record()
    assert.deepEqual(more, [])
    assert.deepEqual(
      { ...row, at: '', blob: '' },
      {
        at: '',
        commit: rig.tip(),
        file,
        blob: '',
        why: 'failed',
        reason: `boom on ${MAC}`,
        first: { node: MAC, os: 'darwin' },
        second: { node: LINUX, os: 'linux', skipped: 0 },
      },
    )
    assert.match(a.stderr, /PRE_ENQUEUE_SECOND_RUN shard=\d first=rig-mac files=1 verdict=pass/)
    assert.ok(!existsSync(join(String(rig.env.KOVO_STATE_DIR), 'flake-ledger.jsonl')))

    // The machine would fail it again: it never gets the file, neither at the start nor from the tail queue.
    const b = await rig.fanoutHere({ [MAC]: { fail: [file] } })
    passed(b.out, b.stderr)
    assert.ok(headOf(b.runs, MAC).length > 0, 'the node still takes other files')
    assert.ok(!ranOn(b.runs, MAC).includes(file))
    assert.ok([...headOf(b.runs, PRIMARY), ...headOf(b.runs, LINUX)].includes(file))
    assert.equal(b.runs.filter(r => r.kind === 'retry').length, 0)

    rig.change({ [file]: '// changed\n' })
    const c = await rig.fanoutHere({})
    passed(c.out, c.stderr)
    assert.equal(headOf(c.runs, MAC)[0], file, 'its new content may run there again')
  })

  test('fails on both machines: the branch fails with the other machine output', async t => {
    const rig = fanoutRig(t)
    const file = await firstOnMac(t)
    const { out, stderr } = await rig.fanoutHere({
      [MAC]: { fail: [file] },
      [LINUX]: { fail: [file] },
    })
    assert.ok(out.kind === 'conclusive' && !out.value.result.ok, stderr)
    assert.deepEqual(out.value.result.failedFiles, [file])
    assert.equal(out.value.result.firstError, `boom on ${LINUX}`)
    assert.deepEqual(rig.record(), [], 'a real failure is no row')
  })

  test('the second machine is lost: no verdict, no row', async t => {
    const rig = fanoutRig(t)
    const { out, runs } = await rig.fanout({
      [MAC]: { fail: 'first' },
      [LINUX]: { loseRetries: true },
    })
    assert.equal(out.kind, 'inconclusive')
    assert.ok(runs.some(r => r.node === LINUX && r.kind === 'retry'))
    assert.deepEqual(rig.record(), [])
  })

  test('no other machine is free and the primary is lost: no verdict, no row', async t => {
    const rig = fanoutRig(t, NO_LINUX)
    const { out, runs, stderr } = await rig.fanoutHere({
      [MAC]: { fail: 'first' },
      [PRIMARY]: { loseRetries: true },
    })
    assert.equal(out.kind, 'inconclusive', stderr)
    const again = runs.filter(r => r.kind === 'retry')
    assert.deepEqual(
      again.map(r => [r.node, r.files]),
      [[PRIMARY, [headOf(runs, MAC)[0]]]],
      'the primary was asked once, for the open file only',
    )
    assert.match(stderr, /no retry node/)
    assert.deepEqual(rig.record(), [])
  })

  test('a sibling goes on while the second run is open', async t => {
    const rig = fanoutRig(t)
    // The primary's shard is still in its first files when the second run starts, and then empties the queue.
    const { out, runs, stderr } = await rig.fanoutHere({
      [MAC]: { fail: 'first' },
      [PRIMARY]: { holdFor: `${LINUX}:retry` },
    })
    passed(out, stderr)
    const at = (node: string, kind: string, phase: string) =>
      runs.findIndex(r => r.node === node && r.kind === kind && r.phase === phase)
    assert.ok(at(LINUX, 'retry', 'start') < at(PRIMARY, 'stream', 'end'))
  })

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
    /** The file the tests-only machine gets first, and a row of it with every case skipped. */
    const allSkipped = async (t: TestContext) => {
      const file = await firstOnMac(t, pool)
      const counts = { tests: 4, pass: 0, skipped: 4, todo: 0, skippedNames: null }
      const row: SuiteCases = { file, ok: true, ...counts, reason: '' }
      return { file, row, skips: { rows: { [file]: row } } }
    }

    test(`every case skipped there and on ${second}: the check passes, and the record holds the row`, async t => {
      const rig = fanoutRig(t, pool)
      const { file, skips } = await allSkipped(t)
      const { out, runs, stderr } = await rig.fanoutHere({ [MAC]: skips, [second]: skips })
      passed(out, stderr)
      assert.ok(ranOn(runs, MAC).includes(file) && ranOn(runs, second).includes(file))
      assert.deepEqual(
        rig.record().map(r => [r.file, r.why, r.reason, r.second.node, r.second.skipped]),
        [[file, 'skipped', '4 of 4 cases skipped', second, 4]],
      )
    })

    test(`skipped there, failed on ${second}: the branch fails`, async t => {
      const rig = fanoutRig(t, pool)
      const { file, skips } = await allSkipped(t)
      const { out, stderr } = await rig.fanoutHere({ [MAC]: skips, [second]: { fail: [file] } })
      assert.ok(out.kind === 'conclusive' && !out.value.result.ok, stderr)
      assert.deepEqual(out.value.result.failedFiles, [file])
      assert.equal(out.value.result.firstError, `boom on ${second}`)
    })

    test(`skipped there, no verdict or no row for it on ${second}: still open, no row`, async t => {
      const rig = fanoutRig(t, pool)
      const { file, row, skips } = await allSkipped(t)
      const lost = await rig.fanoutHere({ [MAC]: skips, [second]: { loseRetries: true } })
      assert.equal(lost.out.kind, 'inconclusive', lost.stderr)
      const unnamed = { rows: { [file]: { ...row, file: 'tests/other.test.ts' } } }
      const { out, stderr } = await rig.fanoutHere({ [MAC]: skips, [second]: unnamed })
      assert.ok(out.kind === 'inconclusive' && out.detail.includes(file), stderr)
      assert.deepEqual(rig.record(), [])
    })
  }
})

test('openFiles: only a file whose every case ran and passed is proven', () => {
  const row = (file: string, over: object) => ({
    file,
    ok: true,
    tests: 2,
    pass: 2,
    skipped: 0,
    todo: 0,
    skippedNames: null,
    reason: '',
    ...over,
  })
  const suites = [row('a', {}), row('b', { pass: 1, skipped: 1 }), row('c', { tests: 0, pass: 0 })]
  const why = (r: Parameters<typeof openFiles>[0], handed: string[]) =>
    openFiles(r, handed, new Map()).map(o => [o.file, o.why])
  assert.deepEqual(why({ ok: true, suites }, ['a', 'b', 'c', 'd']), [
    ['b', 'skipped'],
    ['c', 'skipped'],
    ['d', 'unrun'],
  ])
  assert.deepEqual(why({ ok: true }, ['a']), [['a', 'unrun']], 'a receipt without rows')
  assert.deepEqual(why({ ok: false, suites }, ['a']), [['a', 'unrun']], 'red, but no file is')
  const red = [...suites, row('e', { ok: false, pass: 1, reason: 'TIMEOUT' })]
  assert.deepEqual(openFiles({ ok: false, suites: red }, ['a', 'e'], new Map()), [
    { file: 'e', why: 'failed', reason: 'TIMEOUT' },
  ])
  // A row whose `skipped` exceeds what its case totals show is believed.
  const counted = suiteCasesField([{ file: 'a', ok: true, tests: 2, pass: 2, skipped: 1 }])
  assert.equal(counted.suites?.[0]?.skipped, 1)
  assert.deepEqual(suiteCasesField([{ file: 'a' }]), {}, 'a malformed row voids the field')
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

test('testsOnlyRules: no record keeps nothing off', t => {
  const rig = fanoutRig(t)
  const at = { repo: rig.local, commit: rig.tip(), env: rig.env, say: assert.fail }
  assert.deepEqual([...testsOnlyRules(at, FILES).keptOff], [])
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
