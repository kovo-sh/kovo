/**
 * Pre-queue test shards on tests-only machines, end to end over the real fan-out CLI (helpers/tests-only-fanout-rig.ts):
 * a file such a machine failed or skipped cases of runs again on another pool node, and only that run counts; what it
 * learns is recorded and keeps the file off these machines while its content stays the same.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import {
  filesKeptOff,
  openFiles,
  reportSuiteCases,
  type SuiteCases,
  suiteCasesField,
} from '../scripts/lib/tests-only-failures.mts'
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
const KNOWN_GAP = `test('known gap', { todo: 'its ticket' }, () => { throw new Error('not built') })\n`

/** The receipt row of a file with one passing case and `cases` (a skipped `describe` block), from the real suite runner. */
async function runnerRow(t: TestContext, cases = SKIPPED_BLOCK): Promise<SuiteCases> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-skip-row-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [root, tests] = [join(dir, 'root'), join(dir, 'tests')]
  mkdirSync(root)
  mkdirSync(tests)
  for (const sub of ['scripts', 'node_modules']) symlinkSync(join(ROOT, sub), join(root, sub))
  writeFileSync(
    join(tests, 'block.test.ts'),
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
  const [row, ...more] = reportSuiteCases(JSON.parse(res.stdout)).suites ?? []
  assert.ok(row && more.length === 0, res.stdout)
  return row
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
    const b = await rig.fanout({ [MAC]: { fail: [file] } })
    passed(b.out, b.stderr)
    assert.ok(headOf(b.runs, MAC).length > 0, 'the node still takes other files')
    assert.ok(!ranOn(b.runs, MAC).includes(file))
    assert.ok([...headOf(b.runs, PRIMARY), ...headOf(b.runs, LINUX)].includes(file))
    assert.equal(b.runs.filter(r => r.kind === 'retry').length, 0)

    rig.change({ [file]: '// changed\n' })
    const c = await rig.fanout({})
    passed(c.out, c.stderr)
    assert.equal(headOf(c.runs, MAC)[0], file, 'its new content may run there again')
  })

  test('fails on both machines: the branch fails with the other machine output', async t => {
    const rig = fanoutRig(t)
    const probe = await rig.fanout({})
    const [file] = headOf(probe.runs, MAC)
    const { out, stderr } = await rig.fanout({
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
    const rig = fanoutRig(t, { probes: { [LINUX]: null } })
    const { out, runs, stderr } = await rig.fanout({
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
    const { out, runs, stderr } = await rig.fanout({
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
    const a = await rig.fanout({ [MAC]: { skip: 'first' } })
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
    const [file] = headOf((await rig.fanout({})).runs, MAC)
    const row = { ...(await runnerRow(t)), file }
    const a = await rig.fanout({ [MAC]: { rows: { [file]: row } } })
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
    const [file] = headOf((await rig.fanout({})).runs, MAC)
    const skips = { skip: [file] }
    const script = { [MAC]: skips, [LINUX]: skips, [PRIMARY]: skips }
    const a = await rig.fanout(script)
    passed(a.out, a.stderr)
    assert.equal(rig.record()[0]?.second.skipped, 1)
    const b = await rig.fanout(script)
    passed(b.out, b.stderr)
    const times = [PRIMARY, LINUX, MAC].flatMap(n => ranOn(b.runs, n)).filter(f => f === file)
    assert.equal(times.length, 1)
    assert.equal(rig.record().length, 1)
  })
})

test('openFiles: only a file whose every case ran and passed is proven', () => {
  const row = (file: string, over: object) => ({
    file,
    ok: true,
    tests: 2,
    pass: 2,
    skipped: 0,
    todo: 0,
    reason: '',
    ...over,
  })
  const suites = [row('a', {}), row('b', { pass: 1, skipped: 1 }), row('c', { tests: 0, pass: 0 })]
  const why = (r: Parameters<typeof openFiles>[0], handed: string[]) =>
    openFiles(r, handed).map(o => [o.file, o.why])
  assert.deepEqual(why({ ok: true, suites }, ['a', 'b', 'c', 'd']), [
    ['b', 'skipped'],
    ['c', 'skipped'],
    ['d', 'unrun'],
  ])
  assert.deepEqual(why({ ok: true }, ['a']), [['a', 'unrun']], 'a receipt without rows')
  assert.deepEqual(why({ ok: false, suites }, ['a']), [['a', 'unrun']], 'red, but no file is')
  const red = [...suites, row('e', { ok: false, pass: 1, reason: 'TIMEOUT' })]
  assert.deepEqual(openFiles({ ok: false, suites: red }, ['a', 'e']), [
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
    openFiles({ ok: true, ...suiteCasesField([row]) }, [row.file]).map(o => o.reason)
  assert.deepEqual(open(gap), [])
  assert.deepEqual(open(both), ['1 of 3 cases skipped'])
  assert.deepEqual(open({ ...gap, tests: 1, pass: 0 }), ['0 of 1 cases skipped'])
})

test('filesKeptOff: no record keeps nothing off', t => {
  const rig = fanoutRig(t)
  const at = { repo: rig.local, commit: rig.tip(), env: rig.env, say: assert.fail }
  assert.deepEqual([...filesKeptOff(at, FILES)], [])
})
