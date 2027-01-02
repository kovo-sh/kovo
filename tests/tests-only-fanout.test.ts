/**
 * Pre-queue test shards on tests-only machines, end to end over the real fan-out CLI (helpers/tests-only-fanout-rig.ts):
 * a file such a machine failed, or skipped every case of, runs again on another pool node, and only that run counts: the file
 * passes there, fails there too, or that machine is lost and there is no verdict. A file that failed only on the tests-only
 * machine is recorded and kept off these machines while its content stays the same. Files that pass with skipped cases are in
 * tests-only-skips.test.ts.
 *
 * Two fan-outs are real processes, with every `remote-gate` they start (`rig.fanout`): between them the gates pass, fail and
 * give no verdict. The others call the same code here (`rig.fanoutHere`).
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { openFiles, suiteCasesField, testsOnlyRules } from '../scripts/lib/tests-only-failures.mts'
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

  // The second run on another pool node, and on the primary when no other node is free.
  for (const second of [LINUX, PRIMARY]) {
    const pool = second === PRIMARY ? NO_LINUX : ALL_FREE
    test(`skipped there, failed on ${second}: the branch fails`, async t => {
      const rig = fanoutRig(t, pool)
      const { file, skips } = await allSkipped(t, pool)
      const { out, stderr } = await rig.fanoutHere({ [MAC]: skips, [second]: { fail: [file] } })
      assert.ok(out.kind === 'conclusive' && !out.value.result.ok, stderr)
      assert.deepEqual(out.value.result.failedFiles, [file])
      assert.equal(out.value.result.firstError, `boom on ${second}`)
    })

    test(`skipped there, no verdict or no row for it on ${second}: still open, no row`, async t => {
      const rig = fanoutRig(t, pool)
      const { file, row, skips } = await allSkipped(t, pool)
      const lost = await rig.fanoutHere({ [MAC]: skips, [second]: { loseRetries: true } })
      assert.equal(lost.out.kind, 'inconclusive', lost.stderr)
      const unnamed = { rows: { [file]: { ...row, file: 'tests/other.test.ts' } } }
      const { out, stderr } = await rig.fanoutHere({ [MAC]: skips, [second]: unnamed })
      assert.ok(out.kind === 'inconclusive' && out.detail.includes(file), stderr)
      assert.deepEqual(rig.record(), [])
    })
  }
})

test('a forced full check tells the machine that picks the tests; an ordinary one does not', async t => {
  for (const forced of [true, false]) {
    const rig = fanoutRig(t)
    const sent = join(rig.dir, 'sent.txt')
    const ssh = join(rig.dir, 'ssh-keeps-stdin')
    writeFileSync(sent, '')
    writeFileSync(
      ssh,
      `#!/usr/bin/env bash\ntee -a '${sent}' | '${rig.env.KOVO_SSH_BIN}' "$@"\n`,
    )
    chmodSync(ssh, 0o755)
    rig.env.KOVO_SSH_BIN = ssh
    rig.env.KOVO_GATE_FULL = forced ? '1' : '0'
    const { stderr } = await rig.fanout({})
    const text = readFileSync(sent, 'latin1')
    assert.match(text, /pre-enqueue-remote-plan\.mts/, `the pool was asked for a plan\n${stderr}`)
    const told = /KOVO_GATE_FULL=1 [^\n]*pre-enqueue-remote-plan\.mts/.test(text)
    assert.equal(told, forced, stderr)
    if (!forced) assert.doesNotMatch(text, /KOVO_GATE_FULL=1/)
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

test('testsOnlyRules: no record keeps nothing off', t => {
  const rig = fanoutRig(t)
  const at = { repo: rig.local, commit: rig.tip(), env: rig.env, say: assert.fail }
  assert.deepEqual([...testsOnlyRules(at, FILES).keptOff], [])
})
