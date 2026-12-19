/**
 * Shard 1's overlap (pre-enqueue-shard-run.mts `runOverlap`): the `--checks-only` half (tsc + static ratchets) runs
 * CONCURRENTLY with the `--test-only` half, never before it, and both verdicts fold fail-closed:
 *   - concurrency: the fake checks half only passes once the test half has started (a serial run would time out);
 *   - a checks failure cancels a still-running test half and wins the receipt;
 *   - a test failure with passing checks is the receipt; a checks half with no verdict is inconclusive even though
 *     every suite passed.
 * The tree script is a tiny fake (two short node children per case), so the file stays well under a second.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import {
  preEnqueueShardCliMode,
  runPreEnqueueShardCli,
} from '../scripts/lib/pre-enqueue-shard-run.mts'
import { RESULT_MARKER } from '../scripts/lib/pre-enqueue-tree-result.mts'

const root = mkdtempSync(join(tmpdir(), 'pe-overlap-'))
after(() => rmSync(root, { recursive: true, force: true }))

const FAKE_TREE = join(root, 'fake-tree.mjs')
writeFileSync(
  FAKE_TREE,
  `import { existsSync, writeFileSync } from 'node:fs'
const checks = process.argv.includes('--checks-only')
const { FAKE_DIR: dir, FAKE_CHECKS: c, FAKE_TESTS: t } = process.env
const stats = { elapsedMs: 1, selected: 0, deferredBuild: 0, selection: 'fake' }
const phases = (plan, tsc, statics, tests) => ({ phasesMs: { plan, setup: 0, tsc, static: statics, tests } })
const result = v => console.log('${RESULT_MARKER}' + JSON.stringify({ ...stats, ...v }))
const fail = reason => result({ ok: false, reason, detail: reason + ' detail', failedFiles: [reason + '.ts'], firstError: reason })
const sleep = ms => new Promise(r => setTimeout(r, ms))
if (checks) {
  if (c === 'fail') { fail('tsc'); process.exit(1) }
  if (c === 'silent') process.exit(0)
  // Pass only once the test half runs beside this one.
  for (let i = 0; i < 150 && !existsSync(dir + '/tests-started'); i++) await sleep(10)
  if (!existsSync(dir + '/tests-started')) { console.log('PRE_ENQUEUE_INCONCLUSIVE fault=no_verdict serial'); process.exit(75) }
  console.log('PRE_ENQUEUE_CHECKS_PASSED ok')
  result({ ok: true, tsc: 'ok', ...phases(7, 300, 200, 0) })
} else {
  writeFileSync(dir + '/tests-started', '')
  if (t === 'hang') await sleep(10_000)
  if (t === 'fail') { fail('fast-test'); process.exit(1) }
  const ran = JSON.parse(process.argv[process.argv.indexOf('--files') + 1])
  result({ ok: true, tsc: 'skipped:shard', ran, ...phases(0, 0, 0, 900) })
}
`,
)

const SHA = 'b'.repeat(40)
const argv = ['tree', '--main', SHA, '--tip', SHA, '--files', JSON.stringify(['tests/x.test.ts'])]

async function overlap(name: string, checks: string, tests: string) {
  const dir = mkdtempSync(join(root, `${name}-`))
  const mode = preEnqueueShardCliMode(argv)
  assert.equal(mode?.kind, 'overlap')
  const lines: string[] = []
  const started = Date.now()
  const code = await runPreEnqueueShardCli(
    mode!,
    {
      cwd: dir,
      env: { ...process.env, FAKE_DIR: dir, FAKE_CHECKS: checks, FAKE_TESTS: tests },
      out: l => lines.push(l),
    },
    () => assert.fail('overlap spawns its halves; the in-process tree is never called'),
    FAKE_TREE,
  )
  const receipt = lines.findLast(l => l.startsWith(RESULT_MARKER))
  return {
    code,
    lines,
    ms: Date.now() - started,
    receipt: receipt ? JSON.parse(receipt.slice(RESULT_MARKER.length)) : null,
  }
}

test('checks and suites run concurrently; both green fold into one receipt with the checks tsc', async () => {
  const r = await overlap('green', 'ok', 'ok')
  assert.equal(r.code, 0, r.lines.join('\n'))
  assert.equal(r.receipt.ok, true)
  assert.equal(r.receipt.tsc, 'ok')
  assert.deepEqual(r.receipt.ran, ['tests/x.test.ts'])
  assert.ok(r.lines.includes('PRE_ENQUEUE_CHECKS_PASSED ok'), 'CHECKS_PASSED is relayed')
  // Per-phase timings: the checks half's plan / tsc / static beside the suites half's tests.
  assert.deepEqual(r.receipt.phasesMs, { plan: 7, setup: 0, tsc: 300, static: 200, tests: 900 })
})

test('a checks failure cancels the running suites and wins the receipt', async () => {
  const r = await overlap('checks-fail', 'fail', 'hang')
  assert.equal(r.code, 1)
  assert.equal(r.receipt.ok, false)
  assert.equal(r.receipt.reason, 'tsc')
  assert.ok(r.ms < 5_000, `the hanging suites were cancelled (${r.ms}ms)`)
})

test('fail closed on either side: a suite failure fails; a checks half with no verdict is inconclusive', async () => {
  const suites = await overlap('tests-fail', 'ok', 'fail')
  assert.equal(suites.code, 1)
  assert.equal(suites.receipt.reason, 'fast-test')
  const silent = await overlap('checks-silent', 'silent', 'ok')
  assert.equal(silent.code, 75)
  assert.equal(silent.receipt, null)
  assert.match(silent.lines.join('\n'), /PRE_ENQUEUE_INCONCLUSIVE fault=/)
})
