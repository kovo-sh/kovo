/**
 * Real-process E2E of the pool-node `tree` CLI (`node scripts/lib/pre-enqueue-check.mts tree ...`): the entry every
 * remote pre-enqueue node and every fanout shard spawns. Each case spawns the real script with cwd = a throwaway git
 * checkout of a merged tree; the only stand-ins are that checkout's own `scripts/run-fast-tests.sh` (the suite
 * runner) and `scripts/worker-gate.sh` (the lane plan), so the planTimed selection, the tree check and the
 * `PRE_ENQUEUE_RESULT` receipt (with its `phasesMs`) all run for real.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { parsePhaseMs } from '../scripts/lib/pre-enqueue-phase-ms.mts'
import { parseTreeResult, RESULT_MARKER } from '../scripts/lib/pre-enqueue-tree-result.mts'

const CLI = fileURLToPath(new URL('../scripts/lib/pre-enqueue-check.mts', import.meta.url))
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

const git = (cwd: string, ...args: string[]) => {
  const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
    cwd,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

/** A merged-tree checkout: an empty `main` commit, then a tip adding one test file + the stand-in scripts. */
function mergedTree(runner: string): { wt: string; main: string; tip: string } {
  const wt = mkdtempSync(join(tmpdir(), 'kovo-tree-cli-'))
  roots.push(wt)
  git(wt, 'init', '-q', '-b', 'main')
  git(wt, 'commit', '-q', '--allow-empty', '-m', 'base')
  const main = git(wt, 'rev-parse', 'HEAD')
  mkdirSync(join(wt, 'scripts'))
  mkdirSync(join(wt, 'tests'))
  writeFileSync(
    join(wt, 'tests/a.test.ts'),
    "import { test } from 'node:test'\ntest('a', () => {})\n",
  )
  writeFileSync(join(wt, 'scripts/run-fast-tests.sh'), runner)
  writeFileSync(
    join(wt, 'scripts/worker-gate.sh'),
    `echo '{"mode":"docs-only","reason":"fixture","fastTestMode":null}'\n`,
  )
  for (const s of ['run-fast-tests.sh', 'worker-gate.sh']) chmodSync(join(wt, 'scripts', s), 0o755)
  git(wt, 'add', '-A')
  git(wt, 'commit', '-q', '-m', 'tip')
  return { wt, main, tip: git(wt, 'rev-parse', 'HEAD') }
}

/** The runner's `--json` receipt over the selection file the tree check wrote. */
const receiptRunner = (ok: boolean, exit: number) => `#!/usr/bin/env bash
f=$(head -1 .kovo/pre-enqueue-tests.txt)
echo "{\\"ok\\":${ok},\\"files\\":[{\\"file\\":\\"$f\\",\\"ok\\":${ok}}],\\"failedFiles\\":[${
  ok
    ? ''
    : `{\\"file\\":\\"$f\\",\\"reason\\":\\"assert\\",\\"unlistedFailures\\":[{\\"error\\":\\"boom\\"}]}`
}],\\"staleEntries\\":[],\\"ledgerDrift\\":[]}"
exit ${exit}
`

function runTree(wt: string, argv: string[]) {
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const r = spawnSync(process.execPath, [CLI, ...argv], { cwd: wt, env, encoding: 'utf8' })
  const line = r.stdout.split('\n').find(l => l.startsWith(RESULT_MARKER))
  return {
    status: r.status,
    stdout: r.stdout,
    receipt: line ? line.slice(RESULT_MARKER.length) : null,
  }
}

const phasesOf = (receipt: string | null) => {
  assert.ok(receipt, 'a PRE_ENQUEUE_RESULT receipt')
  const phases = parsePhaseMs((JSON.parse(receipt) as { phasesMs?: unknown }).phasesMs)
  assert.ok(phases, `every conclusive receipt carries all five phases: ${receipt}`)
  return phases
}

test('usage: a malformed tree invocation exits 2 with no receipt', () => {
  const { wt } = mergedTree(receiptRunner(true, 0))
  const r = runTree(wt, ['tree', '--main', 'nope', '--tip', 'nope'])
  assert.equal(r.status, 2)
  assert.equal(r.receipt, null)
  assert.match(r.stdout, /usage: pre-enqueue-check\.mts tree/)
})

test('unsharded: the planTimed selection runs before the check and is charged to plan_ms', () => {
  const { wt, main, tip } = mergedTree(receiptRunner(true, 0))
  const r = runTree(wt, ['tree', '--main', main, '--tip', tip])
  assert.equal(r.status, 0, r.stdout)
  const result = parseTreeResult(r.receipt ?? '')
  assert.equal(result?.ok && result.tsc, 'skipped:docs-only')
  phasesOf(r.receipt)
})

test('test-only shard: a clean runner receipt attests exactly the listed files (exit 0, phases intact)', () => {
  const { wt, main, tip } = mergedTree(receiptRunner(true, 0))
  const files = JSON.stringify(['tests/a.test.ts'])
  const r = runTree(wt, ['tree', '--main', main, '--tip', tip, '--files', files, '--test-only'])
  assert.equal(r.status, 0, r.stdout)
  const result = parseTreeResult(r.receipt ?? '')
  assert.ok(result?.ok)
  assert.deepEqual(result.ran, ['tests/a.test.ts'])
  assert.equal(result.tsc, 'skipped:shard')
  phasesOf(r.receipt)
})

test('fail closed: a failing suite exits 1 with a conclusive fast-test failure, never a pass', () => {
  const { wt, main, tip } = mergedTree(receiptRunner(false, 1))
  const files = JSON.stringify(['tests/a.test.ts'])
  const r = runTree(wt, ['tree', '--main', main, '--tip', tip, '--files', files, '--test-only'])
  assert.equal(r.status, 1, r.stdout)
  const result = parseTreeResult(r.receipt ?? '')
  assert.equal(result && !result.ok && result.reason, 'fast-test')
  assert.deepEqual(result && !result.ok && result.failedFiles, ['tests/a.test.ts'])
  phasesOf(r.receipt)
})

test('fail closed: a passing exit with no runner receipt is a failure, not an attestation', () => {
  const { wt, main, tip } = mergedTree('#!/usr/bin/env bash\nexit 0\n')
  const files = JSON.stringify(['tests/a.test.ts'])
  const r = runTree(wt, ['tree', '--main', main, '--tip', tip, '--files', files, '--test-only'])
  assert.equal(r.status, 1, r.stdout)
  const result = parseTreeResult(r.receipt ?? '')
  assert.equal(result?.ok, false)
})
