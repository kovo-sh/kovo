/**
 * `shardVerdict` (pre-enqueue-tree-result.mts), the fanout's per-shard attestation: a receipt is a pass only when it
 * attests exactly its handed files (and, on shard 1's checks half, a typecheck it ran). Every unattested condition
 * keeps the leading `did not attest its complete check` text and names itself.
 *
 * Regression: shard 1's `tree --checks-only` half is handed no suites, and its green receipt carried no `ran` list, so
 * every started fanout whose checks passed ended `no_verdict`. The real producer (`checkMergedTree` with the
 * checks-only shard, compiler faked at the spawn seam; and the memo-hit path through `memoCheckMergedTree`) now
 * attests `ran: []`, which `shardVerdict` accepts as an exact cover of its zero handed files.
 */
import assert from 'node:assert/strict'
import type { SpawnSyncReturns } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'

import { TSC_BIN } from '../scripts/lib/incremental-tsc.mts'
import { conclusive, type InfraVerdict } from '../scripts/lib/merge-infra-verdict.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { noCpuLimit } from '../scripts/lib/pre-enqueue-test-cpu.mts'
import { checkMergedTree } from '../scripts/lib/pre-enqueue-tree-check.mts'
import { memoCheckMergedTree } from '../scripts/lib/pre-enqueue-tree-memo.mts'
import { RESULT_MARKER, shardVerdict } from '../scripts/lib/pre-enqueue-tree-result.mts'

const MAIN = 'a'.repeat(40)
const FILES = ['tests/a.test.ts', 'tests/b.test.ts']
const LEAD = 'pre-enqueue: shard on node-1 did not attest its complete check'
const stats = (selected: number, deferredBuild: number, selection: string) => ({
  elapsedMs: 1,
  selected,
  deferredBuild,
  selection,
})
const line = (receipt: Record<string, unknown>) =>
  `${RESULT_MARKER}${JSON.stringify({ ok: true, tsc: 'ok', ...stats(2, 0, 'x'), ...receipt })}\n`

function detail(r: InfraVerdict<PreEnqueueResult>): string {
  assert.equal(r.kind, 'inconclusive', JSON.stringify(r))
  assert.ok(r.kind === 'inconclusive')
  assert.equal(r.fault, 'no_verdict')
  assert.ok(r.detail.startsWith(LEAD), r.detail)
  return r.detail.slice(LEAD.length)
}

test('skipped receipt: no verdict, named skipped', () => {
  const r = shardVerdict(0, line({ ran: FILES, skipped: 'docs' }), 'node-1', FILES, true)
  assert.equal(detail(r), ': skipped')
})

test('checks shard whose tsc was skipped as a test shard: named tsc_skipped_on_check_shard', () => {
  const r = shardVerdict(0, line({ tsc: 'skipped:shard', ran: [] }), 'node-1', [], false)
  assert.equal(detail(r), ': tsc_skipped_on_check_shard')
  // A test-only shard legitimately skips tsc.
  const t = shardVerdict(0, line({ tsc: 'skipped:shard', ran: FILES }), 'node-1', FILES, true)
  assert.equal(t.kind, 'conclusive')
})

test('receipt without a ran list: named no_ran_list', () => {
  const r = shardVerdict(0, line({}), 'node-1', FILES, true)
  assert.equal(detail(r), ': no_ran_list')
})

test('receipt not an exact cover of its handed files: counts and the first offending path', () => {
  const missing = shardVerdict(0, line({ ran: [FILES[1]] }), 'node-1', FILES, true)
  assert.equal(detail(missing), `: cover_mismatch missing=1 extra=0 first=${FILES[0]}`)
  const extra = shardVerdict(0, line({ ran: [...FILES, 'tests/z.test.ts'] }), 'node-1', FILES, true)
  assert.equal(detail(extra), ': cover_mismatch missing=0 extra=1 first=tests/z.test.ts')
  const twice = shardVerdict(0, line({ ran: [...FILES, FILES[0]] }), 'node-1', FILES, true)
  assert.equal(detail(twice), `: cover_mismatch missing=0 extra=1 first=${FILES[0]}`)
})

test('an exact cover passes; a conclusive failure passes through unchanged', () => {
  assert.equal(shardVerdict(0, line({ ran: FILES }), 'node-1', FILES, true).kind, 'conclusive')
  const fail = `${RESULT_MARKER}${JSON.stringify({
    ok: false,
    reason: 'fast-test',
    detail: 'boom',
    failedFiles: [FILES[0]],
    firstError: 'boom',
    ...stats(2, 0, 'x'),
  })}\n`
  const r = shardVerdict(1, fail, 'node-1', FILES, true)
  assert.ok(r.kind === 'conclusive' && !r.value.ok)
})

/** A scratch tree whose compiler is a loopback fake printing a clean, in-budget run. */
function scratchTree(): string {
  const wt = mkdtempSync(join(tmpdir(), 'kovo-shard-attest-'))
  writeFileSync(join(wt, 'tsconfig.json'), '{}\n')
  const bin = join(wt, TSC_BIN)
  mkdirSync(dirname(bin), { recursive: true })
  writeFileSync(bin, '')
  writeFileSync(join(dirname(bin), '..', 'package.json'), JSON.stringify({ version: '5.9.0' }))
  return wt
}
const CLEAN_TSC = 'Files: 10\nLines: 2828601\nMemory used: 1000000K\nTotal time: 3s\n'
const spawn = (cmd: string, args: string[]): SpawnSyncReturns<string> => {
  assert.ok(args.includes(TSC_BIN), `only the compiler is spawned, got ${cmd} ${args.join(' ')}`)
  return { pid: 1, output: [], stdout: CLEAN_TSC, stderr: '', status: 0, signal: null }
}
const checksOnlyDeps = (checksPassed: (tsc: string) => void) => ({
  git: () => ({ code: 0, stdout: '', stderr: '' }),
  spawnSync: spawn,
  env: { ...process.env, KOVO_NO_TSC_CACHE: '1' },
  tests: [] as string[],
  cpuLimitOf: noCpuLimit,
  shard: { kind: 'tsc-and-tests' as const, checksPassed },
})
/** The remote-gate log of shard 1's checks half: its receipt line, as the coordinator reads it. */
const receiptLog = (r: InfraVerdict<PreEnqueueResult>) => {
  assert.ok(r.kind === 'conclusive' && r.value.ok, JSON.stringify(r))
  return { status: 0, log: `${RESULT_MARKER}${JSON.stringify(r.value)}\n` }
}

test('regression: the real checks-only producer (memo miss) attests ran=[], a pass for shard 1', () => {
  const wt = scratchTree()
  try {
    const passed: string[] = []
    const r = checkMergedTree(wt, { main: MAIN, changedFiles: [] }, stats, {
      ...checksOnlyDeps(tsc => void passed.push(tsc)),
    })
    assert.deepEqual(passed, ['ok'], 'the checks half reported its typecheck')
    const { status, log } = receiptLog(r)
    const v = shardVerdict(status, log, 'node-1', [], false)
    assert.equal(v.kind, 'conclusive', JSON.stringify(v))
    assert.ok(v.kind === 'conclusive' && v.value.ok && v.value.tsc === 'ok')
    assert.deepEqual(v.kind === 'conclusive' && v.value.ok ? v.value.ran : null, [])
    // The attestation stays exact: the same receipt does not cover suites it was never handed.
    assert.match(
      detail(shardVerdict(status, log, 'node-1', FILES, false)),
      /cover_mismatch missing=2/,
    )
  } finally {
    rmSync(wt, { recursive: true, force: true })
  }
})

test('regression: the real checks-only producer on a tsc memo hit attests ran=[], a pass for shard 1', () => {
  const wt = scratchTree()
  try {
    const seams = {
      open: () => ({ tree: 't', hit: () => true, pass: () => undefined }),
      check: checkMergedTree,
      statics: () => conclusive(null),
    } as unknown as NonNullable<Parameters<typeof memoCheckMergedTree>[4]>
    const r = memoCheckMergedTree(
      wt,
      { main: MAIN, changedFiles: [] },
      stats,
      checksOnlyDeps(() => undefined),
      seams,
    )
    const { status, log } = receiptLog(r)
    const v = shardVerdict(status, log, 'node-1', [], false)
    assert.equal(v.kind, 'conclusive', JSON.stringify(v))
    assert.ok(v.kind === 'conclusive' && v.value.ok && v.value.tsc === 'memo-hit')
  } finally {
    rmSync(wt, { recursive: true, force: true })
  }
})
