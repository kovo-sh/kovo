/**
 * The gate typecheck's check-tsc-budget half (incremental-tsc.mts `gateTscBudgetVerdict`) on a tsc-clean tree:
 * an unreadable compiler identity or a wall-time-only overrun is no verdict on the tree (pre-enqueue `inconclusive`,
 * gate CLI exit INFRA_FAULT_EXIT); only a real budget violation (memory growth) refuses the branch with reason `tsc`.
 * Drives the real `checkMergedTree` (spawn seam faked at the compiler) and the real `incremental-tsc.mts --gate` CLI
 * against a scratch tree whose `node_modules/typescript/bin/tsc` is a loopback fake.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'

import { TSC_BIN } from '../scripts/lib/incremental-tsc.mts'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { noCpuLimit } from '../scripts/lib/pre-enqueue-test-cpu.mts'
import { checkMergedTree } from '../scripts/lib/pre-enqueue-tree-check.mts'

const CLI = resolve('scripts/lib/incremental-tsc.mts')
const MAIN = 'a'.repeat(40)
const stats = (selected: number, deferredBuild: number, selection: string) => ({
  elapsedMs: 1,
  selected,
  deferredBuild,
  selection,
})
const diagnostics = (memoryKb: number, totalSec: number) =>
  `Files: 10\nLines: 2828601\nMemory used: ${memoryKb}K\nTotal time: ${totalSec}s\n`
const CLEAN = diagnostics(1_000_000, 3)
const SLOW_HOST = diagnostics(1_000_000, 500)
const MEMORY_GROWTH = diagnostics(9_000_000, 3)

/** A scratch tree with tsconfig + a fake compiler; `version: null` leaves the compiler identity unreadable. */
function scratchTree(version: string | null, output: string): string {
  const wt = mkdtempSync(join(tmpdir(), 'kovo-tsc-budget-'))
  writeFileSync(join(wt, 'tsconfig.json'), '{}\n')
  const bin = join(wt, TSC_BIN)
  mkdirSync(dirname(bin), { recursive: true })
  writeFileSync(bin, `process.stdout.write(${JSON.stringify(output)})\n`)
  if (version !== null)
    writeFileSync(join(dirname(bin), '..', 'package.json'), JSON.stringify({ version }))
  return wt
}

function preEnqueue(version: string | null, output: string) {
  const wt = scratchTree(version, output)
  try {
    const spawn = (cmd: string, args: string[]): SpawnSyncReturns<string> => {
      assert.ok(
        args.includes(TSC_BIN),
        `only the compiler is spawned, got ${cmd} ${args.join(' ')}`,
      )
      return { pid: 1, output: [], stdout: output, stderr: '', status: 0, signal: null }
    }
    return checkMergedTree(wt, { main: MAIN, changedFiles: [] }, stats, {
      git: () => ({ code: 0, stdout: '', stderr: '' }),
      spawnSync: spawn,
      env: { ...process.env, KOVO_NO_TSC_CACHE: '1' },
      tests: [],
      cpuLimitOf: noCpuLimit,
      shard: { kind: 'tsc-and-tests', checksPassed: () => {} },
    })
  } finally {
    rmSync(wt, { recursive: true, force: true })
  }
}

function gateCli(version: string | null, output: string) {
  const wt = scratchTree(version, output)
  try {
    return spawnSync(process.execPath, [CLI, '--gate'], {
      cwd: wt,
      env: { ...process.env, KOVO_NO_TSC_CACHE: '1', NODE_TEST_CONTEXT: '' },
      encoding: 'utf8',
    })
  } finally {
    rmSync(wt, { recursive: true, force: true })
  }
}

test('pre-enqueue: a clean, in-budget gate typecheck passes', () => {
  const r = preEnqueue('5.9.0', CLEAN)
  assert.equal(r.kind, 'conclusive')
  assert.equal(r.kind === 'conclusive' && r.value.ok, true)
})

test('pre-enqueue: an unreadable compiler identity is inconclusive, never a tsc refusal', () => {
  const r = preEnqueue(null, CLEAN)
  assert.equal(r.kind, 'inconclusive', JSON.stringify(r))
  assert.match(r.kind === 'inconclusive' ? r.detail : '', /no known checker count/)
})

test('pre-enqueue: a wall-time-only overrun is inconclusive, never a tsc refusal', () => {
  const r = preEnqueue('5.9.0', SLOW_HOST)
  assert.equal(r.kind, 'inconclusive', JSON.stringify(r))
  assert.match(r.kind === 'inconclusive' ? r.detail : '', /totalTimeSec=500/)
})

test('pre-enqueue: a memory-budget violation still refuses the branch with reason tsc', () => {
  const r = preEnqueue('5.9.0', MEMORY_GROWTH)
  assert.equal(r.kind, 'conclusive')
  const v = r.kind === 'conclusive' ? r.value : null
  assert.equal(v?.ok, false)
  assert.equal(v && !v.ok ? v.reason : null, 'tsc')
  assert.match(v && !v.ok ? v.firstError : '', /memoryUsedKb=9000000K/)
})

test('gate CLI (real process): unjudged runs exit INFRA_FAULT_EXIT, over-budget exits 1, clean exits 0', () => {
  const cases: [string | null, string, number][] = [
    ['5.9.0', CLEAN, 0],
    [null, CLEAN, INFRA_FAULT_EXIT],
    ['5.9.0', SLOW_HOST, INFRA_FAULT_EXIT],
    ['5.9.0', MEMORY_GROWTH, 1],
  ]
  for (const [version, output, status] of cases) {
    const r = gateCli(version, output)
    assert.equal(r.status, status, `version=${version} ${output}\n${r.stderr}`)
  }
})
