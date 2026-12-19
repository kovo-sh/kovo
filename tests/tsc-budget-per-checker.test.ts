/**
 * The tsc memory ceiling keys on program growth, not checker parallelism (scripts/check-tsc-budget.ts): native
 * (TS >= 7) memory grows ~60 MB per `--checkers`, so every native verdict is judged at the run's own checker count;
 * legacy (TS 5/6) runs keep the absolute ceiling, and a native run with no known count fails closed.
 * Fixture diagnostics text only: no compiler is spawned.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateTscBudget,
  formatTscBudgetVerdict,
  parseTscDiagnostics,
  TSC_BUDGET_BASELINE,
  type TscCheckerRun,
} from '../scripts/check-tsc-budget.ts'

const CLI = fileURLToPath(new URL('../scripts/check-tsc-budget.ts', import.meta.url))

/** Native TS 7 `--extendedDiagnostics` block (digit-grouped memory row) from the main 2231b3fae3 measurements. */
const diag = (memoryKb: number) =>
  [
    'Files:              4,210',
    'Lines:          1,512,330',
    'Instantiations: 9,876,543',
    `Memory used:    ${memoryKb.toLocaleString('en-US')}K`,
    'Check time:        3.912s',
    'Total time:        4.611s',
  ].join('\n')

const native = (checkers: number): TscCheckerRun => ({ kind: 'native', checkers })
const judge = (memoryKb: number, run: TscCheckerRun) =>
  evaluateTscBudget(parseTscDiagnostics(diag(memoryKb)), run)

test('main at 32 checkers passes; the same memory at 4 checkers fails', () => {
  const at32 = judge(4_359_441, native(32))
  assert.equal(at32.ok, true, at32.violations.join('; '))
  assert.equal(
    formatTscBudgetVerdict(at32),
    'check-tsc-budget: PASS (memory=4359441K <= ceiling 4.9 GiB (5160000K) @ 32 checkers, ' +
      'totalTime=4.61s <= 120s, files=4210, tsLines=?)',
  )
  const at4 = judge(4_359_441, native(4))
  assert.equal(at4.ok, false)
  assert.match(at4.violations[0]!, /exceeds ceiling 4200000K \(\d+ MiB @ 4 checkers/)
})

test('every measured main reading passes at its checker count', () => {
  const measured: Array<[number, number]> = [
    [4, 2_670_976],
    [8, 3_031_591],
    [16, 3_544_551],
    [24, 3_984_035],
    [32, 4_359_441],
  ]
  for (const [checkers, memoryKb] of measured) {
    const result = judge(memoryKb, native(checkers))
    assert.equal(result.ok, true, `${checkers} checkers: ${result.violations.join('; ')}`)
  }
})

test('program growth still fails: +30% memory at a fixed checker count exceeds the ceiling', () => {
  for (const [checkers, memoryKb] of [
    [16, 3_544_551],
    [24, 3_984_035],
    [32, 4_359_441],
  ] as const) {
    const grown = judge(Math.round(memoryKb * 1.3), native(checkers))
    assert.equal(grown.ok, false, `${checkers} checkers`)
    assert.match(grown.violations[0]!, new RegExp(`@ ${checkers} checkers`))
  }
})

test('the ceiling never drops below the absolute ceiling and is never capped by checker count', () => {
  const floor = TSC_BUDGET_BASELINE.maxMemoryUsedKb
  assert.equal(judge(floor, native(1)).ok, true)
  assert.equal(judge(floor + 1, native(TSC_BUDGET_BASELINE.referenceCheckers)).ok, false)
  const at128 = judge(floor, native(128))
  const expected =
    floor + (128 - TSC_BUDGET_BASELINE.referenceCheckers) * TSC_BUDGET_BASELINE.memoryPerCheckerKb
  assert.equal(at128.memoryCeilingKb, expected)
})

test('legacy (TS < 7) runs keep the absolute ceiling', () => {
  const ceiling = TSC_BUDGET_BASELINE.maxMemoryUsedKb
  const ok = judge(ceiling, { kind: 'legacy' })
  assert.equal(ok.ok, true)
  assert.match(formatTscBudgetVerdict(ok), /@ legacy compiler/)
  assert.equal(judge(ceiling + 1, { kind: 'legacy' }).ok, false)
})

test('a native run with an invalid checker count fails closed', () => {
  for (const checkers of [0, -2, 1.5, Number.NaN]) {
    const result = judge(1_000, native(checkers))
    assert.equal(result.ok, false, String(checkers))
    assert.equal(result.memoryCeilingKb, null)
    assert.match(result.violations[0]!, /no valid checker count/)
  }
})

function cliRoot(t: TestContext, version: string): { root: string; file: (kb: number) => string } {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const root = mkdtempSync(join(base, 'tsc-budget-cli-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'node_modules/typescript'), { recursive: true })
  writeFileSync(
    join(root, 'node_modules/typescript/package.json'),
    JSON.stringify({ name: 'typescript', version }),
  )
  return {
    root,
    file: kb => {
      const path = join(root, `diag-${kb}.txt`)
      writeFileSync(path, diag(kb))
      return path
    },
  }
}

const cli = (args: string[]) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' })

test('CLI (real process): a native --from-file run is judged at its --checkers count', t => {
  const { root, file } = cliRoot(t, '7.1.1-rc')
  const pass = cli(['--from-file', file(4_359_441), '--root', root, '--checkers', '32'])
  assert.equal(pass.status, 0, pass.stderr)
  assert.match(pass.stdout, /PASS \(memory=4359441K <= ceiling 4\.9 GiB \(5160000K\) @ 32 checkers/)
  const fail = cli(['--from-file', file(4_359_441), '--root', root, '--checkers', '4'])
  assert.equal(fail.status, 1, fail.stdout)
  assert.match(fail.stderr, /check-tsc-budget: FAIL — tsc memoryUsedKb=4359441K .*@ 4 checkers/)
})

test('CLI (real process): a native run with no known checker count fails closed', t => {
  const { root, file } = cliRoot(t, '7.1.1-rc')
  const missing = cli(['--from-file', file(1_000), '--root', root])
  assert.equal(missing.status, 2, missing.stdout)
  assert.match(
    missing.stderr,
    /native TypeScript 7\.1\.1-rc run has no known checker count: pass --checkers/,
  )
  const bad = cli(['--from-file', file(1_000), '--root', root, '--checkers', 'all'])
  assert.equal(bad.status, 2, bad.stdout)
  assert.match(bad.stderr, /--checkers must be a positive integer/)
  const unreadable = cli([
    '--from-file',
    file(1_000),
    '--root',
    join(root, 'absent'),
    '--checkers',
    '4',
  ])
  assert.equal(unreadable.status, 2, unreadable.stdout)
  assert.match(unreadable.stderr, /cannot read the installed TypeScript version/)
})

test('CLI (real process): a legacy run keeps the absolute ceiling and refuses --checkers', t => {
  const { root, file } = cliRoot(t, '5.9.3')
  const ceiling = TSC_BUDGET_BASELINE.maxMemoryUsedKb
  const pass = cli(['--from-file', file(ceiling), '--root', root])
  assert.equal(pass.status, 0, pass.stderr)
  assert.match(pass.stdout, /@ legacy compiler/)
  const over = cli(['--from-file', file(ceiling + 1), '--root', root])
  assert.equal(over.status, 1, over.stdout)
  const refused = cli(['--from-file', file(ceiling), '--root', root, '--checkers', '4'])
  assert.equal(refused.status, 2, refused.stdout)
  assert.match(refused.stderr, /--checkers is native-only/)
})
