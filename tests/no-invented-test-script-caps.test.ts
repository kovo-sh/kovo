/**
 * Pins `scripts/static-invariants/no-invented-test-script-caps.mts` (BAN-ARBITRARY-CAPS c) on synthetic sources:
 * it rejects the deleted anti-bloat cage shapes (byte / token / LOC constants, raw `.split('\n').length` ceilings,
 * uncalibrated wall-clock ceilings) and accepts the platform bedrock, registered-budget imports, calibrated
 * `checkPerfBudget` calls, floors, and clock-freshness checks. Pure parse, no repo walk.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import ts from 'typescript-v6'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import {
  type CapHit,
  invariant,
  scanInventedCaps,
} from '../scripts/static-invariants/no-invented-test-script-caps.mts'

const scan = (rel: string, src: string): CapHit[] =>
  scanInventedCaps(
    rel,
    ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS),
  )
const rules = (rel: string, src: string): string[] => scan(rel, src).map(h => `${h.rule} ${h.text}`)

const TEST = 'tests/helpers/synthetic-caps.ts'
const INVARIANT = 'scripts/static-invariants/synthetic-rule.mts'

describe('no-invented-test-script-caps rejects invented cages', () => {
  test('anti-bloat constant names in tests and scripts', () => {
    assert.deepEqual(
      rules(TEST, 'const CORE_BYTE_BUDGET = 3000\nconst ERROR_CARD_MAX_TOKENS = 384\n'),
      ['CAP-NAME CORE_BYTE_BUDGET', 'CAP-NAME ERROR_CARD_MAX_TOKENS'],
    )
    assert.deepEqual(rules(INVARIANT, 'const FACADE_LINE_CEILING = 750\n'), [
      'CAP-NAME FACADE_LINE_CEILING',
    ])
    assert.deepEqual(rules(TEST, 'export const RUN_CHUNK_MAX_BYTES = 480_000\n'), [
      'CAP-NAME RUN_CHUNK_MAX_BYTES',
    ])
  })

  test('raw LOC ceilings: asserted upper bounds and exceeding if-guards, direct or through a const', () => {
    assert.deepEqual(rules(TEST, "assert.ok(src.split('\\n').length <= 600)\n"), [
      "LOC-CEILING src.split('\\n').length <= 600",
    ])
    assert.deepEqual(
      rules(
        INVARIANT,
        'const n = read(f).trimEnd().split(/\\r?\\n/).length\nif (n > 4050) out.push(f)\n',
      ),
      ['LOC-CEILING n > 4050'],
    )
  })

  test('raw elapsed-time ceilings: assert, reversed comparison, and expect matchers', () => {
    const src = [
      'const t0 = performance.now()',
      'const elapsedMs = performance.now() - t0',
      'assert.ok(elapsedMs < 2000)',
      'assert(2000 >= Math.round(Date.now() - t0))',
      'expect(elapsedMs).toBeLessThan(2000)',
      'const cpu = process.cpuUsage(base)',
      'assert.ok(cpu.user / 1000 < 500)',
      '',
    ].join('\n')
    assert.deepEqual(rules(TEST, src), [
      'WALL-CLOCK-CEILING elapsedMs < 2000',
      'WALL-CLOCK-CEILING 2000 >= Math.round(Date.now() - t0)',
      'WALL-CLOCK-CEILING expect(elapsedMs).toBeLessThan(2000)',
      'WALL-CLOCK-CEILING cpu.user / 1000 < 500',
    ])
  })

  test('a destructured thread CPU-time delta (the 2000 ms scan bound that failed unrelated merge branches)', () => {
    const src = [
      'const started = process.threadCpuUsage()',
      'const found = scanTree(ROOT)',
      'const { user, system: sys } = process.threadCpuUsage(started)',
      'const scanMs = Math.round((user + sys) / 1000)',
      "assert.ok(scanMs < 2000, 'the scan stays parser-only')",
      'const { length } = found',
      'assert.ok(length < 2000)',
      '',
    ].join('\n')
    assert.deepEqual(rules(TEST, src), ['WALL-CLOCK-CEILING scanMs < 2000'])

    // The raw-text prefilter lets the same shape through to the parse.
    const root = mkdtempSync(join(tmpdir(), 'kovo-caps-cpu-'))
    try {
      mkdirSync(join(root, 'tests'))
      writeFileSync(join(root, 'tests/scan.test.ts'), src)
      const violations = invariant.check(createRepoContext(root))
      assert.ok(
        violations.some(v => v.includes('WALL-CLOCK-CEILING `scanMs < 2000`')),
        violations.join('\n'),
      )
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

describe('no-invented-test-script-caps accepts bedrock and structural checks', () => {
  test('platform bedrock, registered-budget imports and calibrated perf budgets', () => {
    const src = [
      "import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'",
      "import * as lab from '../src/server/core/budgets/run-safety-budgets-lab.ts'",
      'const MAX_AGENTS_MD_BYTES = 22 * 1024',
      'const EXEC_ARG_MAX_BYTES = 2 * 1024 * 1024',
      'const MAX_SKILL_READ_LINES = 800',
      'const BODY_MAX_BYTES = BROKER_RESPONSE_BODY_HARD_MAX_BYTES + 1',
      'const SQL_MAX_BYTES = lab.DB_PLANT_READ_SQL_MAX_BYTES',
      "assert.ok(doc.split('\\n').length <= MAX_SKILL_READ_LINES)",
      'const t0 = performance.now()',
      "checkPerfBudget({ name: 'parse', observedMs: performance.now() - t0, budgetMs: 50 })",
      '',
    ].join('\n')
    assert.deepEqual(rules(TEST, src), [])
  })

  test('floors, clock freshness and polling deadlines are not ceilings', () => {
    const src = [
      "assert.ok(yaml.split('\\n').length > 7000)",
      "assert.ok(txt.split('\\n').length >= 5)",
      'const nowSec = Math.floor(Date.now() / 1000)',
      'assert.ok(Math.abs(stamp - nowSec) <= 2)',
      'const started = Date.now()',
      'assert.ok(Date.now() - started >= 50)',
      'while (Date.now() - started < 5000) await tick()',
      '',
    ].join('\n')
    assert.deepEqual(rules(TEST, src), [])
  })

  test('scripts outside static-invariants keep unit-suffixed names and LOC math', () => {
    const src = "const SCAN_TIMEOUT_MAX_MS = 900_000\nif (text.split('\\n').length > 800) warn()\n"
    assert.deepEqual(rules('scripts/report.mts', src), [])
    assert.deepEqual(rules('src/server/x.ts', 'const CORE_BYTE_BUDGET = 1\n'), [])
  })

  test('a kovo-cap annotation is carried on the hit; only listed ids exempt, and an unused id is stale', () => {
    const [hit] = scan(
      TEST,
      'const DRAIN_MS = 1_500\nconst t = Date.now()\n// kovo-cap: timer-contract:OOB_DRAIN_CANCELLED_ROUND\n' +
        'assert.ok(Date.now() - t < DRAIN_MS / 2)\n',
    )
    assert.equal(hit?.guardId, 'timer-contract:OOB_DRAIN_CANCELLED_ROUND')

    const root = mkdtempSync(join(tmpdir(), 'kovo-caps-'))
    try {
      const file = join(root, 'tests/helpers/only.ts')
      mkdirSync(dirname(file), { recursive: true })
      writeFileSync(file, '// kovo-cap: timer-contract:UNLISTED\nconst CORE_BYTE_BUDGET = 1\n')
      mkdirSync(join(root, 'scripts'))
      const violations = invariant.check(createRepoContext(root))
      assert.ok(
        violations.some(v => v.includes('CAP-NAME `CORE_BYTE_BUDGET`')),
        violations.join('\n'),
      )
      assert.ok(
        violations.some(v => v.includes('stale SHRINK_ONLY_GUARD_IDS')),
        violations.join('\n'),
      )
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
