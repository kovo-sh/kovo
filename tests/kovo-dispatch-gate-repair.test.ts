/**
 * Hermetic $0 tests for `scripts/lib/kovo-dispatch-gate-repair.mts`: every `GateRepairDecision` branch, fail-closed
 * escalation order, gate/TAP log parsing, and the repair brief passing the real dispatcher brief lint
 * (`lintDispatchJobs`, `scripts/check-worker-brief.mjs`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  type AutoRepairDecision,
  type GateFailureInput,
  type GatePhaseFailure,
  classifyGateFailure,
  isRepairableTestPath,
  parseFailedGatePhases,
  parseFailingTestFilesFromGateLog,
  renderBoundedRepairBrief,
  unclassifiedBounceRepair,
} from '../scripts/lib/kovo-dispatch-gate-repair.mts'
import { classifyGatePhases, parseFailedPhases } from '../scripts/lib/merge-gate-phases.mts'

const { lintDispatchJobs } = (await import(
  new URL('../scripts/check-worker-brief.mjs', import.meta.url).href
)) as {
  lintDispatchJobs(
    jobs: { stream: string; promptFile: string }[],
    options: { isClaudeJob: () => boolean; readFile: (path: string) => string },
  ): {
    ok: boolean
    jobs: { status: string; executionContext: boolean; findings: { id: string }[] }[]
  }
}

const BASE: GateFailureInput = {
  conflictFiles: [],
  failingTestFiles: [],
  failedPhases: [],
  isRedLock: false,
  isR305ReviewRejection: false,
  touchesKernel: false,
  priorRepairRounds: 0,
}
const classify = (over: Partial<GateFailureInput>) => classifyGateFailure({ ...BASE, ...over })
const reasonOf = (over: Partial<GateFailureInput>) => {
  const d = classify(over)
  assert.equal(d.kind, 'escalate')
  return d.kind === 'escalate' ? d.reason : null
}

describe('classifyGateFailure', () => {
  test('1..2 failing test files get exactly one repair round', () => {
    assert.deepEqual(
      classify({ failingTestFiles: ['tests/b.test.ts', 'tests/a.test.mts', 'tests/b.test.ts'] }),
      {
        kind: 'auto_repair',
        maxRounds: 1,
        round: 1,
        failingTests: ['tests/a.test.mts', 'tests/b.test.ts'],
        typecheckErrors: [],
        requiresKernelReview: false,
        reason: 'bounded_unit_test_failure',
      },
    )
  })

  test('touchesKernel or a kernel-fence test carries the R3-05 requirement', () => {
    const k = classify({ failingTestFiles: ['tests/a.test.ts'], touchesKernel: true })
    assert.equal(k.kind === 'auto_repair' && k.requiresKernelReview, true)
    for (const f of ['tests/parity/x.test.ts', 'tests/kernel-parity-pin.test.ts']) {
      const d = classify({ failingTestFiles: [f] })
      assert.equal(d.kind === 'auto_repair' && d.requiresKernelReview, true, f)
    }
  })

  test('red lock, R3-05 rejection and a spent round escalate with zero retries, before anything else', () => {
    const repairable = { failingTestFiles: ['tests/a.test.ts'] }
    assert.equal(
      reasonOf({ ...repairable, isRedLock: true, isR305ReviewRejection: true }),
      'red_main_lock',
    )
    assert.equal(
      reasonOf({ ...repairable, isR305ReviewRejection: true, priorRepairRounds: 1 }),
      'r305_review_rejected',
    )
    assert.equal(reasonOf({ ...repairable, priorRepairRounds: 1 }), 'round_budget_exhausted')
    assert.equal(reasonOf({ ...repairable, priorRepairRounds: 4 }), 'round_budget_exhausted')
    assert.equal(
      reasonOf({ conflictFiles: ['scripts/kernel-manifest.json'], isRedLock: true }),
      'red_main_lock',
    )
  })

  test('conflicts only in regenerated artifacts auto-regenerate; any other conflict escalates', () => {
    assert.deepEqual(
      classify({
        conflictFiles: ['scripts/kernel-manifest.json', 'scripts/fast-test-timings.json'],
      }),
      {
        kind: 'auto_regenerate',
        files: ['scripts/fast-test-timings.json', 'scripts/kernel-manifest.json'],
        reason: 'generated_artifact_conflict',
      },
    )
    const mixed = classify({ conflictFiles: ['scripts/fast-test-timings.json', 'src/server/a.ts'] })
    assert.equal(mixed.kind, 'escalate')
    assert.equal(mixed.kind === 'escalate' && mixed.reason, 'non_test_failure')
    assert.match(mixed.kind === 'escalate' ? mixed.detail : '', /src\/server\/a\.ts/)
    assert.equal(
      reasonOf({ conflictFiles: ['./scripts/kernel-manifest.json'] }),
      'non_test_failure',
    )
    assert.equal(
      reasonOf({ conflictFiles: ['tests/a.test.ts'], failingTestFiles: ['tests/a.test.ts'] }),
      'non_test_failure',
    )
  })

  test('more failing tests than the bound escalates; the bound is configurable', () => {
    const three = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts']
    assert.equal(reasonOf({ failingTestFiles: three }), 'too_many_failing_tests')
    assert.equal(classify({ failingTestFiles: three, maxFailingTests: 3 }).kind, 'auto_repair')
    assert.equal(
      reasonOf({ failingTestFiles: three.slice(0, 2), maxFailingTests: 1 }),
      'too_many_failing_tests',
    )
  })

  test('non-test failing paths and an empty failure escalate', () => {
    assert.equal(reasonOf({ failingTestFiles: ['src/server/a.ts'] }), 'non_test_failure')
    assert.equal(reasonOf({ failingTestFiles: ['tests/../src/a.test.ts'] }), 'non_test_failure')
    assert.equal(reasonOf({ failingTestFiles: ['tests/a.test.cjs'] }), 'non_test_failure')
    assert.equal(reasonOf({}), 'unknown_gate_failure')
  })

  test('invalid counts throw instead of guessing', () => {
    assert.throws(() => classify({ priorRepairRounds: -1 }), RangeError)
    assert.throws(() => classify({ priorRepairRounds: 0.5 }), RangeError)
    assert.throws(() => classify({ maxFailingTests: 0 }), RangeError)
    assert.throws(() => classify({ maxFailingTests: Number.NaN }), RangeError)
  })
})

const tsc = (file: string, line = 1): GatePhaseFailure => ({
  kind: 'typecheck',
  locations: [{ file, line, col: 2, code: 'TS2339' }],
})

describe('classifyGateFailure: failed gate phases', () => {
  test('a typecheck confined to 1..2 files gets the bounded round; kernel paths keep R3-05', () => {
    const d = classify({ failedPhases: [tsc('src/a.ts'), tsc('src/a.ts', 9)] })
    assert.equal(d.kind, 'auto_repair')
    assert.equal(d.kind === 'auto_repair' && d.reason, 'bounded_typecheck_failure')
    assert.deepEqual(d.kind === 'auto_repair' && d.failingTests, [])
    assert.equal(d.kind === 'auto_repair' && d.typecheckErrors.length, 2)
    assert.equal(d.kind === 'auto_repair' && d.requiresKernelReview, false)
    const k = classify({ failedPhases: [tsc('src/server/kernel/x.ts')] })
    assert.equal(k.kind === 'auto_repair' && k.requiresKernelReview, true)
  })

  test('test files and typecheck files share one bound', () => {
    const over = { failingTestFiles: ['tests/a.test.ts'], failedPhases: [tsc('tests/a.test.ts')] }
    assert.equal(classify(over).kind, 'auto_repair')
    const three = { ...over, failedPhases: [tsc('src/b.ts'), tsc('src/c.ts')] }
    assert.equal(reasonOf(three), 'too_many_failing_tests')
    assert.equal(classify({ ...three, maxFailingTests: 3 }).kind, 'auto_repair')
  })

  test('static checks escalate with their name and files, before any repairable failure', () => {
    const d = classify({
      failingTestFiles: ['tests/a.test.ts'],
      failedPhases: [
        tsc('src/a.ts'),
        { kind: 'static', check: 'Neon-only agent docs', files: ['AGENTS.md'] },
      ],
    })
    assert.equal(d.kind, 'escalate')
    assert.equal(d.kind === 'escalate' && d.reason, 'static_check_failed')
    assert.equal(
      d.kind === 'escalate' && d.detail,
      'static check "Neon-only agent docs" failed (files: AGENTS.md)',
    )
    assert.equal(
      reasonOf({
        failedPhases: [{ kind: 'static', check: 'x', files: [] }],
        isRedLock: true,
      }),
      'red_main_lock',
    )
  })

  test('unlocated or out-of-repo typecheck and phase-only failures escalate, never unknown', () => {
    assert.equal(
      reasonOf({ failedPhases: [{ kind: 'typecheck', locations: [] }] }),
      'non_test_failure',
    )
    assert.equal(reasonOf({ failedPhases: [tsc('/abs/a.ts')] }), 'non_test_failure')
    assert.equal(reasonOf({ failedPhases: [tsc('../a.ts')] }), 'non_test_failure')
    const d = classify({ failedPhases: [{ kind: 'phase', label: 'unwired-export ratchet' }] })
    assert.equal(d.kind === 'escalate' && d.reason, 'non_test_failure')
    assert.match(d.kind === 'escalate' ? d.detail : '', /unwired-export ratchet/)
  })
})

/** worker-gate tail of the agents/plant-row-pk-custody bounce (2026-12-15): a typecheck failure in one test file. */
const TYPECHECK_GATE_LOG = [
  '== typecheck',
  "tests/db-plant-tenant-root-walk.test.ts(149,23): error TS2339: Property 'rootId' does not exist on type 'Row'.",
  'FAILED: typecheck (tsc --noEmit + check-tsc-budget.ts ceilings)',
  '== phase summary',
  '  PASS        12.1s  static checks (88/88)',
  '  FAIL        20.0s  typecheck',
  '  ABORTED      3.2s  unwired-export ratchet',
  "  KILLED       0.0s  fast behavioral suites (fail-fast after 'typecheck')",
  "worker-gate: FAILED_PHASES=typecheck; unwired-export ratchet; fast behavioral suites (fail-fast after 'typecheck')",
  '-- FAIL typecheck (last 12 log lines)',
  "   | tests/db-plant-tenant-root-walk.test.ts(149,23): error TS2339: Property 'rootId' does not exist on type 'Row'.",
  'worker-gate: FAIL (41s)',
].join('\n')

/** worker-gate tail of the agents/docs-explain-action-neon bounce (2026-12-15): the agent-docs author check. */
const AGENT_DOCS_GATE_LOG = [
  '== Neon-only agent docs',
  'AGENT_DOCS_NEON_ONLY: AGENTS.md, CLAUDE.md, and .agents/** may only be edited by Gemini Neon',
  '  73030512a: ".agents/rules/explain-action.md"',
  'FAILED: Neon-only agent docs (exit 1)',
  '== phase summary',
  '  FAIL         0.0s  static: Neon-only agent docs',
  '  PASS        19.4s  typecheck',
  'worker-gate: FAILED_PHASES=static: Neon-only agent docs',
  '-- FAIL static: Neon-only agent docs (last 12 log lines)',
  '   | AGENT_DOCS_NEON_ONLY: AGENTS.md, CLAUDE.md, and .agents/** may only be edited by Gemini Neon',
  '   |   73030512a: ".agents/rules/explain-action.md"',
  'worker-gate: FAIL (22s)',
].join('\n')

describe('parseFailedGatePhases', () => {
  test('typecheck phase carries its tsc locations; fail-fast consequences are not root causes', () => {
    assert.deepEqual(parseFailedGatePhases(TYPECHECK_GATE_LOG), [
      {
        kind: 'typecheck',
        locations: [
          { file: 'tests/db-plant-tenant-root-walk.test.ts', line: 149, col: 23, code: 'TS2339' },
        ],
      },
    ])
  })

  test('a static phase carries its check name and the concrete files its tail listed', () => {
    assert.deepEqual(parseFailedGatePhases(AGENT_DOCS_GATE_LOG), [
      {
        kind: 'static',
        check: 'Neon-only agent docs',
        files: ['.agents/rules/explain-action.md', 'AGENTS.md', 'CLAUDE.md'],
      },
    ])
  })

  test('FAILED_PHASES labels without a row still count; tsc lines outside a failed typecheck do not', () => {
    const log = [
      'src/a.ts(1,1): error TS1005: x',
      '\x1b[31mworker-gate: FAILED_PHASES=unwired-export ratchet\x1b[0m',
    ].join('\n')
    assert.deepEqual(parseFailedGatePhases(log), [
      { kind: 'phase', label: 'unwired-export ratchet' },
    ])
    assert.deepEqual(parseFailedGatePhases('FAIL tests/a.test.ts\nno phase summary'), [])
  })

  // pmr-17b72af30e52: one phase grammar (merge-gate-phases.mts `parseFailedPhases`) and one root-cause rule.
  test('a summary row without a FAILED_PHASES line names no phase (parseFailedPhases grammar)', () => {
    const row = '  FAIL           -s  preflight affected-suite selection'
    assert.deepEqual(parseFailedPhases(row), [])
    assert.deepEqual(parseFailedGatePhases(row), [])
  })

  test('only the last FAILED_PHASES line names the failed phases', () => {
    const log = [
      'worker-gate: FAILED_PHASES=static: Neon-only agent docs',
      'worker-gate: FAILED_PHASES=unwired-export ratchet',
    ].join('\n')
    assert.deepEqual(parseFailedGatePhases(log), [
      { kind: 'phase', label: 'unwired-export ratchet' },
    ])
  })

  test('an INFRA static-lane crash beside a fast-suite FAIL is collateral, as classifyGatePhases says', () => {
    const fast = 'fast behavioral suites (412 files)'
    const log = [
      '== phase summary',
      `  FAIL        88.0s  ${fast}`,
      '  INFRA        4.0s  static: function growth ratchet',
      `worker-gate: FAILED_PHASES=${fast}; static: function growth ratchet`,
      '-- INFRA static: function growth ratchet (last 12 log lines)',
      '   | lane died: scripts/check-function-growth.ts',
      'FAIL tests/a.test.ts',
      'worker-gate: FAIL (95s)',
    ].join('\n')
    assert.deepEqual(classifyGatePhases(log, { touchesKernel: false }), {
      repairable: true,
      reason: 'fast-test',
    })
    const phases = parseFailedGatePhases(log)
    assert.deepEqual(phases, [{ kind: 'phase', label: fast }])
    const d = classify({
      failingTestFiles: parseFailingTestFilesFromGateLog(log),
      failedPhases: phases,
    })
    assert.equal(d.kind, 'auto_repair')
    // Every listed phase collateral: they all stay root causes (the INFRA-only static lane escalates).
    const infraOnly = log.replace(`  FAIL        88.0s  ${fast}\n`, '').replace(`${fast}; `, '')
    assert.equal(
      reasonOf({ failedPhases: parseFailedGatePhases(infraOnly) }),
      'static_check_failed',
    )
  })
})

describe('unclassifiedBounceRepair on recorded gate logs', () => {
  const lease = ['src/server/db/plant.ts', 'tests/db-plant-tenant-root-walk.test.ts']
  const bounce = (log: string) =>
    unclassifiedBounceRepair({
      stream: 'plant-row-pk-custody',
      branch: 'agents/plant-row-pk-custody',
      lease,
      merge: { line: 'merge-train: GATE_FAILED', summary: null, logPath: 'gate.log' },
      isRedLock: false,
      touchesKernel: false,
      priorRepairRounds: 0,
      readFile: () => log,
    })

  test('the typecheck bounce becomes one bounded repair naming the test file', () => {
    const v = bounce(TYPECHECK_GATE_LOG)
    assert.equal(v.kind, 'bounded_repair')
    if (v.kind !== 'bounded_repair') return
    assert.equal(v.decision.reason, 'bounded_typecheck_failure')
    assert.match(
      v.brief,
      /## Typecheck errors\n- `tests\/db-plant-tenant-root-walk\.test\.ts\(149,23\) TS2339`/,
    )
    assert.doesNotMatch(v.brief, /node --test/)
  })

  test('the agent-docs bounce escalates static_check_failed naming the check and the file', () => {
    const v = bounce(AGENT_DOCS_GATE_LOG)
    assert.equal(v.kind, 'escalate')
    if (v.kind !== 'escalate') return
    assert.equal(v.reason, 'static_check_failed')
    assert.match(v.detail, /static check "Neon-only agent docs" failed/)
    assert.match(v.detail, /\.agents\/rules\/explain-action\.md/)
  })
})

describe('parseFailingTestFilesFromGateLog', () => {
  test('gate lines and top-level TAP verdicts, deduped and sorted', () => {
    const log = [
      '\x1b[31mFAIL tests/z.test.ts\x1b[0m',
      'FLAKE_RETRY_FAIL: tests/sub/y.test.mts',
      'TEST_FAIL tests/x.test.mjs: 1 of 3 test(s) failed: case',
      'not ok 4 - tests/w.test.js',
      'not ok 5 - tests/z.test.ts # duration_ms 12',
      '  not ok 1 - tests/indented-subtest.test.ts',
      'ok 6 - tests/passing.test.ts',
      'PASS tests/passing.test.ts:',
      'FAIL tests/../etc/a.test.ts',
      'FAIL tests/a.test.cjs',
      'see tests/mentioned.test.ts for context',
    ].join('\n')
    assert.deepEqual(parseFailingTestFilesFromGateLog(log), [
      'tests/sub/y.test.mts',
      'tests/w.test.js',
      'tests/x.test.mjs',
      'tests/z.test.ts',
    ])
    assert.deepEqual(parseFailingTestFilesFromGateLog(''), [])
  })

  test('parsed files feed the classifier directly', () => {
    const files = parseFailingTestFilesFromGateLog(
      'FAIL tests/a.test.ts\nnot ok 2 - tests/b.test.ts',
    )
    assert.equal(classify({ failingTestFiles: files }).kind, 'auto_repair')
    assert.ok(files.every(isRepairableTestPath))
  })
})

describe('renderBoundedRepairBrief', () => {
  const decisionFor = (touchesKernel: boolean): AutoRepairDecision => {
    const d = classify({ failingTestFiles: ['tests/a.test.ts', 'tests/b.test.mts'], touchesKernel })
    assert.equal(d.kind, 'auto_repair')
    return d as AutoRepairDecision
  }
  const lease = [
    'scripts/lib/kovo-dispatch-gate-repair.mts',
    'tests/kovo-dispatch-gate-repair.test.ts',
  ]
  const lint = (text: string) =>
    lintDispatchJobs([{ stream: 'repair', promptFile: 'brief.md' }], {
      isClaudeJob: () => true,
      readFile: () => text,
    })

  test('cites the failing tests and the original lease, and passes the dispatcher brief lint', () => {
    const brief = renderBoundedRepairBrief({
      stream: 's1',
      branch: 'agents/s1',
      lease,
      decision: decisionFor(false),
    })
    assert.match(brief, /round 1 of 1/)
    assert.match(brief, /^- `tests\/a\.test\.ts`$/m)
    assert.match(brief, /^- `tests\/b\.test\.mts`$/m)
    assert.match(
      brief,
      /## Strictly Scoped File Lease\n- `scripts\/lib\/kovo-dispatch-gate-repair\.mts`\n- `tests\/kovo-dispatch-gate-repair\.test\.ts`/,
    )
    assert.match(brief, /`agents\/s1`/)
    assert.doesNotMatch(brief, /R3-05/)
    const res = lint(brief)
    assert.equal(res.ok, true)
    assert.equal(res.jobs[0]!.status, 'pass')
    assert.equal(res.jobs[0]!.executionContext, true)
    assert.deepEqual(res.jobs[0]!.findings, [])
  })

  test('a kernel-touching repair keeps the R3-05 requirement and stays lint-clean', () => {
    const brief = renderBoundedRepairBrief({
      stream: 's1',
      branch: 'agents/s1',
      lease,
      decision: decisionFor(true),
    })
    assert.match(brief, /## R3-05 kernel review/)
    assert.match(brief, /`Fixes:`/)
    assert.equal(lint(brief).jobs[0]!.status, 'pass')
  })

  test('a typecheck-only repair cites its locations and stays lint-clean', () => {
    const d = classify({ failedPhases: [tsc('src/a.ts', 7)] })
    assert.equal(d.kind, 'auto_repair')
    const brief = renderBoundedRepairBrief({
      stream: 's1',
      branch: 'agents/s1',
      lease,
      decision: d as AutoRepairDecision,
    })
    assert.match(brief, /^- `src\/a\.ts\(7,2\) TS2339`$/m)
    assert.doesNotMatch(brief, /## Failing test files/)
    assert.equal(lint(brief).jobs[0]!.status, 'pass')
  })

  test('rejects an empty lease, multi-line values and non-test failing paths', () => {
    const decision = decisionFor(false)
    assert.throws(
      () => renderBoundedRepairBrief({ stream: 's', branch: 'b', lease: [], decision }),
      TypeError,
    )
    assert.throws(
      () => renderBoundedRepairBrief({ stream: 's\n## x', branch: 'b', lease, decision }),
      TypeError,
    )
    assert.throws(
      () => renderBoundedRepairBrief({ stream: 's', branch: 'b', lease: ['a`b'], decision }),
      TypeError,
    )
    const bad = { ...decision, failingTests: ['src/a.ts'] }
    assert.throws(
      () => renderBoundedRepairBrief({ stream: 's', branch: 'b', lease, decision: bad }),
      TypeError,
    )
  })
})
