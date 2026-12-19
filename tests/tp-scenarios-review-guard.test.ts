/**
 * R3-05 TP scenario recall guard (C103): an FP-tightening kernel diff cannot silently drop an `active` TP scenario
 * (`tests/parity/tp-scenarios/`). The TP scenario parity suite rides the same three kernel guards as the parity pin:
 *   1. worker preflight (`scripts/lib/preflight-test-select.ts`, real CLI process) pins it at priority 0 on any
 *      kernel-oracle edit, even past an exhausted budget;
 *   2. the kernel fast guard (`runKernelFastGuard`, real `node --test` processes) fails on a TP regression;
 *   3. the R3-05 reviewer brief names it beside the parity pin and asks about `active` promotions.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  KERNEL_GUARD_SUITES,
  TP_SCENARIOS_PARITY_SUITE,
  runKernelFastGuard,
} from '../scripts/lib/pre-enqueue-static-ratchets.mts'
import type { PreflightTestSelection } from '../scripts/lib/preflight-test-select.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
/** The untyped legacy `.mjs` reviewer module, loaded the way its own suite loads it. */
const { buildKernelReviewPrompt } = (await import(
  new URL('../scripts/lib/kovo-dispatch-kernel-review.mjs', import.meta.url).href
)) as { buildKernelReviewPrompt: (c: Record<string, unknown>) => string }
const SELECTOR = join(REPO, 'scripts/lib/preflight-test-select.ts')
const PARITY_PIN = 'tests/kernel-parity-pin.test.ts'
const ORACLE = 'src/server/kernel/oracles/tenancy.ts'
const passingSuite = "import test from 'node:test'\ntest('ok', () => {})\n"
const failingSuite =
  "import test from 'node:test'\nimport assert from 'node:assert/strict'\n" +
  "test('active TP still confirms', () => assert.fail('active TP regressed: vulnerable transcript rejected'))\n"
/** Gate registry stand-in: no kernel-guard static check, so the guard runs only the suites. */
const GATE_STUB =
  '#!/usr/bin/env bash\n[[ "$1 $2" == "--print-static-checks --with-unwired" ]] || exit 2\n' +
  'printf "unwired-export ratchet\\tnode\\tscripts/check-unwired.ts\\n"\n'

function fixture(t: TestContext, files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'r305-tp-scenarios-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

function preflight(root: string, changed: string, budgetMs: number): PreflightTestSelection {
  const args = [
    '--root',
    root,
    '--changed',
    changed,
    '--jobs',
    '1',
    '--budget-ms',
    String(budgetMs),
  ]
  const r = spawnSync(process.execPath, [SELECTOR, ...args], {
    encoding: 'utf8',
    env: { ...process.env, KOVO_FAST_TEST_TIMINGS: 'off' },
  })
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout) as PreflightTestSelection
}

test('the TP scenario parity suite is the tracked registry suite and a kernel fast-guard suite', () => {
  assert.equal(TP_SCENARIOS_PARITY_SUITE, 'tests/tp-scenarios-parity.test.ts')
  const r = spawnSync('git', ['-C', REPO, 'ls-files', '--error-unmatch', TP_SCENARIOS_PARITY_SUITE])
  assert.equal(r.status, 0, `${TP_SCENARIOS_PARITY_SUITE} is tracked`)
  assert.ok(KERNEL_GUARD_SUITES.includes(TP_SCENARIOS_PARITY_SUITE))
  assert.ok(KERNEL_GUARD_SUITES.includes(PARITY_PIN))
})

test('worker preflight pins the TP scenario parity suite on a kernel-oracle edit, never on an unrelated one', t => {
  const root = fixture(t, {
    [ORACLE]: 'export const verdict = 1\n',
    'src/util.ts': 'export const util = 1\n',
    [PARITY_PIN]: passingSuite,
    [TP_SCENARIOS_PARITY_SUITE]: passingSuite,
    'tests/oracle.test.ts': `import { verdict } from '../${ORACLE}'\nvoid verdict\n`,
    'tests/util.test.ts': "import { util } from '../src/util.ts'\nvoid util\n",
  })
  const tight = preflight(root, ORACLE, 1)
  assert.equal(tight.mode, 'scoped', tight.reason)
  assert.deepEqual(
    tight.selectedTests,
    [PARITY_PIN, TP_SCENARIOS_PARITY_SUITE],
    'pinned past the budget',
  )
  assert.deepEqual(tight.deferredTests, ['tests/oracle.test.ts'])
  assert.equal(tight.hopsByTest[TP_SCENARIOS_PARITY_SUITE], 0)
  assert.match(tight.reason, /tp-scenarios-parity\.test\.ts/)

  const plain = preflight(root, 'src/util.ts', 60_000)
  assert.deepEqual(plain.selectedTests, ['tests/util.test.ts'])
})

test('the kernel fast guard fails on a TP scenario regression and passes once the registry is green', t => {
  const files = {
    'scripts/worker-gate.sh': GATE_STUB,
    [PARITY_PIN]: passingSuite,
    [TP_SCENARIOS_PARITY_SUITE]: failingSuite,
  }
  const wt = fixture(t, files)
  chmodSync(join(wt, 'scripts/worker-gate.sh'), 0o755)
  const failed = runKernelFastGuard(wt, 'main', { ...process.env }, spawnSync)
  assert.equal(failed.kind, 'fail', JSON.stringify(failed))
  if (failed.kind !== 'fail') return
  assert.equal(failed.failure.reason, 'fast-test')
  assert.match(failed.failure.detail, /== tests\/tp-scenarios-parity\.test\.ts/)
  assert.doesNotMatch(failed.failure.detail, /== tests\/kernel-parity-pin\.test\.ts/)

  writeFileSync(join(wt, TP_SCENARIOS_PARITY_SUITE), passingSuite)
  const passed = runKernelFastGuard(wt, 'main', { ...process.env }, spawnSync)
  assert.deepEqual(passed, { kind: 'pass', checks: 0, suites: 2 })
})

test('the R3-05 reviewer brief requires the TP scenario suite beside the parity pin and asks about promotions', () => {
  const prompt = buildKernelReviewPrompt({
    stream: 'kern',
    branch: 'agents/kern',
    kernelFiles: [ORACLE],
    fixesTrailers: ['TP-CORPUS-TDD-LOOP'],
  })
  const line = prompt
    .split('\n')
    .find(l => l.includes(`\`${TP_SCENARIOS_PARITY_SUITE}\` must pass beside`))
  assert.ok(line, 'explicit TP scenario line')
  assert.match(line, /tests\/kernel-parity-pin\.test\.ts/)
  assert.match(line, /0 active TP regressions/)
  assert.match(prompt, /0 clean-twin FPs/)
  assert.match(prompt, /promotes any non-`active` case to `active`/)
  assert.match(
    prompt,
    /node --test [^`]*tests\/tp-scenarios-parity\.test\.ts/,
    'pre-exit checklist runs it',
  )
})
