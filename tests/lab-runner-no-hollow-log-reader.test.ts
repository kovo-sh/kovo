import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { test } from 'node:test'

import { LabRunner } from '../src/server/lab-runner.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

// pmr-4273566a26c4: `LabRunner.targetLogReaderFor` and the target log reader behind it landed with no production
// consumer (seam R1 hollow wiring). The reader, its `logs --timestamps` admission and its budgets stay out until a
// live consumer lands with them; SANDBOX-RULE re-admits a flag only together with its live producer.
test('no caller-less target log reader surface on LabRunner or the engine admission boundary', () => {
  assert.equal('targetLogReaderFor' in LabRunner.prototype, false)
  assert.equal(
    existsSync(new URL('../src/server/runtime/lab/target-log-reader.ts', import.meta.url)),
    false,
  )
  assert.throws(
    () => assertSandboxRuleArgv(['logs', '--timestamps', '--tail', '40', 'ctr'], 'lab'),
    /flag_not_allowlisted/,
  )
  assert.equal(assertSandboxRuleArgv(['logs', '--tail', '40', 'ctr'], 'lab'), 'logs')
})
