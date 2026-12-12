/**
 * Compose-lab boot physical ceilings (`src/server/core/budgets/run-safety-budgets-lab.ts`): registered through the
 * canonical `run-safety-budgets.ts` registry, positive finite bounds, mux window ordering, and no-arbitrary-caps
 * compliance.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  DEFAULT_BASELINE_REL,
  EMPTY_BASELINE,
  loadBaseline,
  runArbitraryCapsCheck,
  scanArbitraryCapsSource,
} from '../scripts/check-no-arbitrary-caps.ts'
import * as labBudgets from '../src/server/core/budgets/run-safety-budgets-lab.ts'
import * as registry from '../src/server/run-safety-budgets.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const LAB_EXPORTS = Object.entries(labBudgets)
const LAB_FILES = new Set([
  'src/server/core/budgets/run-safety-budgets-lab.ts',
  'src/server/run-safety-budgets.ts',
])

test('every lab ceiling is re-exported unchanged from the canonical run-safety-budgets registry', () => {
  assert.equal(LAB_EXPORTS.length, 8)
  const registryExports = new Map(Object.entries(registry))
  for (const [name, value] of LAB_EXPORTS)
    assert.equal(registryExports.get(name), value, `${name} missing from registry`)
})

test('every lab ceiling is a positive finite safe integer', () => {
  for (const [name, value] of LAB_EXPORTS) {
    assert.equal(typeof value, 'number', name)
    assert.ok(Number.isSafeInteger(value) && value > 0, `${name}=${String(value)}`)
  }
})

test('stdio mux ceilings nest: MAX_FRAME < WINDOW < TOTAL_BUFFER', () => {
  const {
    LAB_STDIO_MUX_MAX_FRAME_BYTES,
    LAB_STDIO_MUX_WINDOW_BYTES,
    LAB_STDIO_MUX_TOTAL_BUFFER_BYTES,
  } = labBudgets
  assert.ok(LAB_STDIO_MUX_MAX_FRAME_BYTES < LAB_STDIO_MUX_WINDOW_BYTES)
  assert.ok(LAB_STDIO_MUX_WINDOW_BYTES < LAB_STDIO_MUX_TOTAL_BUFFER_BYTES)
  // The whole-mux buffer sizes the relay `--memory`, so it must fit inside one lab container's memory ceiling.
  assert.ok(LAB_STDIO_MUX_TOTAL_BUFFER_BYTES < labBudgets.MAX_LAB_CONTAINER_MEMORY_BYTES)
})

test('only the pids / NanoCpus ceilings lack a physical unit token (they rely on kovo-cap: physical annotations)', () => {
  // Scanned outside the exempt budget directory, a bare declaration of each name is flagged unless it carries a unit.
  const source = LAB_EXPORTS.map(([name]) => `export const ${name} = 1`).join('\n')
  const hits = scanArbitraryCapsSource(source, { serverRel: 'engine/lab-boot.ts' }).hits
  const flagged = new Set(hits.map(h => h.line))
  const flaggedNames = new Set(
    LAB_EXPORTS.filter((_, i) => flagged.has(i + 1)).map(([name]) => name),
  )
  assert.deepEqual([...flaggedNames].sort(), [
    'MAX_LAB_CONTAINER_NANO_CPUS',
    'MAX_LAB_CONTAINER_PIDS',
  ])
})

test('check-no-arbitrary-caps reports no violations in the lab budget module or the registry', () => {
  const report = runArbitraryCapsCheck(
    REPO_ROOT,
    loadBaseline(resolve(REPO_ROOT, DEFAULT_BASELINE_REL)) ?? EMPTY_BASELINE,
  )
  const labViolations = report.violations.filter(v => LAB_FILES.has(v.file))
  assert.deepEqual(labViolations, [])
  assert.deepEqual(
    report.hits.filter(h => LAB_FILES.has(h.file)),
    [],
  )
})
