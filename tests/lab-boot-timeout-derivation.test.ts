// Regression pin: the whole-boot `startRunLab` deadline derives from the operator's lab budgets, so a build the
// per-build `buildTimeoutMs` still allows is never aborted by a fixed outer boot timeout.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  DEFAULT_LAB_BUILD_TIMEOUT_MS,
  DEFAULT_LAB_HEALTH_TIMEOUT_MS,
  LAB_BOOT_OVERHEAD_MS,
  labBootTimeoutMs,
} from '../src/server/lab-runner.ts'

test(
  'lab boot deadline covers every declared build plus health and boot overhead',
  { timeout: 5_000 },
  () => {
    assert.equal(
      labBootTimeoutMs({}),
      DEFAULT_LAB_BUILD_TIMEOUT_MS + DEFAULT_LAB_HEALTH_TIMEOUT_MS + LAB_BOOT_OVERHEAD_MS,
    )
    const longBuild = labBootTimeoutMs({ buildTimeoutMs: 15 * 60_000, healthTimeoutMs: 180_000 })
    assert.equal(longBuild, 15 * 60_000 + 180_000 + LAB_BOOT_OVERHEAD_MS)
    assert.ok(longBuild > 15 * 60_000, 'boot deadline outlasts the configured per-build deadline')
    const stack = labBootTimeoutMs({
      buildTimeoutMs: 200_000,
      services: [{ name: 'api' }, { name: 'worker' }, { name: 'db', image: 'postgres:16' }],
    })
    assert.equal(stack, 3 * 200_000 + DEFAULT_LAB_HEALTH_TIMEOUT_MS + LAB_BOOT_OVERHEAD_MS)
  },
)

test(
  'startRunLab derives its boot signal from labConfig instead of a literal timeout',
  { timeout: 5_000 },
  () => {
    const src = readFileSync(new URL('../src/server/app/rpc/lab.ts', import.meta.url), 'utf8')
    assert.match(src, /AbortSignal\.timeout\(labBootTimeoutMs\(project\.labConfig\)\)/)
    assert.doesNotMatch(src, /AbortSignal\.timeout\(\s*\d[\d_]*\s*\)/)
  },
)
