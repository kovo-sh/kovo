import assert from 'node:assert/strict'
import { executionAsyncId } from 'node:async_hooks'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'

// Proof realms bound their own microtask queue with the V8 watchdog (`prove-realm-microtasks.ts`). A
// terminated drain can stop inside Node's promise-hook bookkeeping, and the next callback-scope pop then
// aborts the whole process ("async hook stack has become corrupted"). So any process that runs proof
// realms, the test runner included, must run without promise hooks. node:test on Node 24 < 24.23
// enabled an async_hooks.createHook in every test process.

const REPO_ROOT = join(import.meta.dirname, '..')
const NODE_FLOOR = { major: 24, minor: 23 } as const

describe('proof-realm host runtime is promise-hook free', () => {
  it('a promise continuation in this test process carries no async id (no promise hooks)', async () => {
    await Promise.resolve()
    assert.equal(
      executionAsyncId(),
      0,
      `promise hooks are active under Node ${process.version}: a watchdog-terminated proof-realm drain ` +
        'would abort this process; run tests on Node >= 24.23 and never enable async_hooks.createHook',
    )
  })

  it('every verify.yml setup-node step pins Node >= 24.23', () => {
    const yml = readFileSync(join(REPO_ROOT, '.github/workflows/verify.yml'), 'utf8')
    const pins = [...yml.matchAll(/^\s*node-version:\s*'?([0-9.]+)'?\s*$/gm)].map(m => m[1]!)
    const setupSteps = yml.match(/uses:\s*actions\/setup-node@/g)?.length ?? 0
    assert.ok(setupSteps > 0, 'verify.yml has setup-node steps')
    assert.equal(
      pins.length,
      setupSteps,
      'every setup-node step pins an explicit numeric node-version',
    )
    for (const pin of pins) {
      const [major = 0, minor = 0] = pin.split('.').map(Number)
      const ok =
        major > NODE_FLOOR.major || (major === NODE_FLOOR.major && minor >= NODE_FLOOR.minor)
      assert.ok(ok, `verify.yml node-version '${pin}' is below the promise-hook-free floor 24.23`)
    }
  })
})
