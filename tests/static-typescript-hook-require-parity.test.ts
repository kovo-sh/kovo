/**
 * The shared-program preload replaces `typescript-v6` for a whole warm test process. `require()` and `import` must hand
 * out one object there, as they do for the real package.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import test from 'node:test'

const REPO = resolve(import.meta.dirname, '..')

const PROBE = `
import { createRequire } from 'node:module'
import ts from 'typescript-v6'
const required = createRequire(import.meta.url)('typescript-v6')
console.log(JSON.stringify({ same: required === ts, version: required.version }))
`

const probe = (...flags: readonly string[]): unknown => {
  const child = spawnSync(process.execPath, [...flags, '--input-type=module', '--eval', PROBE], {
    cwd: REPO,
    encoding: 'utf8',
  })
  assert.equal(child.status, 0, child.stderr)
  return JSON.parse(child.stdout)
}

test('require() and import share one compiler under the shared-program preload, as without it', () => {
  const plain = probe()
  assert.equal((plain as { same: boolean }).same, true)
  assert.deepEqual(probe('--import', './scripts/lib/fast-test-shared-program-hook.mts'), plain)
})
