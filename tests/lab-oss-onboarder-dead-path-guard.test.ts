/**
 * Static guard: the deleted OSS hunter-factory cascade (catalog, onboarder plan/airgap/persona-plan branches) and the
 * test-only warm-pool policy key builder stay deleted.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

const ROOT = join(import.meta.dirname, '..')
const LAB_DIR = join(ROOT, 'src/server/runtime/lab')

function tsFilesUnder(dir: string): string[] {
  return readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .filter(name => name.endsWith('.ts'))
    .map(name => join(dir, name))
}

test('OSS target catalog module stays deleted', () => {
  assert.equal(existsSync(join(LAB_DIR, 'oss-target-catalog.ts')), false)
})

test('lab runtime exports none of the deleted OSS onboarding / persona-plan helpers', () => {
  const deleted = [
    'planOssLabPhases',
    'checkLabFsSentinels',
    'verifyLabAirgap',
    'ossTargetLabConfig',
    'onboardOssTarget',
    'planLabPersonas',
    'seedCommandWithPersonaPlan',
  ]
  const sources = [...tsFilesUnder(LAB_DIR), join(ROOT, 'src/server/lab-runner.ts')]
  for (const file of sources) {
    const text = readFileSync(file, 'utf8')
    for (const name of deleted) {
      assert.equal(new RegExp(`\\b${name}\\b`).test(text), false, `${name} reappeared in ${file}`)
    }
  }
})

test('runtime sandbox does not export a warm-pool policy key builder', () => {
  for (const file of tsFilesUnder(join(ROOT, 'src/server/runtime'))) {
    const text = readFileSync(file, 'utf8')
    assert.equal(
      /export\s+function\s+buildWarmPoolPolicy\b/.test(text),
      false,
      `buildWarmPoolPolicy exported from ${file}`,
    )
  }
})
