/**
 * Retired prod-dead confirmation-kernel exports stay deleted (BL-TRIM-COMPOSITE-HOST-AND-STRUCTURAL-DIFF): the
 * host-origin / persistence-gate helpers of `kernel/receipts/composite-host.ts` and the worker-digest / single-pair
 * wrappers of `kernel/support/structural-diff.ts` had no production caller (only test-facing re-exports). No module
 * under `src/server/kernel/` may export them again; the zero-caller structural-diff core was deleted by DJ-BL6-S3 and the
 * zero-caller composite-host module (`normalizeMethodToken`) by DJ-BL6-S3B.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RETIRED_EXPORTS = [
  'inspectCompositeHostOrigin',
  'resolveAgentProofPersistenceGate',
  'resolveVerifiedProofTerminal',
  'selectCitedReceiptExchange',
  'evaluateWorkerStructuralDiff',
  'computeWorkerVisibleBodyDigest',
  'structuralDiff',
  'structuralDiffNormalized',
  'assessStructuralEquivalence',
  'assessStructuralDifferential',
  'normalizeStructuralTokens',
  'normalizeMethodToken',
] as const

function kernelModules(rel: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(join(root, rel), { withFileTypes: true })) {
    const child = `${rel}/${entry.name}`
    if (entry.isDirectory()) out.push(...kernelModules(child))
    else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) out.push(child)
  }
  return out
}

describe('retired dead composite-host / structural-diff kernel exports', () => {
  test('composite-host and structural-diff stay deleted', () => {
    assert.equal(existsSync(join(root, 'src/server/kernel/receipts/composite-host.ts')), false)
    assert.equal(existsSync(join(root, 'src/server/kernel/support/structural-diff.ts')), false)
  })

  test('no module under src/server/kernel/ exports a retired symbol', async () => {
    const files = kernelModules('src/server/kernel')
    assert.ok(files.length > 20, `expected the kernel tree, saw ${files.length} files`)
    const offenders: string[] = []
    for (const rel of files) {
      const mod = (await import(pathToFileURL(join(root, rel)).href)) as Record<string, unknown>
      for (const name of RETIRED_EXPORTS)
        if (Object.hasOwn(mod, name)) offenders.push(`${rel}::${name}`)
    }
    assert.deepEqual(offenders, [])
  })
})
