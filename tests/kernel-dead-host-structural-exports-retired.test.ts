/**
 * Retired prod-dead confirmation-kernel exports stay deleted (BL-TRIM-COMPOSITE-HOST-AND-STRUCTURAL-DIFF): the
 * host-origin / persistence-gate helpers of `kernel/receipts/composite-host.ts` and the worker-digest / single-pair
 * wrappers of `kernel/support/structural-diff.ts` had no production caller (only test-facing re-exports). No module
 * under `src/server/kernel/` may export them again, and both files keep exactly their live surface.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import * as compositeHost from '../src/server/kernel/receipts/composite-host.ts'
import * as structuralDiff from '../src/server/kernel/support/structural-diff.ts'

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
  test('composite-host and structural-diff keep exactly their live runtime exports', () => {
    assert.deepEqual(Object.keys(compositeHost).sort(), ['normalizeMethodToken'])
    assert.deepEqual(Object.keys(structuralDiff).sort(), [
      'MAX_STRUCTURAL_NORMALIZE_BYTES',
      'assessStructuralDifferential',
      'normalizeStructuralTokens',
    ])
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
