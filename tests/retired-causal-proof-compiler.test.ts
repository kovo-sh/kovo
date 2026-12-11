/**
 * The host Auto-DAG elaborator (`causal-proof-compiler.ts` + its `composite-autodag.ts` wrapper) was only reachable
 * through `CompositeVerifyOptions.autoDagAugmenter`, which no production caller ever set, and its edges-only boundary
 * (`enforceAutoDagEdgesOnly`) guarded nothing else (BL-DELETE-CAUSAL-PROOF-COMPILER). Composite receipts verify only
 * their worker-cited edges plus the in-kernel supplemental inference. This guard pins that the modules, the option,
 * and the guard stay deleted, and that the retired identifiers are semantic-regex tombstones (preflight scans
 * `src/server/**` against them).
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  DEFAULT_BASELINE_REL,
  loadRatchet,
  scanSemanticSource,
} from '../scripts/check-no-semantic-regex.ts'
import type { CompositeVerifyOptions } from '../src/server/composite-receipt.ts'
import * as conversionGuards from '../src/server/kernel/support/conversion-guards.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')

const DELETED_MODULES = [
  'src/server/causal-proof-compiler.ts',
  'src/server/composite-autodag.ts',
] as const

const RETIRED_IDENTIFIERS = [
  'autoDagAugmenter',
  'augmentCompositeReceiptWithAutoDag',
  'compileCausalChainFromTranscript',
  'enforceAutoDagEdgesOnly',
] as const

// Compile-time pin: re-adding the option to CompositeVerifyOptions fails `tsc` (tests/ is type-checked).
type AugmenterOptionAbsent = 'autoDagAugmenter' extends keyof CompositeVerifyOptions ? false : true
const augmenterOptionAbsent: AugmenterOptionAbsent = true

test('deleted Auto-DAG elaborator modules stay deleted', async () => {
  for (const rel of DELETED_MODULES) {
    await assert.rejects(
      import(pathToFileURL(join(REPO_ROOT, rel)).href),
      { code: 'ERR_MODULE_NOT_FOUND' },
      `${rel} must not be resurrected`,
    )
  }
})

test('verifyCompositeReceipt exposes no augmenter hook and conversion guards drop the edges-only boundary', () => {
  assert.equal(augmenterOptionAbsent, true)
  assert.equal(Object.hasOwn(conversionGuards, 'enforceAutoDagEdgesOnly'), false)
})

test('retired Auto-DAG identifiers are absolute semantic-regex tombstones and a reintroduction is flagged', () => {
  const ratchet = loadRatchet(join(REPO_ROOT, DEFAULT_BASELINE_REL))
  assert.ok(ratchet, 'semantic-regex ratchet must load')
  const tombstoned = new Set(ratchet.tombstones.map(t => t.identifier))
  for (const id of RETIRED_IDENTIFIERS) assert.ok(tombstoned.has(id), `${id} must be tombstoned`)

  const reintroduced = [
    'export interface Opts { autoDagAugmenter?: unknown }',
    'export function enforceAutoDagEdgesOnly() { return null }',
    'export const c = compileCausalChainFromTranscript',
  ].join('\n')
  const { tombstones } = scanSemanticSource(reintroduced, {
    rel: 'synthetic.ts',
    tombstones: ratchet.tombstones,
  })
  assert.deepEqual(
    tombstones.map(t => t.line),
    [1, 2, 3],
    'each reintroduced retired identifier is a TOMBSTONE violation',
  )
})
