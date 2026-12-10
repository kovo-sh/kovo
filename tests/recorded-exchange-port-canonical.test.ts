/**
 * Recorded-exchange core port: `core/ports/recorded-exchange.ts` is the canonical, dependency-free home of the wire
 * record type, the duplicate-JSON-key scanner, and the role-effect readback field table. Pins (1) the core effect-field
 * table stays key-total against the kernel's `RoleDefiningEffectKind` union and value-equal to the verify projection's
 * table, (2) the legacy compiler barrels re-export the same scanner identity, and (3) the live engine/lead importers
 * read the core port instead of a legacy compiler / live-verifier module.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import type { RoleDefiningEffectKind } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  DEFAULT_EFFECT_FIELD,
  hasDuplicateJsonKey,
} from '../src/server/core/ports/recorded-exchange.ts'
import { DEFAULT_EFFECT_FIELD as PROJECTION_EFFECT_FIELD } from '../src/server/verify/inline/role-premise-projection.ts'
import { hasDuplicateJsonKey as legacyHasDuplicateJsonKey } from '../src/server/trace-proof-compiler.ts'

type CoreEffectKind = keyof typeof DEFAULT_EFFECT_FIELD
// Compile-time key totality in both directions against the kernel union.
const coreCoversKernel: Readonly<Record<RoleDefiningEffectKind, string>> = DEFAULT_EFFECT_FIELD
const kernelCoversCore: readonly RoleDefiningEffectKind[] = Object.keys(
  DEFAULT_EFFECT_FIELD,
) as CoreEffectKind[]

test('core effect-field table is key-total vs the kernel union and equals the verify projection', () => {
  assert.equal(Object.isFrozen(DEFAULT_EFFECT_FIELD), true)
  assert.deepEqual(kernelCoversCore.toSorted(), Object.keys(coreCoversKernel).toSorted())
  assert.deepEqual({ ...DEFAULT_EFFECT_FIELD }, { ...PROJECTION_EFFECT_FIELD })
  const fields = Object.values(DEFAULT_EFFECT_FIELD)
  assert.equal(new Set(fields).size, fields.length, 'inverse map field -> kind must be unambiguous')
})

test('legacy compiler barrel re-exports the core duplicate-key scanner', () => {
  assert.equal(legacyHasDuplicateJsonKey, hasDuplicateJsonKey)
  assert.equal(hasDuplicateJsonKey('{"a":1,"a":2}'), true)
  assert.equal(hasDuplicateJsonKey('{"a":1,"b":2}'), false)
})

test('live engine and lead importers read the core recorded-exchange port', () => {
  const live = [
    'src/server/engine/exchange-custody-helpers.ts',
    'src/server/engine/live-role-denial-ledger.ts',
    'src/server/engine/live-seam-helpers.ts',
    'src/server/verify/leads/rejection-tap.ts',
  ]
  for (const file of live) {
    const src = readFileSync(new URL(`../${file}`, import.meta.url), 'utf8')
    const imports = src.split('\n').filter(l => l.startsWith('import') || l.startsWith('} from'))
    assert.ok(
      imports.some(l => l.includes('core/ports/recorded-exchange.ts')),
      `${file} imports the core port`,
    )
    for (const legacy of ['trace-proof-compiler', 'live-tenancy-verifier.ts']) {
      assert.ok(!imports.some(l => l.includes(legacy)), `${file} must not import ${legacy}`)
    }
  }
})
