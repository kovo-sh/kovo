/**
 * Discovery forbidden-edge elimination guard (Council 15 Phase 2B).
 *
 * `deterministic-engine.ts` types persona privileges with the shared `PersonaPrivilege` union instead of the kernel
 * `RoleName`; it may not import `kernel`/`orchestration` again.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import test, { describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_LAYER_MAP, loadLayerMap } from '../scripts/check-extension-footprint.ts'
import { createLayerResolver } from '../scripts/check-layer-boundaries.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'

const root = resolve(fileURLToPath(import.meta.url), '../..')
const resolver = createLayerResolver(loadLayerMap(join(root, DEFAULT_LAYER_MAP)))
const config = loadResolverConfig(root)

/** Every cross-layer import target layer (value + typeOnly) of `file`. */
function importedLayers(file: string): Set<string> {
  const fromLayer = resolver.layerOf(file)
  assert.ok(fromLayer, `${file} has no layer assignment`)
  const out = new Set<string>()
  for (const e of extractResolvedImports(file, config)) {
    if (!e.resolved || !e.isLocal) continue
    const toLayer = resolver.layerOf(e.resolved)
    if (toLayer && toLayer !== fromLayer) out.add(toLayer)
  }
  return out
}

describe('discovery -> kernel/orchestration edge elimination', () => {
  test('deterministic-engine imports no kernel/orchestration/engine/app module', () => {
    for (const file of ['src/server/discovery/detectors/deterministic-engine.ts']) {
      const upward = [...importedLayers(file)].filter(layer =>
        ['kernel', 'orchestration', 'engine', 'app'].includes(layer),
      )
      assert.deepEqual(upward, [], file)
    }
  })
})
