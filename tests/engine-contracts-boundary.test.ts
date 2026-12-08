/**
 * C38 W3-S0 leaf extraction boundary: surviving production modules must not import any `option7-*` module, so the
 * Wave 3 engine cutover can delete them without breaking these callers. The shared contracts they need live in
 * `engine/engine-contracts.ts` / `engine/live-graph-types.ts`, and `option7-types.ts` keeps re-exporting them
 * (same runtime identity) until the cutover deletes it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, it } from 'node:test'

import * as contracts from '../src/server/engine/engine-contracts.ts'
import * as option7Types from '../src/server/engine/option7-types.ts'

const ROOT = resolve(import.meta.dirname, '..')

const DECOUPLED_MODULES = [
  'src/server/orchestration/run-session-pre-swarm.ts',
  'src/server/orchestration/run-session-plane1-verify.ts',
  'src/server/app/compose/compose-run.ts',
  'src/server/engine/live-egress.ts',
  'src/server/engine/engine-contracts.ts',
  'src/server/engine/live-graph-types.ts',
] as const

/** Every static/dynamic import or re-export specifier in a TS source (module specifiers only, not prose). */
function importSpecifiers(source: string): string[] {
  const out: string[] = []
  const re =
    /(?:^|\n)\s*(?:import|export)\b[^'"]*?\bfrom\s+['"]([^'"]+)['"]|\bimport\(\s*['"]([^'"]+)['"]\s*\)/g
  for (const m of source.matchAll(re)) out.push(m[1] ?? m[2])
  return out
}

describe('engine-contracts boundary (C38 W3-S0)', () => {
  for (const rel of DECOUPLED_MODULES) {
    it(`${rel} has zero option7-* imports`, () => {
      const specs = importSpecifiers(readFileSync(resolve(ROOT, rel), 'utf8'))
      assert.ok(specs.length > 0, `${rel}: expected at least one import specifier`)
      const coupled = specs.filter(s => /(?:^|\/)option7-[^/]*$/.test(s))
      assert.deepEqual(coupled, [], `${rel} still imports option7-* modules`)
    })
  }

  it('scripts/cli.ts imports seed-surface directly, not through the engine barrel', () => {
    const specs = importSpecifiers(readFileSync(resolve(ROOT, 'scripts/cli.ts'), 'utf8'))
    assert.ok(specs.includes('../src/server/engine/seed-surface.ts'))
    assert.ok(!specs.includes('../src/server/engine/index.ts'))
  })

  it('option7-types re-exports the moved runtime helpers with identical identity', () => {
    assert.equal(option7Types.attachRawCapture, contracts.attachRawCapture)
    assert.equal(option7Types.getRawCapture, contracts.getRawCapture)
    assert.equal(option7Types.isPreSwarmHandle, contracts.isPreSwarmHandle)
    const res = { status: 200, exchangeId: 'x1' }
    const raw = { body: '{}', headers: {} }
    option7Types.attachRawCapture(res, raw)
    assert.equal(contracts.getRawCapture(res), raw)
  })
})
