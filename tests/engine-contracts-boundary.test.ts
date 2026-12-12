/**
 * C38 W3-S0 leaf extraction boundary: surviving production modules must not import any `option7-*` module, so the
 * Wave 3 engine cutover can delete them without breaking these callers. The shared contracts they need live in
 * `engine/engine-contracts.ts` / `engine/live-graph-types.ts`.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, it } from 'node:test'

import { parseCliArgs } from '../scripts/lib/cli-args.ts'

const ROOT = resolve(import.meta.dirname, '..')

const DECOUPLED_MODULES = [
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

  it('retired seed-surface ablation stays deleted (superseded by --report <path>)', () => {
    assert.equal(existsSync(resolve(ROOT, 'src/server/engine/seed-surface.ts')), false)
    const specs = importSpecifiers(readFileSync(resolve(ROOT, 'scripts/cli.ts'), 'utf8'))
    assert.ok(
      !specs.some(s => s.endsWith('/seed-surface.ts')),
      'scripts/cli.ts must not import seed-surface',
    )
    assert.ok(
      !specs.includes('../src/server/engine/index.ts'),
      'scripts/cli.ts must not import the engine barrel',
    )
    for (const flag of ['--seed-surface', '--seed-surface-only']) {
      assert.throws(
        () => parseCliArgs(['scan', '--origin', 'http://127.0.0.1:4733', flag, 'seeds.json']),
        /Unknown CLI flag/,
      )
    }
    assert.ok(
      parseCliArgs([
        'scan',
        '--origin',
        'http://127.0.0.1:4733',
        '--report',
        'r.sarif',
      ]).reportPath?.endsWith('r.sarif'),
    )
  })
})
