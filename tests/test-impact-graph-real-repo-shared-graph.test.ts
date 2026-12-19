/**
 * Reverse-import-graph test selector (`scripts/lib/test-impact.ts`) on the real repository, shared-graph lane: the
 * regex scanner is a superset of the TypeScript-parser value edges for src/**, and the reviewed dynamic-import table
 * is fresh. Both checks read ONE graph build. Graph build CPU budget and entry-point resolution:
 * `tests/test-impact-graph-real-repo.test.ts`; hermetic-fixture cases: `tests/test-impact-graph-hermetic.test.ts`.
 */
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  buildImportGraph,
  DYNAMIC_IMPORT_RESOLUTIONS,
  type ImportGraph,
} from '../scripts/lib/test-impact.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { REPO_ROOT } from './helpers/test-impact-fixture.ts'

describe('real repository', () => {
  const fastRoots = (): string[] =>
    readdirSync(join(REPO_ROOT, 'tests'))
      .filter(n => n.endsWith('.test.ts'))
      .map(n => `tests/${n}`)
  // The two read-only graph checks below share ONE build over fast suites + exact dynamic-import keys: the extra
  // roots only add reachability, so the superset check sees at least every file the fast-root graph would.
  let shared: ImportGraph | null = null
  const sharedGraph = (): ImportGraph => {
    const exact = Object.keys(DYNAMIC_IMPORT_RESOLUTIONS).filter(k => !k.endsWith('/'))
    shared ??= buildImportGraph(REPO_ROOT, [...fastRoots(), ...exact])
    return shared
  }

  test('regex scanner is a superset of TypeScript-parser value edges for every reachable src/** file', () => {
    const graph = sharedGraph()
    const config = loadResolverConfig(REPO_ROOT)
    const missing: string[] = []
    let checked = 0
    for (const [file, edges] of graph.forward) {
      if (!file.startsWith('src/') || !/\.tsx?$/.test(file)) continue
      for (const e of extractResolvedImports(file, config)) {
        if (e.kind !== 'value' || !e.isLocal || !e.resolved) continue
        checked++
        if (!edges.has(e.resolved))
          missing.push(`${file} -> ${e.resolved} (${e.syntax} '${e.specifier}')`)
      }
    }
    assert.ok(checked > 1000, `expected >1000 value edges, saw ${checked}`)
    assert.deepEqual(missing, [])
  })

  test('DYNAMIC_IMPORT_RESOLUTIONS entries are fresh and callers-kind loaders only receive literals', () => {
    const keys = Object.keys(DYNAMIC_IMPORT_RESOLUTIONS)
    const graph = sharedGraph()
    for (const key of keys) {
      const dynamic = key.endsWith('/')
        ? [...graph.dynamicFiles].some(f => f.startsWith(key))
        : graph.dynamicFiles.has(key)
      assert.ok(
        dynamic,
        `stale DYNAMIC_IMPORT_RESOLUTIONS entry (no non-literal import left): ${key}`,
      )
    }
    // `callers` loaders: every call site must pass a string literal (so the caller's path-literal edge exists).
    const nonLiteral: string[] = []
    for (const name of readdirSync(join(REPO_ROOT, 'tests'))) {
      if (!name.endsWith('.ts')) continue
      const text = readFileSync(join(REPO_ROOT, 'tests', name), 'utf8')
      for (const m of text.matchAll(/\bloadV4Module(?:<[^>]*>)?\(\s*([^)\s][^)]{0,80})/g)) {
        if (!/^['"`][^'"`$]+['"`]/.test(m[1]) && !/relPathFromRepoRoot: string/.test(m[1]))
          nonLiteral.push(`tests/${name}: ${m[1].slice(0, 40)}`)
      }
    }
    assert.deepEqual(nonLiteral, [])
  })
})
