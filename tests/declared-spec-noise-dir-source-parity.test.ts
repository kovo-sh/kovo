/**
 * Declared-spec source parity: the in-memory (`files`, snapshot) source must prune the same fixture / mock / doc-build
 * noise directories as the disk walk (`root`) and the enumerated path list (`listed`), so a spec under `__fixtures__`
 * never becomes a repo-declared endpoint on one path only.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import {
  DECLARED_SPEC_ROUTE_IR_BUDGET,
  NOISE_DIRS,
  readRouteIRPaths,
  selectRouteIRFiles,
  walkRouteIRFiles,
} from '../src/server/discovery/route-ir/walker.ts'

const FIXTURE_SPEC = [
  'openapi: 3.0.3',
  'paths:',
  '  /pets:',
  '    get:',
  '      responses: {}',
  '',
].join('\n')
const SERVED_SPEC = [
  'openapi: 3.0.3',
  'paths:',
  '  /orders:',
  '    get:',
  '      responses: {}',
  '',
].join('\n')

function withTree(files: ReadonlyMap<string, string>, fn: (root: string) => void): void {
  const root = mkdtempSync(join(tmpdir(), 'declared-spec-noise-'))
  try {
    for (const [rel, content] of files) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), content)
    }
    fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const asSourceFiles = (entries: Iterable<readonly [string, string]>) =>
  [...entries].map(([path, content]) => ({ path, content }))

const recordKeys = (
  records: readonly { readonly opKey: string; readonly sourceFile: string }[],
): string[] => records.map(r => `${r.opKey} @ ${r.sourceFile}`).sort()

describe('declared-spec noise-dir source parity', () => {
  for (const noise of [...NOISE_DIRS].sort()) {
    it(`in-memory selection prunes ${noise} like the disk walk and the listed read`, () => {
      const files = new Map([
        [`test/${noise}/petstore.yaml`, FIXTURE_SPEC],
        ['api/openapi.yaml', SERVED_SPEC],
      ])
      withTree(files, root => {
        const disk = walkRouteIRFiles(root, 'declared_spec', DECLARED_SPEC_ROUTE_IR_BUDGET)
        const listed = readRouteIRPaths(
          root,
          files.keys(),
          'declared_spec',
          DECLARED_SPEC_ROUTE_IR_BUDGET,
        )
        const memory = selectRouteIRFiles(
          asSourceFiles(files),
          'declared_spec',
          DECLARED_SPEC_ROUTE_IR_BUDGET,
        )
        // Clean twin: the non-noise spec is retained on every path.
        assert.deepEqual(
          disk.files.map(f => f.path),
          ['api/openapi.yaml'],
        )
        assert.deepEqual(
          listed.files.map(f => f.path),
          ['api/openapi.yaml'],
        )
        assert.deepEqual(
          memory.files.map(f => f.path),
          disk.files.map(f => f.path),
        )
      })
    })
  }

  it('extractDeclaredRouteIR yields the same records from a files source as from a root source', () => {
    const files = new Map([
      ['test/__fixtures__/petstore.yaml', FIXTURE_SPEC],
      ['api/openapi.yaml', SERVED_SPEC],
    ])
    withTree(files, root => {
      const fromRoot = extractDeclaredRouteIR({ source: { kind: 'root', root }, signal: null })
      const fromFiles = extractDeclaredRouteIR({
        source: { kind: 'files', files: asSourceFiles(files) },
        signal: null,
      })
      assert.ok(
        fromRoot.records.length > 0,
        'clean twin: the non-fixture spec yields records on the disk walk',
      )
      assert.deepEqual(recordKeys(fromFiles.records), recordKeys(fromRoot.records))
    })
  })
})
