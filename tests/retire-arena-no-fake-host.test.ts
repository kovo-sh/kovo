/**
 * Retired arena fake host guard (RETIRE-ARENA-FAKE-HOST): the in-process shadow host (`createKovoScanRuntime` and
 * its `src/server/app/kovo-scan-runtime-*.ts` siblings) is gone, and every arena cell, script and test drives the
 * production `Execution` spine (`runCell` / `createInProcessExecutionSeam`, `tests/helpers/seam-scan-runtime.ts`).
 *
 *   - `src/server/app/` holds zero `kovo-scan-runtime*.ts` modules;
 *   - no module under `src/`, `scripts/`, `tests/` or `worker/` imports an `app/kovo-scan-runtime*` path (resolved or
 *     dangling). The runtime PORT `core/ports/kovo-scan-runtime.ts` is the production contract and stays.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { extractResolvedImports, loadResolverConfig, toPosix } from '../scripts/lib/ts-imports.ts'

const root = resolve(fileURLToPath(import.meta.url), '../..')
const config = loadResolverConfig(root)
const FAKE_HOST_EDGE = 'app/kovo-scan-runtime'
const SOURCE_EXT = /\.(?:[cm]?ts|tsx|[cm]?js)$/
const SKIP_DIRS = new Set(['node_modules', 'dist', 'coverage', '.kovo'])

function sourceFiles(dirRel: string): string[] {
  return readdirSync(join(root, dirRel), { withFileTypes: true, recursive: true })
    .filter(e => e.isFile() && SOURCE_EXT.test(e.name) && !e.name.endsWith('.d.ts'))
    .map(e => toPosix(relative(root, join(e.parentPath, e.name))))
    .filter(rel => !rel.split('/').some(seg => SKIP_DIRS.has(seg)))
}

describe('retired arena fake host', () => {
  it('src/server/app holds zero kovo-scan-runtime modules', () => {
    const left = readdirSync(join(root, 'src/server/app')).filter(n =>
      n.startsWith('kovo-scan-runtime'),
    )
    assert.deepEqual(left, [])
  })

  it('no src / scripts / tests / worker module imports an app/kovo-scan-runtime path', () => {
    const offenders: string[] = []
    let scanned = 0
    for (const dir of ['src', 'scripts', 'tests', 'worker']) {
      for (const file of sourceFiles(dir)) {
        scanned += 1
        for (const edge of extractResolvedImports(file, config)) {
          const target = edge.resolved ?? edge.specifier
          if (target.includes(FAKE_HOST_EDGE)) offenders.push(`${file} -> ${edge.specifier}`)
        }
      }
    }
    assert.ok(scanned > 1000, `scanned ${scanned} modules`)
    assert.deepEqual(offenders, [])
  })
})
