/**
 * The live seam bridge reports the coverage ledger's own `source_modules` summary: the retired `repo-files.txt`
 * telemetry overlay is gone, so a white-box run reports the bind-time seeded modules (`bindSeamCoverage`) and binds no
 * `coding_swarm.source_modules.*` counter, while source reads still reach the ledger's read seams untouched.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

function makeRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w0f-repo-'))
  mkdirSync(join(dir, 'src'), { recursive: true })
  writeFileSync(join(dir, 'src', 'server.js'), 'export const a = 1\nexport const b = 2\n')
  writeFileSync(join(dir, 'src', 'routes.js'), 'export const r = []\n')
  writeFileSync(join(dir, 'package.json'), '{"name":"fixture"}\n')
  return dir
}

describe('live seam bridge: ledger-attested source_modules summary', () => {
  it('white-box run passes the ledger summary through unchanged (no telemetry overlay)', async () => {
    const repoDir = makeRepo()
    const rt = await createSeamScanRuntime({ target: 'http://127.0.0.1:9', repoDir })
    try {
      assert.ok(rt.repo)
      await rt.repo.readSlice('src/server.js', 1, 1)
      const s = rt.getCoverageSummary().sourceModules
      assert.deepEqual(s, rt.coverage.getSummary().sourceModules)
      // `package.json` is no source module; `src/server.js` was read.
      assert.deepEqual([s.inspected, s.total, s.dirsTouched, s.dirsTotal], [1, 2, 1, 1])
      assert.deepEqual(s.untouchedDirs, [])
      const counters = Object.keys(rt.counters())
      assert.deepEqual(
        counters.filter(k => k.startsWith('coding_swarm.source_modules.')),
        [],
      )
    } finally {
      await rt.dispose()
      rmSync(repoDir, { recursive: true, force: true })
    }
  })

  it('black-box run stays 0/0', async () => {
    const rt = await createSeamScanRuntime({ target: 'http://127.0.0.1:9' })
    try {
      const s = rt.getCoverageSummary().sourceModules
      assert.deepEqual([s.inspected, s.total], [0, 0])
    } finally {
      await rt.dispose()
    }
  })

  it('the telemetry overlay module is retired', () => {
    const dir = join(import.meta.dirname, '..', 'src', 'server', 'engine', 'coding-swarm')
    assert.ok(!existsSync(join(dir, 'coordinator-coverage-facts.ts')))
  })
})
