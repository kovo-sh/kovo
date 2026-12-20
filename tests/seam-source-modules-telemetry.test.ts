/**
 * Production `source_modules` telemetry: the live seam bridge reports `source_modules=<inspected>/<total>` from the
 * run's `repo-files.txt` projection instead of `0/0`, while the coverage ledger stays unseeded (no module ever gates
 * completion).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { RuntimeSandboxExecResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSourceModulesTelemetry } from '../src/server/engine/coding-swarm/coordinator-coverage-facts.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

function makeRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w0f-repo-'))
  mkdirSync(join(dir, 'src'), { recursive: true })
  writeFileSync(join(dir, 'src', 'server.js'), 'export const a = 1\nexport const b = 2\n')
  writeFileSync(join(dir, 'src', 'routes.js'), 'export const r = []\n')
  writeFileSync(join(dir, 'package.json'), '{"name":"fixture"}\n')
  return dir
}

describe('live seam bridge: read-only source_modules telemetry', () => {
  it('white-box run reports repo-files counts, tracks reads, and never seeds a gating module', async () => {
    const repoDir = makeRepo()
    const rt = await createSeamScanRuntime({ target: 'http://127.0.0.1:9', repoDir })
    try {
      const before = rt.getCoverageSummary().sourceModules
      assert.ok(before.total >= 3, `total=${before.total}`)
      assert.equal(before.inspected, 0)
      assert.equal(rt.counters()['coding_swarm.source_modules.telemetry_bound'], 1)

      assert.ok(rt.repo)
      await rt.repo.readSlice('src/server.js', 1, 1)
      await rt.repo.readSlice('src/server.js', 2, 2)
      const after = rt.getCoverageSummary().sourceModules
      assert.equal(after.total, before.total)
      assert.equal(after.inspected, 1)

      // Zero completion gating: the ledger holds no module, so gatingModules() has nothing to owe.
      assert.equal(rt.coverage.exportSnapshot().sourceModules.length, 0)
      assert.equal(rt.coverage.getSummary().sourceModules.total, 0)
      assert.deepEqual(after.uninspected, [])
    } finally {
      await rt.dispose()
      rmSync(repoDir, { recursive: true, force: true })
    }
  })

  it('black-box run binds no telemetry and stays 0/0', async () => {
    const rt = await createSeamScanRuntime({ target: 'http://127.0.0.1:9' })
    try {
      const s = rt.getCoverageSummary().sourceModules
      assert.deepEqual([s.inspected, s.total], [0, 0])
      assert.equal(rt.counters()['coding_swarm.source_modules.telemetry_bound'], undefined)
    } finally {
      await rt.dispose()
    }
  })

  it('workspace shell reads count by repo-relative suffix; failed reads do not', async () => {
    const t = createSourceModulesTelemetry(['src/a.ts', 'src/b.ts', ''], () => {})
    let exitCode = 0
    const sandbox = {
      execBash: async (): Promise<RuntimeSandboxExecResult> => ({
        exitCode,
        stdout: '',
        stderr: '',
        timedOut: false,
      }),
    }
    const wrapped = t.observeSandbox({ sandbox }).sandbox
    assert.ok(wrapped)
    await wrapped.execBash({ command: 'cat /repos/app/src/a.ts' })
    exitCode = 1
    await wrapped.execBash({ command: 'cat src/b.ts' })
    assert.deepEqual(t.progress(), { inspected: 1, total: 2, dirsTouched: 1, dirsTotal: 1 })
    t.dispose()
  })
})
