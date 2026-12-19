/**
 * Rung-1 loopback gate (< 5s) for the coordinator engine cutover over the PRODUCTION in-process seam runtime:
 *
 *   - `source_modules` telemetry: the live seam's read-only `repo-files.txt` telemetry
 *     (`coding_swarm.source_modules.telemetry_bound`) reaches the Root's `[host progress]` footer
 *     (`renderRootFooter`) as `source_modules=<inspected>/<total>` through the real `codingSwarmEngine`, while the
 *     coverage ledger stays unseeded (its `gatingModules()` owe nothing: telemetry never gates completion);
 *   - legacy retirements: the per-round `explore-auto-matrix-boarding.ts` module is folded into the one boarding path
 *     (`host-confirmation-boarding.ts`), and the O(N^2) re-read + rewrite `/kovo-shared/probe-coverage.jsonl` plane is
 *     gone from the shared-plane surface, its README and the session opening.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import * as boarding from '../src/server/engine/coding-swarm/host-confirmation-boarding.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { renderSharedPlaneReadme } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import * as planeSurface from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ROOT = 'coordinator'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function makeRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cutover-repo-'))
  dirs.push(dir)
  mkdirSync(join(dir, 'src'), { recursive: true })
  writeFileSync(join(dir, 'src', 'server.js'), 'export const a = 1\n')
  writeFileSync(join(dir, 'src', 'routes.js'), 'export const r = []\n')
  writeFileSync(join(dir, 'package.json'), '{"name":"fixture"}\n')
  return dir
}

let seq = 0
function reply(calls: readonly [string, unknown][]): SwarmLlmResponse {
  return {
    text: '',
    toolCalls: calls.map(([name, args]) => ({
      id: `c${++seq}`,
      type: 'function' as const,
      function: { name, arguments: JSON.stringify(args) },
    })),
    finishReason: 'tool_calls',
    usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0 },
    model: 'mock',
  }
}

function scriptedRoot() {
  const seen: { id: string; turn: number; req: SwarmLlmRequest }[] = []
  const port: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      seen.push({ id, turn, req })
      await new Promise(r => setImmediate(r))
      return turn === 0
        ? reply([['bash', { command: 'ls /kovo-scratch' }]])
        : reply([['finish_scan', { disposition: 'inconclusive', summary: 'done' }]])
    },
  }
  return { port, seen }
}

describe('coordinator engine cutover over the in-process seam (loopback)', () => {
  it('the Root footer carries repo-files telemetry as source_modules=<inspected>/<total>; no module gates', async () => {
    const srv = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{}')
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    const addr = srv.address()
    assert.ok(addr && typeof addr !== 'string')
    const target = `http://127.0.0.1:${addr.port}`
    const rt = await createSeamScanRuntime({ target, repoDir: makeRepo() })
    try {
      assert.equal(rt.counters()['coding_swarm.source_modules.telemetry_bound'], 1)
      const { total } = rt.getCoverageSummary().sourceModules
      assert.ok(total >= 3, `total=${total}`)
      assert.ok(rt.repo)
      await rt.repo.readSlice('src/server.js', 1, 1)

      const { port, seen } = scriptedRoot()
      const engineRt: SeamCodingSwarmRuntime = { ...rt, llm: port }
      await codingSwarmEngine.run(engineRt, {
        target: `${target}/`,
        budgetUsd: 50,
        concurrencyTopology: { explicitOverride: 1 },
      })
      const rootTurns = seen.filter(s => s.id === ROOT)
      assert.ok(rootTurns.length >= 2, `root turns=${rootTurns.length}`)
      const turn1 = rootTurns[1]!.req.messages.slice(rootTurns[0]!.req.messages.length)
      const footer = turn1.map(m => m.content ?? '').join('\n')
      assert.match(footer, new RegExp(`source_modules=1/${total}`), footer)

      // Telemetry only: the ledger itself still tracks no module, so nothing gates completion on it.
      assert.equal(rt.coverage.exportSnapshot().sourceModules.length, 0)
      assert.equal(rt.coverage.getSummary().sourceModules.total, 0)
      assert.deepEqual(rt.getCoverageSummary().sourceModules.uninspected, [])
    } finally {
      await rt.dispose()
      srv.closeAllConnections()
      await new Promise<void>(resolve => srv.close(() => resolve()))
    }
  })

  it('retires the legacy auto-matrix boarding module and the probe-coverage plane', () => {
    const dir = join(import.meta.dirname, '..', 'src', 'server', 'engine', 'coding-swarm')
    assert.ok(!existsSync(join(dir, 'explore-auto-matrix-boarding.ts')))
    assert.equal(typeof boarding.exploreAutoMatrixConfirmationsOf, 'function')
    assert.equal(typeof boarding.floorAutoMatrixConfirmationsOf, 'function')
    assert.equal(typeof boarding.autoRefusedThenDoneConfirmationsOf, 'function')
    assert.ok(!('appendProbeCoverage' in planeSurface))
    assert.ok(!('PROBE_COVERAGE_FILE' in planeSurface))
    assert.ok(!renderSharedPlaneReadme().includes('probe-coverage.jsonl'))
    const plane = {
      hostDir: mkdtempSync(join(tmpdir(), 'kovo-cutover-plane-')),
      mountedAt: '/kovo-shared',
    }
    dirs.push(plane.hostDir)
    assert.ok(!planeSurface.renderSharedPlaneFacts(plane).includes('probe-coverage'))
  })
})
