/**
 * Proof (P1 candidate 19): experiment-smoke's durable-transcript invariant must gate liveness.
 *
 * A real in-process `runLiveSmoke` cell (registered stub engine -> `runCell` -> loopback target) whose engine reports
 * `turnsUsed > 0` but never commits a durable transcript turn yields `cells.transcriptInvariantOk === false`. The
 * correct gate fails that run with a transcript check; HEAD only prints the flag and never feeds it to
 * `evaluateSmokeLiveness` or the exit code.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'

import {
  evaluateSmokeLiveness,
  main,
  parseSmokeArgs,
  runLiveSmoke,
} from '../scripts/experiment-smoke.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { registerExperimentEngine } from '../src/server/experiments/registry.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const ENGINE_ID = 'smoke-transcript-lost-proof'
const dirs: string[] = []
const tmp = (prefix: string): string => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(dir)
  return dir
}

let server: Server
let base = ''
const priorLocalLab = process.env.KOVO_ALLOW_LOCAL_LAB

const lostTranscriptEngine: KovoEngine = {
  id: ENGINE_ID,
  experimental: true,
  // Claims 3 turns of work but never commits a durable transcript turn.
  async run(_rt, cfg) {
    return {
      engineId: ENGINE_ID,
      target: cfg.target,
      confirmedCount: 0,
      nonAuthzConfirmedCount: 0,
      confirmedByOracle: {},
      distinct2xxOps: 0,
      twoXxRate: 0,
      turnsUsed: 3,
      elapsedSec: 1,
      spendUsd: 0,
    }
  },
}

before(async () => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  registerExperimentEngine(
    {
      id: ENGINE_ID,
      owner: 'qa',
      createdAt: '2026-12-20T00:00:00Z',
      hypothesis: 'transcript invariant proof engine',
      winMetric: 'none',
      killCriterion: 'none',
      status: 'active',
    },
    lostTranscriptEngine,
  )
  server = createServer((_req, res) => {
    res.writeHead(404, { 'content-type': 'text/plain' })
    res.end('not found')
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  server.closeAllConnections()
  await new Promise<void>(done => server.close(() => done()))
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true })
  if (priorLocalLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
  else process.env.KOVO_ALLOW_LOCAL_LAB = priorLocalLab
})

describe('experiment-smoke durable-transcript invariant gates liveness', () => {
  it('a cell with turns but zero durable transcript turns cannot be graded ALIVE', async () => {
    const opts = parseSmokeArgs([
      ...['--engine', ENGINE_ID, '--target', base, '--no-llm'],
      ...['--repo-dir', SOURCE_REPO_DIR],
    ])
    const { telemetry, errors, cells } = await runLiveSmoke(opts)
    assert.deepEqual(errors, [])
    // Reachability: the real cell reports turns but no committed durable transcript.
    assert.ok(cells.target !== null, 'target cell ran')
    assert.equal(cells.target.durableTranscriptTurns, 0)
    assert.equal(cells.transcriptInvariantOk, false)

    // Every other plumbing invariant healthy: the transcript loss alone must still fail the gate.
    const healthy = {
      ...telemetry,
      exitCode: 0,
      uncaughtErrors: 0,
      authenticated2xxOps: 1,
      toolArgParseErrors: 0,
      proveCallsAttempted: 1,
      sandboxErrors: 0,
      cleanTwinConfirmed: 0,
    }
    const report = evaluateSmokeLiveness(healthy, { requiresLlm: false })
    assert.equal(
      report.ok,
      false,
      `liveness graded ALIVE although transcriptInvariantOk=false: ${report.summary}`,
    )
  })

  it('main() --json surfaces a failed transcript check for the lost-transcript cell', async () => {
    const lines: string[] = []
    const origLog = console.log
    console.log = (...args: unknown[]) => void lines.push(args.map(String).join(' '))
    let code: number
    try {
      code = await main([
        '--engine',
        ENGINE_ID,
        '--target',
        base,
        '--no-llm',
        '--json',
        '--repo-dir',
        SOURCE_REPO_DIR,
      ])
    } finally {
      console.log = origLog
    }
    const doc = JSON.parse(lines.join('\n')) as {
      cells: { transcriptInvariantOk: boolean }
      checks: { id: string; ok: boolean; applicable: boolean }[]
    }
    assert.equal(doc.cells.transcriptInvariantOk, false)
    assert.equal(code, 1)
    const transcriptCheck = doc.checks.find(c => /transcript/.test(c.id))
    assert.ok(
      transcriptCheck !== undefined && transcriptCheck.ok === false,
      `no failed transcript liveness check; checks=${doc.checks.map(c => c.id).join(',')}`,
    )
  })

  it('the real CLI exits 1 with a failed durable_transcript_intact check on --telemetry-json', () => {
    const doc = {
      exitCode: 0,
      uncaughtErrors: 0,
      authenticated2xxOps: 1,
      llmCalls: 0,
      toolArgParseErrors: 0,
      proveCallsAttempted: 1,
      sandboxErrors: 0,
      cleanTwinConfirmed: 0,
      transcriptInvariantViolations: 1,
    }
    const path = join(tmp('kovo-smoke-transcript-cli-'), 'telemetry.json')
    writeFileSync(path, JSON.stringify(doc))
    const run = (telemetry: string) =>
      spawnSync(
        process.execPath,
        [
          'scripts/experiment-smoke.ts',
          '--engine',
          'coding-swarm-coordinator',
          '--telemetry-json',
          telemetry,
          '--no-llm',
          '--json',
        ],
        { encoding: 'utf8', env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' } },
      )
    const res = run(path)
    assert.equal(res.status, 1, res.stderr)
    const out = JSON.parse(res.stdout) as { checks: { id: string; ok: boolean }[] }
    assert.equal(out.checks.find(c => c.id === 'durable_transcript_intact')?.ok, false)
    writeFileSync(path, JSON.stringify({ ...doc, transcriptInvariantViolations: 0 }))
    assert.equal(run(path).status, 0, 'intact transcript + healthy plumbing is ALIVE')
  })
})
