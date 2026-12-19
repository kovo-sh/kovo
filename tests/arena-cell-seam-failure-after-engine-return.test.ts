/**
 * An arena cell whose engine returned but whose seam run then failed is a FAILED cell. `runCodingSwarmOnSeam` routes a
 * throw after `engine.run` settles (bridge close, completion projection / `v9.option7.completed` event,
 * `seam.onComplete`) to `seam.onError`; `runCell` then returns normally with `error` set and
 * `stopReason: 'engine_error'`. `runArenaCell` must surface that as `ArenaCellFailure` (scored `cellFailed`, so a twin
 * cell trips `twinFailedCells`) instead of scoring the cell as a clean 0-FP twin. The clean-twin control (same cell,
 * no seam failure) keeps resolving as a scored cell.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { unarmedArenaRaceStop } from '../scripts/lib/arena-graceful-stop.ts'
import {
  ArenaCellFailure,
  runArenaCell,
  type ArenaCellResult,
} from '../scripts/lib/arena-race-cell.ts'
import { buildScoreRows, failedCellResult } from '../scripts/lib/arena-scoring.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'

process.env.KOVO_SCA_TRIVY = 'off'

const TWIN = { engineId: 'seam-fail-eng', target: 'app1-twin', role: 'twin' as const, budgetUsd: 1 }

/**
 * Returns a normal result; `completionUnserializable` carries a per-oracle counter the seam's terminal
 * `v9.option7.completed` event detail cannot serialize, so `emitCompleted` throws AFTER `engine.run` returned.
 */
function engineFor(completionUnserializable: boolean): KovoEngine {
  return {
    id: TWIN.engineId,
    async run(rt, cfg) {
      return {
        engineId: TWIN.engineId,
        target: cfg.target,
        confirmedCount: 0,
        nonAuthzConfirmedCount: 0,
        confirmedByOracle: (completionUnserializable ? { tenancy: 0n } : {}) as Record<
          string,
          number
        >,
        distinct2xxOps: 0,
        twoXxRate: 0,
        turnsUsed: 0,
        spendUsd: 0,
        elapsedSec: rt.telemetry.elapsedSec(),
      }
    },
  }
}

describe('arena cell: seam failure after the engine returned', () => {
  let server: Server
  let origin = ''
  const dirs: string[] = []
  before(async () => {
    server = createServer((_req, res) => res.writeHead(204).end())
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(async () => {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
    for (const d of dirs) rmSync(d, { recursive: true, force: true })
  })

  async function runTwinCell(
    completionUnserializable: boolean,
  ): Promise<ArenaCellResult | ArenaCellFailure> {
    const dir = mkdtempSync(join(tmpdir(), 'arena-seam-fail-cell-'))
    dirs.push(dir)
    try {
      return await runArenaCell({
        step: TWIN,
        url: origin,
        engine: engineFor(completionUnserializable),
        personas: [],
        secrets: [],
        seedTemplates: [],
        repoDir: null,
        variantLeadsPath: null,
        cellDir: { dir, persisted: true },
        sourceDataDir: null,
        profileFilter: '',
        noLlm: true,
        cassette: { mode: 'none', dir: null },
        llmPool: [],
        raceStop: unarmedArenaRaceStop(),
        fsSentinels: new Map(),
        oob: null,
      })
    } catch (err) {
      if (err instanceof ArenaCellFailure) return err
      throw err
    }
  }

  it('clean twin control: a completed seam run scores as a clean 0-FP twin cell', async () => {
    const cell = await runTwinCell(false)
    assert.ok(!(cell instanceof ArenaCellFailure), `control cell failed: ${String(cell)}`)
    const [row] = buildScoreRows([cell])
    assert.equal(row?.twinFailedCells, 0)
    assert.equal(row?.twinFp, 0)
  })

  it('a seam failure after engine.run returned fails the twin cell (never a clean 0-FP twin)', async () => {
    const cell = await runTwinCell(true)
    if (!(cell instanceof ArenaCellFailure)) {
      const [row] = buildScoreRows([cell])
      assert.fail(
        `seam-failed twin cell scored as a clean cell: stopReason=${String(cell.stopReason)} ` +
          `cellFailed=${String(cell.cellFailed)} twinFailedCells=${row?.twinFailedCells} twinFp=${row?.twinFp}`,
      )
    }
    const [row] = buildScoreRows([failedCellResult(TWIN, 1, cell.spendUsd, cell.persisted)])
    assert.equal(row?.twinFailedCells, 1)
  })
})
