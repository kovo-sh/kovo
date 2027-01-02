/**
 * What the protocol-matrix test files share: one plan, one pool / source-tree lifecycle, and the split of the planned rows
 * over {@link MATRIX_ROW_FILES}. The cells are CPU-bound on one JS thread, so a file's wall time is its CPU times the
 * host's load; every row in one file (~11s of thread CPU) ran past the fast-test runner's per-file kill on a loaded gate.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { basename } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { checkShardBudget, startShardCpuClock } from '../shard-cpu-budget.ts'
import {
  commitProtocolSources,
  FIVE_AXIS_SPEC,
  judgeCleanCell,
  judgeVulnerableCell,
  labelOf,
  planProtocolMatrix,
  runProtocolCell,
  type ProtocolSources,
} from './protocol-matrix-5axis.ts'
import {
  createSeamPool,
  settledTcpHandleLeaks,
  tcpHandleCounts,
  type SeamPool,
} from './seam-pool.ts'

/** About twice one file's thread CPU at reference speed (2.1-2.2s measured; `checkShardBudget` scales it by host speed). */
const CPU_BUDGET_MS = 5_000

export const PROTOCOL_PLAN = planProtocolMatrix(FIVE_AXIS_SPEC)

/** The test files that prove the planned rows: row `i` belongs to file `i % length`. */
const MATRIX_ROW_FILES = [
  'metamorphic-protocol-matrix.test.ts',
  'metamorphic-protocol-matrix-rows-2.test.ts',
] as const

/** The file's pool and committed twins, live between its root `before` and `after` hooks. */
interface ProtocolSuite {
  readonly pool: SeamPool
  readonly sources: ProtocolSources
}

/** Register the file's root hooks: open the pool and sources, then check the wire, the handles and the CPU budget. */
export function openProtocolSuite(): ProtocolSuite {
  const tcpBaseline = tcpHandleCounts()
  let stopClock: ReturnType<typeof startShardCpuClock>
  let pool: SeamPool
  let sources: ProtocolSources
  before(async () => {
    stopClock = startShardCpuClock()
    pool = await createSeamPool({ size: 4 })
    sources = await commitProtocolSources()
  })
  after(async () => {
    const wire = { inProcess: pool.inProcessExchanges(), unbound: pool.unboundHits() }
    await pool.dispose()
    sources.dispose()
    const budget = checkShardBudget(stopClock(), CPU_BUDGET_MS)
    assert.deepEqual(wire, { inProcess: 0, unbound: 0 }, 'every exchange was a real TCP dial')
    assert.deepEqual(await settledTcpHandleLeaks(tcpBaseline), {})
    assert.ok(budget.ok, budget.message)
  })
  return {
    get pool() {
      return pool
    },
    get sources() {
      return sources
    },
  }
}

/** Prove the calling file's share of the planned rows: the flaw stays open on `app-a`, the guard refuses on `app-b`. */
export function definePlannedRows(suite: ProtocolSuite, testFileUrl: string): void {
  const file = basename(fileURLToPath(testFileUrl))
  const share = MATRIX_ROW_FILES.findIndex(f => f === file)
  if (share === -1) throw new Error(`protocol-matrix: ${file} is not in MATRIX_ROW_FILES`)
  it('every share of the planned rows has its test file', () => {
    for (const f of MATRIX_ROW_FILES)
      assert.ok(existsSync(new URL(f, testFileUrl)), `${f} is missing`)
  })
  describe('planned rows, both twins', { concurrency: true }, () => {
    for (const row of PROTOCOL_PLAN.rows.filter((_, i) => i % MATRIX_ROW_FILES.length === share))
      it(`${labelOf(row)}: app-a stays open, app-b is guarded`, async () => {
        const [vulnerable, clean] = await Promise.all([
          runProtocolCell(suite.pool, suite.sources, row, 'app-a'),
          runProtocolCell(suite.pool, suite.sources, row, 'app-b'),
        ])
        judgeCleanCell(clean)
        judgeVulnerableCell(vulnerable)
      })
  })
}
