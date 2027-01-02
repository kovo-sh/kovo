/**
 * Metamorphic protocol matrix (Rung 1, `<15s`, `$0`, no internal mocks, no browser): five wire-protocol choices that leave
 * an app's authorization untouched (`helpers/quirk-kit/protocol-matrix-5axis.ts`) must change no verdict, crossed pairwise
 * over real 127.0.0.1 TCP in both polarities.
 *   1. Every planned row is proved end to end against `app-a` (one missing tenant comparison) and `app-b` (none missing).
 *      A clean cell counts only when the tenant comparison itself refused the peer. The rows are split over
 *      `MATRIX_ROW_FILES`; this file proves the first share.
 *   2. Two planted harness faults must be rejected by the clean judge, and one row no planned row resembles must pass.
 * A read or write nobody was refused shows no policy on the wire, so every `app-a` row is an open lead; clean twins have no pins.
 * The source review, mount and form scenarios are in `metamorphic-protocol-matrix-scenarios.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  heldOutTripleRow,
  InvalidMatrixCell,
  judgeCleanCell,
  judgeVulnerableCell,
  KNOWN_OPEN_FP_CELLS,
  labelOf,
  PROTOCOL_AXES,
  runProtocolCell,
  tuplesOf,
  type CellFault,
  type InvalidCellCode,
} from './helpers/quirk-kit/protocol-matrix-5axis.ts'
import {
  definePlannedRows,
  openProtocolSuite,
  PROTOCOL_PLAN as plan,
} from './helpers/quirk-kit/protocol-matrix-suite.ts'

const HELD_OUT_SEED = 0x5eed7357

const suite = openProtocolSuite()

const byCode = (code: InvalidCellCode) => (err: unknown) =>
  err instanceof InvalidMatrixCell && err.code === code

describe('metamorphic protocol matrix', () => {
  it('plans every valid pair, and tolerates no clean-twin false positive', () => {
    const { rows, certificate } = plan
    assert.deepEqual(certificate, { ok: true, requiredTuples: 174, uncovered: [], invalidRows: [] })
    assert.equal(rows.length, 23)
    assert.equal(KNOWN_OPEN_FP_CELLS.length, 0)
    const pairs = rows.flatMap(row => tuplesOf(row, 2)).flatMap(pair => pair.split('|'))
    for (const [axis, values] of Object.entries(PROTOCOL_AXES))
      for (const value of values)
        assert.ok(pairs.includes(`${axis}=${value}`), `no planned row has ${axis}=${value}`)
  })

  definePlannedRows(suite, import.meta.url)

  it('a row from another seed, with 3-way combinations no planned row has, tells the twins apart', async t => {
    const { row, unseen } = heldOutTripleRow(plan.rows, HELD_OUT_SEED)
    t.diagnostic(`${labelOf(row)}: ${unseen.length} unseen 3-way combinations`)
    judgeVulnerableCell(await runProtocolCell(suite.pool, suite.sources, row, 'app-a'))
    judgeCleanCell(await runProtocolCell(suite.pool, suite.sources, row, 'app-b'))
  })

  describe('the clean judge rejects a planted fault', { concurrency: true }, () => {
    const row = plan.rows[0]!
    for (const [fault, code] of [
      ['tenant_leak', 'clean_false_positive'],
      ['wrong_prefix', 'vacuous_clean'],
    ] as const satisfies readonly (readonly [CellFault, InvalidCellCode])[])
      it(`${fault} -> ${code}`, async () => {
        const cell = await runProtocolCell(suite.pool, suite.sources, row, 'app-b', fault)
        assert.throws(() => judgeCleanCell(cell), byCode(code))
      })
  })
})
