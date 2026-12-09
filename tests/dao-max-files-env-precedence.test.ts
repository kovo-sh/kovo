/**
 * `KOVO_DAO_MAX_FILES` is an operator pin: both the shared obligation-scan resolver and the Code Auditor sink-index
 * resolver honour it (explicit override > env > fallback, clamped to the hard ceiling). The sink index only differs
 * in its FALLBACK (the hard ceiling), never by overwriting a resolved operator value.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS,
  DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS,
  resolveCodeAuditorSinkScanBudgets,
  resolveDataAccessObligationScanBudgets,
  resolvePolicyModelScanBudget,
} from '../src/server/run-safety-budgets.ts'

const HARD = DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxFiles

describe('KOVO_DAO_MAX_FILES precedence', () => {
  it('KOVO_DAO_MAX_FILES=7 resolves to 7 across the shared and sink-index resolvers', () => {
    const env = { KOVO_DAO_MAX_FILES: '7' }
    assert.equal(resolveDataAccessObligationScanBudgets({ env }).maxFiles, 7)
    assert.equal(resolveCodeAuditorSinkScanBudgets({ env }).maxFiles, 7)
    assert.equal(resolvePolicyModelScanBudget({ env }).walk.maxFiles, 7)
  })

  it('the sink index falls back to the hard ceiling only when no operator pin is set', () => {
    assert.equal(resolveCodeAuditorSinkScanBudgets({ env: {} }).maxFiles, HARD)
    const shared = resolveDataAccessObligationScanBudgets({ env: {} }).maxFiles
    assert.equal(shared, DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxFiles)
  })

  it('an explicit override wins over the env pin and every value stays clamped to the hard ceiling', () => {
    const env = { KOVO_DAO_MAX_FILES: '7' }
    assert.equal(
      resolveCodeAuditorSinkScanBudgets({ env, overrides: { maxFiles: 11 } }).maxFiles,
      11,
    )
    const huge = { KOVO_DAO_MAX_FILES: String(HARD * 10) }
    assert.equal(resolveCodeAuditorSinkScanBudgets({ env: huge }).maxFiles, HARD)
    assert.equal(resolveDataAccessObligationScanBudgets({ env: huge }).maxFiles, HARD)
  })

  it('the sink index keeps every non-file ceiling from the shared resolver', () => {
    const env = { KOVO_DAO_MAX_FILES: '7', KOVO_DAO_MAX_TOTAL_BYTES: '4096' }
    const { maxFiles: _sinkFiles, ...sink } = resolveCodeAuditorSinkScanBudgets({ env })
    const { maxFiles: _sharedFiles, ...shared } = resolveDataAccessObligationScanBudgets({ env })
    assert.deepEqual(sink, shared)
    assert.equal(sink.maxTotalBytes, 4096)
  })
})
