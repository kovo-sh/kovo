/**
 * `KOVO_DAO_MAX_FILES` is an operator pin: the shared obligation-scan resolver and the policy-model walk both honour it
 * (explicit override > env > fallback, clamped to the hard ceiling).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS,
  DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS,
  resolveDataAccessObligationScanBudgets,
  resolvePolicyModelScanBudget,
} from '../src/server/run-safety-budgets.ts'

const HARD = DATA_ACCESS_OBLIGATION_SCAN_HARD_CEILINGS.maxFiles

describe('KOVO_DAO_MAX_FILES precedence', () => {
  it('KOVO_DAO_MAX_FILES=7 resolves to 7 across the shared and policy-model resolvers', () => {
    const env = { KOVO_DAO_MAX_FILES: '7' }
    assert.equal(resolveDataAccessObligationScanBudgets({ env }).maxFiles, 7)
    assert.equal(resolvePolicyModelScanBudget({ env }).walk.maxFiles, 7)
  })

  it('the shared resolver falls back to its default when no operator pin is set', () => {
    const shared = resolveDataAccessObligationScanBudgets({ env: {} }).maxFiles
    assert.equal(shared, DATA_ACCESS_OBLIGATION_SCAN_DEFAULTS.maxFiles)
  })

  it('an explicit override wins over the env pin and every value stays clamped to the hard ceiling', () => {
    const env = { KOVO_DAO_MAX_FILES: '7' }
    assert.equal(
      resolveDataAccessObligationScanBudgets({ env, overrides: { maxFiles: 11 } }).maxFiles,
      11,
    )
    const huge = { KOVO_DAO_MAX_FILES: String(HARD * 10) }
    assert.equal(resolveDataAccessObligationScanBudgets({ env: huge }).maxFiles, HARD)
  })
})
