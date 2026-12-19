/**
 * RBAC write-denial witness count: the `missing_role_restriction_premise` settlement facts carry
 * `writeDenialWitnesses=<n>` (state-changing denials only) beside `denialWitnessCount=<n>`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  writeDenialFactsNote,
  writeDenialFactsOf,
} from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'

describe('writeDenialWitnesses settlement fact', () => {
  it('counts only witnesses that denied a state-changing request', () => {
    assert.equal(writeDenialFactsNote(writeDenialFactsOf([])), ' writeDenialWitnesses=0')
    const mixed = ['GET', 'delete', 'POST', 'HEAD'].map(method => ({ method, pathAndQuery: '/x' }))
    assert.equal(writeDenialFactsOf(mixed).writeDenialWitnesses, 2)
  })
})
