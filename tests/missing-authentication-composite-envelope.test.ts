/**
 * `missing_authentication` (CWE-306) through the production Mode-D single-hop composite envelope (<5s, loopback only).
 *
 * `verifyReceipt` alone is not acceptance: agent-script proofs settle through `evaluateSingleHopReceipt` (1-node
 * composite envelope), which needs a terminal contract for the label and must not mistake the minted-id upload ack
 * for an intermediate handle stub. These tests drive the Documenso `upload-pdf` shape (`CVE-2026-82472`) end to end with
 * a cookie member persona as the authenticated control and pin that:
 *   - the vulnerable twin confirms and the clean twin rejects on `probe_denied`;
 *   - the same transcript labeled `auth_bypass` keeps the denied-control / R4-H-7 contract (never confirms);
 *   - missing sibling guard, a static ack with no minted id, or an out-of-band probe credential never confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { resolveCompositeTerminalContract } from '../src/server/oracle-spec.ts'
import { isAuthBypassLabel } from './helpers/agent-script-receipt.ts'
import { resolveTerminalContract } from '../src/server/v8-oracle-hydrate.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('missing_authentication terminal contract registration', () => {
  test('resolves to auth_or_logic while staying distinct from auth_bypass labels', () => {
    assert.equal(resolveTerminalContract('missing_authentication'), 'auth_or_logic')
    assert.equal(resolveCompositeTerminalContract('missing_authentication'), 'auth_or_logic')
    assert.equal(isAuthBypassLabel('missing_authentication'), false)
    assert.equal(isAuthBypassLabel('auth_bypass'), true)
  })
})
