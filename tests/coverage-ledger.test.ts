/**
 * C39 clean-twin settlement: real `CodingProveHost` kernel rejections settle their exact obligation (terminal
 * `enforced_control` / `not_applicable`), and non-terminal attempts stay owed on their own row.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  HostCoverageLedger,
  paramShapeHash,
  type CoverageActor,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import {
  classifyProveOutcome,
  type ProveOutcomeEvidence,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type {
  CoverageObligation,
  CoverageObligationSignature,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { discoveryEdge, settledRow } from './helpers/coverage-ledger-seed.ts'

const ORIGIN = 'https://clean-twin.test'
const MEMBER: CoverageActor = { role: 'member', authenticated: true }
const OWNER: CoverageActor = { role: 'owner', authenticated: true }

/** Shape of a `CodingProveHost` kernel rejection: `failedStage` and `reasonCode` both carry `rejectedBy`. */
const kernelReject = (code: string): ProveOutcomeEvidence => ({
  confirmed: false,
  failedStage: code,
  reasonCode: code,
})

const newLedger = () =>
  new HostCoverageLedger({
    actors: [MEMBER, OWNER],
    oracleFamiliesFor: () => ['authz'],
    whiteBox: true,
  })

const explored = (n: number, actorRole = 'member'): CoverageObligationSignature => ({
  origin: ORIGIN,
  method: 'PATCH',
  pathTemplate: '/items/:id',
  actorRole,
  oracleFamily: 'authz',
  paramOrBodyShapeHash: paramShapeHash([{ name: `field${n}`, location: 'body' }]),
})

const seeded = (ledger: HostCoverageLedger) => {
  ledger.observeDiscoveryEdges([
    discoveryEdge(ORIGIN, 'GET', '/items/:id'),
    discoveryEdge(ORIGIN, 'PUT', '/items/:id'),
  ])
  return ledger
}

const sigOf = (o: CoverageObligation): CoverageObligationSignature => ({
  origin: o.origin,
  method: o.method,
  pathTemplate: o.pathTemplate,
  actorRole: o.actorRole,
  oracleFamily: o.oracleFamily,
  paramOrBodyShapeHash: o.paramOrBodyShapeHash,
})

describe('prove outcome classifier: CodingProveHost kernel rejections', () => {
  test('decisive-probe denials after a passed control stage settle enforced_control', () => {
    for (const code of [
      'probe_not_ok_or_empty_data',
      'probe_not_ok',
      'probe_not_2xx',
      'probe_empty_data',
      'capability_unlock_after_not_ok',
      'cross_tenant_denial_not_role_premise',
      'control_denied_or_enforced',
      'enforced_control',
    ]) {
      assert.equal(classifyProveOutcome(kernelReject(code)), 'enforced_control', code)
    }
  })

  test('structural inapplicability settles not_applicable', () => {
    for (const code of [
      'missing_role_restriction_premise',
      'actor_role_not_below_required',
      'not_applicable',
    ]) {
      assert.equal(classifyProveOutcome(kernelReject(code)), 'not_applicable', code)
    }
  })

  test('script defects, sandbox misuse, transport errors, and choreography omissions stay non-terminal', () => {
    const misuse = {
      confirmed: false,
      failedStage: 'sandbox_api_misuse',
      reasonCode: 'sandbox_api_misuse',
      errorClass: 'script_error',
    } as const
    assert.equal(classifyProveOutcome(misuse), 'open')
    assert.equal(
      classifyProveOutcome({
        confirmed: false,
        failedStage: 'script_error',
        reasonCode: 'script_error',
        errorClass: 'script_error',
      }),
      'open',
    )
    assert.equal(
      classifyProveOutcome({
        confirmed: false,
        failedStage: 'http_error',
        reasonCode: 'http_error',
        errorClass: 'http_error',
      }),
      'transient_error',
    )
    // A script error beside an enforcement code is still the worker's own defect.
    assert.equal(
      classifyProveOutcome({
        confirmed: false,
        reasonCode: 'probe_not_ok_or_empty_data',
        errorClass: 'script_error',
      }),
      'open',
    )
    for (const code of [
      'missing_host_victim_canary',
      'missing_cross_tenant_probe',
      'unhandled_script_rejection',
      'victim_anchor_unverified',
      'tenancy_canary_rejected',
    ]) {
      assert.equal(classifyProveOutcome(kernelReject(code)), 'open', code)
    }
  })
})

describe('clean-twin settlement through the ledger frontier', () => {
  test('real kernel enforcement rejections close every obligation', () => {
    const ledger = seeded(newLedger())
    const codes = [
      'probe_not_ok_or_empty_data',
      'not_applicable',
      'missing_role_restriction_premise',
      'probe_not_ok',
    ]
    const rows = ledger.frontier().pending
    assert.equal(rows.length, 4, '2 routes x 2 actors')
    for (const [i, row] of rows.entries()) {
      const settled = ledger.recordProveAttempt(sigOf(row), kernelReject(codes[i]!))
      assert.ok(
        settled && (settled.outcome === 'enforced_control' || settled.outcome === 'not_applicable'),
      )
      // The worker also explores an unseeded body shape; the kernel refutes it on the probe.
      ledger.recordProveAttempt(explored(i % 2), kernelReject('probe_not_ok_or_empty_data'))
    }
    const summary = ledger.exportSummary()
    assert.deepEqual(summary.frontier, { pending: [], blocked: [] })
    assert.equal(
      summary.byOutcome.enforced_control + summary.byOutcome.not_applicable,
      summary.obligations,
    )
    ledger.dispose()
  })

  test('script defects and transport errors stay owed with their attempt counts', () => {
    const ledger = seeded(newLedger())
    const rows = ledger.frontier().pending
    for (const [i, row] of rows.entries()) {
      ledger.recordProveAttempt(explored(i), {
        confirmed: false,
        failedStage: 'sandbox_api_misuse',
        reasonCode: 'sandbox_api_misuse',
        errorClass: 'script_error',
      })
      ledger.recordProveAttempt(sigOf(row), {
        confirmed: false,
        reasonCode: 'http_error',
        errorClass: 'http_error',
      })
    }
    assert.equal(settledRow(ledger, explored(1)), null, 'a misuse is not a terminal witness')
    const { byOutcome, frontier } = ledger.exportSummary()
    assert.equal(byOutcome.open, rows.length)
    assert.equal(byOutcome.transient_error, rows.length)
    assert.equal(byOutcome.enforced_control + byOutcome.not_applicable, 0)
    assert.equal(frontier.pending.length, rows.length * 2)
    assert.ok(frontier.pending.every(o => o.attempts === 1))
    ledger.dispose()
  })
})
