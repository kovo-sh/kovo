/**
 * C39 clean-twin non-convergence regression: real `CodingProveHost` kernel rejections settle their exact obligation
 * (terminal `enforced_control` / `not_applicable`), and worker-explored attempt shapes that stay open never advance
 * the ledger epoch, so `yieldDecision()` reaches a structural fixed point instead of re-dispatching tested rows.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  HostCoverageLedger,
  paramShapeHash,
  type CoverageActor,
  type CoverageWorkItem,
  type RouteSurfaceSeed,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import {
  classifyProveOutcome,
  type ProveOutcomeEvidence,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type { CoverageObligationSignature } from '../src/server/core/ports/kovo-scan-runtime.ts'

const ORIGIN = 'https://clean-twin.test'
const MEMBER: CoverageActor = { role: 'member', authenticated: true }
const OWNER: CoverageActor = { role: 'owner', authenticated: true }

/** Shape of a `CodingProveHost` kernel rejection: `failedStage` and `reasonCode` both carry `rejectedBy`. */
const kernelReject = (code: string): ProveOutcomeEvidence => ({
  confirmed: false,
  failedStage: code,
  reasonCode: code,
})

const newLedger = (opts: { whiteBox?: boolean; dynamicDiscovery?: boolean } = {}) =>
  new HostCoverageLedger({
    actors: [MEMBER, OWNER],
    oracleFamiliesFor: () => ['authz'],
    whiteBox: opts.whiteBox ?? true,
    dynamicDiscovery: opts.dynamicDiscovery ?? false,
  })

const route = (method: string, pathTemplate: string): RouteSurfaceSeed => ({
  method,
  pathTemplate,
  sourceFile: 'src/routes/items.ts',
  guardChain: ['auth'],
  paramSlots: [{ name: 'id', location: 'path' }],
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
  ledger.seedRouteIr(ORIGIN, [route('GET', '/items/:id'), route('PUT', '/items/:id')])
  return ledger
}

/** Signature of a handed obligation (what the worker's decisive probe exchange resolves to). */
const sigOf = (w: CoverageWorkItem): CoverageObligationSignature => {
  if (w.kind !== 'obligation') throw new Error('expected obligation')
  const o = w.obligation
  return {
    origin: o.origin,
    method: o.method,
    pathTemplate: o.pathTemplate,
    actorRole: o.actorRole,
    oracleFamily: o.oracleFamily,
    paramOrBodyShapeHash: o.paramOrBodyShapeHash,
  }
}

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
      'same_tenant_not_cross_tenant',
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

/** Best claimable work item while the ledger still says `continue`; `undefined` once it reaches a terminal decision. */
const nextWork = (ledger: HostCoverageLedger): CoverageWorkItem | undefined =>
  ledger.yieldDecision() === 'continue' ? ledger.openWork()[0] : undefined

describe('clean-twin convergence through the ledger yield decision', () => {
  test('real kernel enforcement rejections close every obligation and converge with zero re-dispatch', () => {
    const ledger = seeded(newLedger())
    const codes = [
      'probe_not_ok_or_empty_data',
      'same_tenant_not_cross_tenant',
      'missing_role_restriction_premise',
      'probe_not_ok',
    ]
    const handed: string[] = []
    for (let w = nextWork(ledger); w !== undefined; w = nextWork(ledger)) {
      assert.equal(w.kind, 'obligation')
      const sig = sigOf(w)
      assert.ok(!handed.includes(JSON.stringify(sig)), 'no obligation is handed out twice')
      handed.push(JSON.stringify(sig))
      const settled = ledger.recordProveAttempt(
        sig,
        kernelReject(codes[handed.length % codes.length]!),
      )
      assert.ok(
        settled && (settled.outcome === 'enforced_control' || settled.outcome === 'not_applicable'),
      )
      // The worker also explores an unseeded body shape; the kernel refutes it on the probe.
      ledger.recordProveAttempt(
        explored(handed.length % 2),
        kernelReject('probe_not_ok_or_empty_data'),
      )
    }
    assert.equal(ledger.yieldDecision(), 'coverage_converged')
    assert.equal(
      handed.length,
      4,
      'every seeded obligation (2 routes x 2 actors) handed exactly once',
    )
    const summary = ledger.exportSummary()
    assert.equal(summary.yieldDecision, 'coverage_converged')
    assert.equal(summary.byOutcome.open, 0)
    assert.equal(summary.byOutcome.transient_error, 0)
    assert.equal(
      summary.byOutcome.enforced_control + summary.byOutcome.not_applicable,
      summary.obligations,
    )
    ledger.dispose()
  })

  test('worker-explored open shapes never advance the epoch; the ledger reaches a blocked fixed point', () => {
    const ledger = seeded(newLedger())
    const epoch = ledger.epoch
    const handed = new Map<string, number>()
    let n = 0
    for (let w = nextWork(ledger); w !== undefined; w = nextWork(ledger)) {
      const key = w.kind === 'obligation' ? w.obligation.key : w.kind
      if (w.kind === 'obligation') {
        assert.notEqual(
          w.obligation.kind,
          'attempt',
          'an attempted explored shape is never re-dispatched',
        )
      }
      handed.set(key, (handed.get(key) ?? 0) + 1)
      assert.equal(handed.get(key), 1, `re-dispatched an already-attempted row: ${key}`)
      // Every turn the worker explores a brand-new request shape whose script misuses the sandbox API, then a
      // transport error on the claimed row: neither is new knowledge, neither may be re-handed this epoch.
      ledger.recordProveAttempt(explored((n += 1)), {
        confirmed: false,
        failedStage: 'sandbox_api_misuse',
        reasonCode: 'sandbox_api_misuse',
        errorClass: 'script_error',
      })
      ledger.recordProveAttempt(sigOf(w), {
        confirmed: false,
        reasonCode: 'http_error',
        errorClass: 'http_error',
      })
    }
    assert.equal(
      ledger.epoch,
      epoch,
      'attempt shapes and open / transient retries are not progress',
    )
    assert.equal(ledger.yieldDecision(), 'blocked_fixed_point')
    assert.equal(
      handed.size,
      4,
      'every seeded obligation (2 routes x 2 actors) handed exactly once',
    )
    // Non-terminal attempts are never prematurely closed.
    const explore = ledger.witnessFor(explored(1))
    assert.equal(explore, null, 'a sandbox_api_misuse attempt is not a terminal witness')
    const summary = ledger.exportSummary()
    assert.equal(summary.yieldDecision, 'blocked_fixed_point')
    assert.equal(summary.byOutcome.open, n)
    assert.equal(summary.byOutcome.transient_error, 4)
    assert.equal(summary.byOutcome.enforced_control + summary.byOutcome.not_applicable, 0)
    ledger.dispose()
  })

  test('a refuted sibling is not progress; a newly discovered route re-opens parked rows once', () => {
    const ledger = seeded(newLedger({ whiteBox: false, dynamicDiscovery: true }))
    const [first, second] = ledger.frontier().pending
    ledger.recordProveAttempt(explored(1), {
      confirmed: false,
      reasonCode: 'script_error',
      errorClass: 'script_error',
    })
    ledger.settle(first!.key, 'open', 'missing_host_victim_canary', null)
    const before = ledger.epoch
    ledger.recordProveAttempt(
      {
        origin: second!.origin,
        method: second!.method,
        pathTemplate: second!.pathTemplate,
        actorRole: second!.actorRole,
        oracleFamily: second!.oracleFamily,
        paramOrBodyShapeHash: second!.paramOrBodyShapeHash,
      },
      kernelReject('probe_not_ok_or_empty_data'),
    )
    assert.equal(
      ledger.epoch,
      before,
      'a terminal refutation does not re-open already-attempted rows',
    )
    const exploredKey = ledger.frontier().pending.find(o => o.kind === 'attempt')?.key
    assert.ok(exploredKey !== undefined)
    const claimable = (): Set<string> =>
      new Set(ledger.openWork().flatMap(w => (w.kind === 'obligation' ? [w.obligation.key] : [])))
    assert.equal(claimable().has(first!.key), false, 'attempted seeded row is parked')
    assert.equal(claimable().has(exploredKey), false, 'attempted explored shape is parked')

    ledger.observeDiscoveryEdges([
      {
        species: 'endpoint|/reports',
        source: 'GET /',
        origin: ORIGIN,
        pathTemplate: '/reports',
        method: null,
      },
    ])
    assert.ok(ledger.epoch > before, 'a new route is progress')
    assert.equal(
      claimable().has(first!.key),
      true,
      'parked seeded row is retryable after discovery',
    )
    assert.equal(
      claimable().has(exploredKey),
      true,
      'parked explored shape is retryable after discovery',
    )
    assert.equal(claimable().has(second!.key), false, 'terminal witnesses are never re-handed')
    ledger.dispose()
  })
})
