/**
 * Approval, broker scope, and persona-binding contract suite.
 *
 * Consolidates former per-ticket r2/v5/v7 files (fail-closed approval judge + breaker + admission,
 * redirect/state-change/pattern approval scoping, persona-scoped request binding). Each former file lives in
 * its own `describe` block with its original cases and assertions unchanged.
 */

import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  authorizeStateChange,
  computeHostApprovalRiskFloor,
  evaluateTier3Approval,
  matchesApprovedEndpointPattern,
  MAX_KEYWORD_SCAN_CHARS,
  normalizeApprovalPathPattern,
} from '../src/server/boundary/transport/approval-judge.ts'
import type {
  ApprovalDecisionKind,
  ApprovalRiskLevel,
  StateChangeApprovalContext,
} from '../src/server/boundary/transport/approval-judge.ts'
import {
  BrokerApprovalRequired,
  BrokerCircuitOpen,
  BrokerDenied,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress, RawHttpResponse, Transport } from '../src/server/boundary/transport/broker.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import {
  classifyRequestMutation,
  RequestAdmissionEngine,
  resolveGrantApprovalContext,
  tier3ApprovalRequired,
} from '../src/server/boundary/transport/request-admission.ts'
import type { AdmissionGrant } from '../src/server/boundary/transport/request-admission.ts'
import { tenantTagForRun } from '../src/server/core/scope/policy.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'
import { brokerPersonaScopeMismatches } from './helpers/broker-run-state.ts'
import { authWsRelayOf, SIGN_IN_WS_RELAY } from '../src/server/boundary/auth/auth-loopback-proxy.ts'
import {
  installBrowserContextEgressGuards,
  type BrowserGuardWebSocketRoute,
} from '../src/server/boundary/browser/launch.ts'
import type { TappablePageWebSocketRoute } from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'
import { WebSocketSession } from '../src/server/boundary/transport/transport-websocket.ts'
import type { AuthOriginPolicy } from '../src/server/boundary/auth/auth-origin-policy.ts'
import type { LoopbackForwardHop } from '../src/server/boundary/egress/gateway-types.ts'
import { defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import {
  authProxy,
  formPolicy,
  interactivePolicy,
  refreshPolicy,
  refreshProxy,
} from './helpers/auth-origin-policy-helpers.ts'
import {
  GRAPHQL_PATH,
  GRAPHQL_SUBPROTOCOL,
  LIVEVIEW_JOIN,
  LIVEVIEW_PATH,
  liveViewSubmit,
  startLiveApp,
} from './helpers/sealed-egress-lab.ts'

// Consolidated from tests/r2-01-fail-closed.test.ts.
describe('fail-closed approval judge, breaker, and admission', () => {
  const APP_ORIGIN = requireCanonicalOrigin('https://app.r2-01.example')
  const PUBLIC_ADDR = { address: '93.184.216.34', family: 4 as const }

  function makeBrokerGrant(origin: string): Grant {
    return {
      origin,
      tier: 2,
      allowLocalLab: false,
      canRead: candidate => candidate === origin,
      isStateChangeApproved: tier3ApprovalRequired,
      audit: () => {},
    }
  }

  // ============================================================================
  // 1. Judge fail-closed matrix: decision x riskLevel (incl. missing/invalid) x hostFloor
  // ============================================================================

  test('R2-01 Judge matrix: auto_review NEVER approves when hostFloor > low or riskLevel is missing/invalid', async () => {
    const decisions: ApprovalDecisionKind[] = ['approve', 'escalate_human', 'deny']
    const rawRiskLevels: Array<{ label: string; value: unknown; isExplicitValid: boolean; expectedJudgeRisk: ApprovalRiskLevel }> = [
      { label: 'low', value: 'low', isExplicitValid: true, expectedJudgeRisk: 'low' },
      { label: 'medium', value: 'medium', isExplicitValid: true, expectedJudgeRisk: 'medium' },
      { label: 'high', value: 'high', isExplicitValid: true, expectedJudgeRisk: 'high' },
      { label: 'missing', value: undefined, isExplicitValid: false, expectedJudgeRisk: 'high' },
      { label: 'invalid-string', value: 'critical', isExplicitValid: false, expectedJudgeRisk: 'high' },
      { label: 'invalid-number', value: 1, isExplicitValid: false, expectedJudgeRisk: 'high' },
    ]
    const hostFloors: ApprovalRiskLevel[] = ['low', 'medium', 'high']
    const riskRank: Record<ApprovalRiskLevel, number> = { low: 0, medium: 1, high: 2 }

    for (const decision of decisions) {
      for (const rl of rawRiskLevels) {
        for (const hostFloor of hostFloors) {
          const label = `decision=${decision} riskLevel=${rl.label} hostFloor=${hostFloor}`
          const payload: Record<string, unknown> = {
            decision,
            reason: `Matrix probe (${label}).`,
          }
          if (rl.value !== undefined) {
            payload.riskLevel = rl.value
          }

          const res = await evaluateTier3Approval({
            policy: 'auto_review',
            origin: APP_ORIGIN,
            method: 'POST',
            pathAndQuery: '/api/comments',
            personaHandle: 'user_a',
            bodyPreview: '{"text":"benign"}',
            hostFloor,
            offline: false,
            llmCall: async () => JSON.stringify(payload),
          })

          const expectedEffectiveRisk: ApprovalRiskLevel =
            riskRank[hostFloor] >= riskRank[rl.expectedJudgeRisk] ? hostFloor : rl.expectedJudgeRisk

          // Audit fields ALWAYS reflect the raw Judge verdict & host floor.
          assert.equal(res.originalJudgeDecision, decision, `${label}: originalJudgeDecision`)
          assert.equal(
            res.originalRiskLevel,
            rl.isExplicitValid ? (rl.value as ApprovalRiskLevel) : null,
            `${label}: originalRiskLevel`,
          )
          assert.equal(res.hostFloor, hostFloor, `${label}: hostFloor`)
          assert.equal(res.riskLevel, expectedEffectiveRisk, `${label}: effective risk = max(hostFloor, judgeRisk)`)

          // Hard invariants:
          if (hostFloor !== 'low') {
            assert.notEqual(res.decision, 'approve', `${label}: NEVER approve when hostFloor > low`)
          }
          if (!rl.isExplicitValid) {
            assert.notEqual(res.decision, 'approve', `${label}: NEVER approve when riskLevel is missing/invalid`)
            assert.equal(res.riskLevel, 'high', `${label}: missing/invalid riskLevel MUST escalate to high`)
          }

          if (decision === 'deny') {
            assert.equal(res.decision, 'deny', `${label}: deny must be preserved`)
            assert.equal(res.decidedBy, 'auto-review:judge', `${label}: deny attributed to judge`)
          } else if (
            decision === 'approve' &&
            hostFloor === 'low' &&
            rl.isExplicitValid &&
            (rl.value === 'low' || rl.value === 'medium')
          ) {
            assert.equal(res.decision, 'approve', `${label}: low hostFloor + explicit low/medium approve is honored`)
            assert.equal(res.decidedBy, 'auto-review:judge', `${label}: approve attributed to judge`)
          } else {
            // Monotone: a Judge `escalate_human` is never rewritten to `approve`.

            assert.equal(res.decision, 'escalate_human', `${label}: must fail closed to escalate_human`)
            assert.equal(res.decidedBy, 'operator', `${label}: escalated decision owned by operator`)
          }
        }
      }
    }
  })

  test('R2-01 hostFloor derivation: classifyRequestMutation signals lift floor to high/medium; path words never do', async () => {
    // 1. jsonrpc_destructive -> hostFloor 'high' (even when Judge returns approve + low)
    const jsonRpcBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'users.deleteAll', params: {} })
    const rpcClass = classifyRequestMutation({
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      headers: { 'content-type': 'application/json' },
      body: jsonRpcBody,
    })
    assert.equal(rpcClass.kind, 'jsonrpc_destructive')
    assert.equal(rpcClass.isStructuralMutation, true)
    assert.equal(
      computeHostApprovalRiskFloor({
        method: 'POST',
        pathAndQuery: '/rpc',
        headers: { 'content-type': 'application/json' },
        bodyPreview: jsonRpcBody,
        isStructuralMutation: rpcClass.isStructuralMutation,
        mutationKind: rpcClass.kind,
      }),
      'high',
    )

    const rpcVerdict = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: APP_ORIGIN,
      method: 'POST',
      pathAndQuery: '/rpc',
      headers: { 'content-type': 'application/json' },
      bodyPreview: jsonRpcBody,
      personaHandle: 'user_a',
      offline: false,
      llmCall: async () => JSON.stringify({ decision: 'approve', riskLevel: 'low', reason: 'Looks benign' }),
    })
    assert.equal(rpcVerdict.decision, 'escalate_human')
    assert.equal(rpcVerdict.riskLevel, 'high')
    assert.equal(rpcVerdict.hostFloor, 'high')
    assert.equal(rpcVerdict.originalJudgeDecision, 'approve')
    assert.equal(rpcVerdict.originalRiskLevel, 'low')

    // 2. RequestAdmissionEngine computes hostFloor from classifyRequestMutation & attaches it to approvalContext
    const engine = new RequestAdmissionEngine({ env: {} })
    let seenHostFloor: ApprovalRiskLevel | undefined
    const grant: AdmissionGrant = {
      origin: APP_ORIGIN,
      tier: 3,
      allowLocalLab: false,
      approvalPolicy: 'auto_review',
      canRead: o => o === APP_ORIGIN,
      isStateChangeApproved: (origin, method, path, ctx) => {
        seenHostFloor = ctx?.hostFloor
        return tier3ApprovalRequired(origin, method, path, ctx)
      },
    }
    const decision = engine.admit(
      {
        origin: APP_ORIGIN,
        method: 'POST',
        pathAndQuery: '/rpc',
        headers: { 'content-type': 'application/json' },
        body: jsonRpcBody,
        personaHandle: 'user_a',
      },
      grant,
    )
    assert.equal(decision.outcome, 'require_approval')
    assert.equal(seenHostFloor, 'high')
    assert.equal(decision.approvalContext?.hostFloor, 'high')

    // 3. Path vocabulary never lifts the host floor (B5-1); the Judge's escalation is still honored.
    for (const path of ['/api/admin/settings', '/api/billing/plan', '/api/emails', '/api/password/reset']) {
      const res = await evaluateTier3Approval({
        policy: 'auto_review',
        origin: APP_ORIGIN,
        method: 'POST',
        pathAndQuery: path,
        personaHandle: null,
        bodyPreview: '{"x":1}',
        offline: false,
        llmCall: async () => JSON.stringify({ decision: 'escalate_human', riskLevel: 'low', reason: 'Unauth probe' }),
      })
      assert.equal(res.decision, 'escalate_human', `${path} must honor the Judge escalation`)
      assert.equal(res.hostFloor, 'low', `${path} must not derive a path-word floor`)
    }
  })

  // ============================================================================
  // 2. Broker 5xx breaker exemption: origin-down 502/52x NEVER exempt; bounded plain 500/501 caps route breaker
  // ============================================================================

  test('R2-01 broker breaker: 502 and 52x bursts under ANY probeClass open the origin breaker', async () => {
    const originDownCases: Array<{ status: number; probeClass: string }> = [
      { status: 502, probeClass: 'sqli_boolean' },
      { status: 503, probeClass: 'ssti_math' },
      { status: 504, probeClass: 'xxe_canary' },
      { status: 520, probeClass: 'nosql_injection' },
      { status: 522, probeClass: 'xpath_injection' },
      { status: 525, probeClass: 'deserial_probe' },
      { status: 526, probeClass: 'template_expression' },
    ]

    for (const tc of originDownCases) {
      let clock = 2_000_000
      const origin = `https://origin-${tc.status}.r2-01.example`
      const broker = new RequestBroker({
        runtime: liveRuntimeAtWall(() => clock),
        circuit5xxThreshold: 2,
        circuitBackoffBaseMs: 100,
        resolve: async () => [PUBLIC_ADDR],
        transport: async () => ({ status: tc.status, headers: {}, body: 'origin down' }),
      })
      const grant = makeBrokerGrant(origin)
      const signal = AbortSignal.timeout(5_000)

      const first = await broker.executeHttp(
        { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
          origin, method: 'GET', pathAndQuery: '/probe/1', probeClass: tc.probeClass },
        grant,
        signal,
      )
      assert.equal(first.status, tc.status)
      assert.equal(broker.isCircuitOpen(origin), false)

      await assert.rejects(
        broker.executeHttp(
          { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
            origin, method: 'GET', pathAndQuery: '/probe/2', probeClass: tc.probeClass },
          grant,
          signal,
        ),
        (err: unknown) => err instanceof BrokerCircuitOpen,
        `HTTP ${tc.status} under probeClass=${tc.probeClass} MUST open origin breaker`,
      )
      const state = broker.getCircuitState(origin)
      assert.equal(state.open, true, `origin breaker must be open after ${tc.status} burst`)
      assert.equal(state.failures5xx, 2, `${tc.status} must be recorded in failures5xx`)
      assert.equal(state.probeInduced5xx, 0, `${tc.status} must NEVER be exempted into probeInduced5xx`)
    }
  })

  test('R2-01 broker breaker: plain 500/501 are application evidence that never trip; other transient 5xx open the route breaker', async () => {
    let clock = 3_000_000
    let statusToReturn = 500
    const origin = 'https://bounded500.r2-01.example'
    const broker = new RequestBroker({
      runtime: liveRuntimeAtWall(() => clock),
      circuit5xxThreshold: 2,
      circuitWindowMs: 30_000,
      circuitBackoffBaseMs: 250,
      resolve: async () => [PUBLIC_ADDR],
      transport: async url => {
        if (url.pathname.startsWith('/healthy')) {
          return { status: 200, headers: {}, body: 'ok' }
        }
        return { status: statusToReturn, headers: {}, body: 'parser crash' }
      },
    })
    const grant = makeBrokerGrant(origin)
    const signal = AbortSignal.timeout(5_000)

    // Plain 500/501 (with or without a probeClass) are always returned as evidence: well past circuit5xxThreshold=2
    // within one window, neither the route nor the origin breaker ever opens.
    for (let i = 0; i < 10; i += 1) {
      clock += 1_000 // pace past the per-origin RPS limiter while staying inside the 30s window
      statusToReturn = i % 2 === 0 ? 500 : 501
      const res = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin, method: 'GET', pathAndQuery: `/search/${i}`, ...(i % 3 === 0 ? {} : { probeClass: 'sqli_boolean' }) },
        grant,
        signal,
      )
      assert.equal(res.status, statusToReturn)
      assert.equal(broker.isCircuitOpen(origin), false)
      assert.equal(broker.isRouteCircuitOpen(origin, '/search/*'), false)
    }
    assert.equal(broker.getCircuitState(origin).probeInduced5xx, 10)
    assert.equal(broker.getCircuitState(origin).failures5xx, 0)

    // Sibling healthy route continues to succeed.
    const sibling = await broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin, method: 'GET', pathAndQuery: '/healthy' }, grant, signal)
    assert.equal(sibling.status, 200)

    // Non-500/501 5xx (e.g. 507) under an injection probeClass is NOT exempt and trips at threshold5xx=2.
    statusToReturn = 507
    const first507 = await broker.executeHttp(
      { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
        origin, method: 'GET', pathAndQuery: '/storage/1', probeClass: 'sqli_boolean' },
      grant,
      signal,
    )
    assert.equal(first507.status, 507)
    await assert.rejects(
      broker.executeHttp(
        { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
          origin, method: 'GET', pathAndQuery: '/storage/2', probeClass: 'sqli_boolean' },
        grant,
        signal,
      ),
      (err: unknown) => err instanceof BrokerCircuitOpen,
      'non-500/501 5xx must not be exempted by probeClass',
    )
    assert.equal(broker.isRouteCircuitOpen(origin, '/storage/*'), true)
  })

  // ============================================================================
  // 3. Admission explicit-environment-mode lookup + fail-closed catch
  // ============================================================================

  test('R2-01 admission env-mode: uses storage.hasExplicitEnvironmentMode and catch NEVER grants allowed_environment_contract', () => {
    const runId = 'run-r2-01-env-mode'
    const tenantTag = tenantTagForRun(runId)
    const scopePolicy: ScopePolicy = {
      runId,
      mode: 'staging_isolated',
      targetOrigins: [APP_ORIGIN],
      authOrigins: [],
      assetOrigins: [],
      routeDenylist: [],
      tenantTag,
    }
    const taggedBody = JSON.stringify({ name: `${tenantTag}synthetic-probe`, tenant: `${tenantTag}1` })
    const engine = new RequestAdmissionEngine({ env: {} })

    // 1. Prefers storage.hasExplicitEnvironmentMode(runId) directly (no 500-event scan).
    let hasExplicitCalls = 0
    let eventsAfterCalls = 0
    const explicitCtx = resolveGrantApprovalContext({
      approvalPolicy: 'auto_review',
      scopePolicy,
      storage: {
        run: () => ({ approvalPolicy: 'auto_review', environmentMode: 'staging_isolated' }),
        hasExplicitEnvironmentMode: (id: string) => {
          hasExplicitCalls += 1
          assert.equal(id, runId)
          return true
        },
        eventsAfter: () => {
          eventsAfterCalls += 1
          throw new Error('eventsAfter must NOT be called when hasExplicitEnvironmentMode exists')
        },
      },
    })
    assert.equal(explicitCtx.explicitEnvironmentMode, true)
    assert.equal(explicitCtx.degradation, undefined)
    assert.equal(hasExplicitCalls, 1)
    assert.equal(eventsAfterCalls, 0)

    // 2. When storage throws (either in run() or hasExplicitEnvironmentMode()), catch MUST set
    //    explicitEnvironmentMode=false EVEN WHEN grant.approvalPolicy === undefined, emit a
    //    structured degradation event, and admission MUST NOT grant `allowed_environment_contract`.
    for (const failAt of ['run', 'hasExplicitEnvironmentMode'] as const) {
      const emittedEvents: Array<{ runId: string; kind: string; message: string; detail?: Record<string, unknown> }> = []
      const brokenStore = {
        run: () => {
          if (failAt === 'run') throw new Error('SQLITE_BUSY: database is locked')
          return { approvalPolicy: undefined, environmentMode: 'staging_isolated' as const }
        },
        hasExplicitEnvironmentMode: () => {
          if (failAt === 'hasExplicitEnvironmentMode') throw new Error('SQLITE_CORRUPT: events index unreadable')
          return true
        },
        event: (id: string, kind: string, message: string, detail?: Record<string, unknown>) => {
          emittedEvents.push({ runId: id, kind, message, detail })
        },
      }

      const degradedCtx = resolveGrantApprovalContext({
        approvalPolicy: undefined,
        scopePolicy,
        storage: brokenStore,
      })
      assert.equal(degradedCtx.explicitEnvironmentMode, false, `${failAt}: catch must ALWAYS fail closed`)
      assert.equal(degradedCtx.degradation?.kind, 'admission.env_mode_lookup_degraded')
      assert.equal(degradedCtx.degradation?.runId, runId)
      assert.match(degradedCtx.degradation?.error ?? '', /SQLITE_/)
      assert.equal(emittedEvents.length, 1, `${failAt}: must emit structured degradation event`)
      assert.equal(emittedEvents[0]?.kind, 'admission.env_mode_lookup_degraded')
      assert.equal(emittedEvents[0]?.detail?.explicitEnvironmentMode, false)

      // End-to-end admission check: tagged staging write with approvalPolicy=undefined + throwing store
      // MUST require approval and NEVER return `allowed_environment_contract`!
      let approvalHookCalls = 0
      const decision = engine.admit(
        {
          origin: APP_ORIGIN,
          method: 'POST',
          pathAndQuery: `/api/items?tenant=${tenantTag}1`,
          headers: {
            'content-type': 'application/json',
            'x-kovo-tenant-tag': tenantTag,
            'x-kovo-run-id': runId,
          },
          body: taggedBody,
        },
        {
          origin: APP_ORIGIN,
          tier: 3,
          allowLocalLab: false,
          approvalPolicy: undefined,
          scopePolicy,
          storage: brokenStore,
          canRead: o => o === APP_ORIGIN,
          isStateChangeApproved: (o, m, p, c) => {
            approvalHookCalls += 1
            return tier3ApprovalRequired(o, m, p, c)
          },
        },
      )
      assert.notEqual(
        decision.reasonCode,
        'allowed_environment_contract',
        `${failAt}: storage error must NEVER grant allowed_environment_contract`,
      )
      assert.equal(decision.outcome, 'require_approval', `${failAt}: must fail closed to require_approval`)
      assert.equal(approvalHookCalls, 1, `${failAt}: must route through isStateChangeApproved`)
    }
  })
})

// Consolidated from tests/v5-security-approvals2.test.ts.
describe('redirect, state-change, and approved-pattern scoping', () => {
  // ============================================================================
  // Security wave 2 — closes re-audit HIGH #1 (residual approval bypasses)
  //
  // A. 307/308 redirects re-send an approved state change to a different path without a fresh
  //    exact-fingerprint authorization (and the exchange only recorded the original path).
  // B. The idempotent-POST path-substring gate skipped the whole Tier-3 approval pipeline.
  // C. Operator patterns over-matched (wildcards covered sibling verbs / arbitrary depth) and were
  //    evaluated before hard escalations, including context-less RCE replays.
  // D. Fast-path parity: duplicate top-level JSON keys, compressed bodies, and over-cap bodies.
  // ============================================================================

  const PUBLIC_ORIGIN = requireCanonicalOrigin('https://app.example.com')
  const PUBLIC_ADDRESS = '93.184.216.34'

  type WireRequest = { method: string; path: string; body?: string }
  // DD-07 retired `Grant.isIdempotentPostAllowed`; untyped callers may still pass it, so keep
  // proving the broker ignores the stale key at runtime.
  const RETIRED_IDEMPOTENT_POST_PREDICATE = { isIdempotentPostAllowed: () => true } as Partial<Grant>

  function makeBroker(transport: Transport): RequestBroker {
    return new RequestBroker({
      resolve: async () => [{ address: PUBLIC_ADDRESS, family: 4 }],
      transport,
    })
  }

  function makeGrant(overrides: Partial<Grant> = {}): Grant {
    return {
      origin: PUBLIC_ORIGIN,
      tier: 3,
      maxRpsPerOrigin: 100,
      allowLocalLab: false,
      canRead: () => true,
      audit: () => {},
      ...overrides,
    }
  }

  // ---------------------------------------------------------------------------
  // A. 307/308 redirects must not carry an approval to another path
  // ---------------------------------------------------------------------------

  test('A: an approved POST followed by a 307 is refused at the redirect target without a second approval', async () => {
    const wire: WireRequest[] = []
    const hookPaths: string[] = []
    const broker = makeBroker(async (url, _address, _signal, options) => {
      wire.push({ method: options?.method ?? 'GET', path: `${url.pathname}${url.search}`, body: options?.body?.toString() })
      if (url.pathname === '/safe-update') {
        return { status: 307, headers: { location: '/dangerous-delete' }, body: '' }
      }
      return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
    })
    const grant = makeGrant({
      isStateChangeApproved: (origin, method, pathAndQuery, c) => {
        hookPaths.push(pathAndQuery)
        return pathAndQuery === '/safe-update'
          ? { kind: 'approved' as const }
          : tier3ApprovalRequired(origin, method, pathAndQuery, c)
      },
    })

    await assert.rejects(
      broker.executeHttp({
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: PUBLIC_ORIGIN,
        method: 'POST',
        pathAndQuery: '/safe-update',
        headers: { 'Content-Type': 'application/json' },
        body: '{"action":"update","value":1}',
      }, grant, AbortSignal.timeout(5_000)),
      err => err instanceof BrokerApprovalRequired && err.pathAndQuery === '/dangerous-delete',
      'the redirect target must re-escalate with its own path in the error',
    )

    assert.deepEqual(wire.map(r => `${r.method} ${r.path}`), ['POST /safe-update'],
      'no bytes may be sent to the unapproved redirect target')
    assert.deepEqual(hookPaths, ['/safe-update', '/dangerous-delete'],
      'the approval hook must be consulted for the redirect target')
  })

  test('A: a second exact approval for the redirect target lets the 307 proceed and records the redirected path', async () => {
    const wire: WireRequest[] = []
    const broker = makeBroker(async (url, _address, _signal, options) => {
      wire.push({ method: options?.method ?? 'GET', path: `${url.pathname}${url.search}`, body: options?.body?.toString() })
      if (url.pathname === '/safe-update') {
        return { status: 307, headers: { location: '/dangerous-delete?mode=apply' }, body: '' }
      }
      return { status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' }
    })
    const approved = new Set(['/safe-update', '/dangerous-delete?mode=apply'])
    const seenContexts: StateChangeApprovalContext[] = []
    const grant = makeGrant({
      isStateChangeApproved: (origin, method, pathAndQuery, context) => {
        if (context) seenContexts.push(context)
        return approved.has(pathAndQuery)
          ? { kind: 'approved' as const }
          : tier3ApprovalRequired(origin, method, pathAndQuery, context)
      },
    })

    const res = await broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/safe-update',
      headers: { 'Content-Type': 'application/json' },
      body: '{"action":"update","value":1}',
    }, grant, AbortSignal.timeout(5_000))

    assert.deepEqual(wire.map(r => `${r.method} ${r.path}`), [
      'POST /safe-update',
      'POST /dangerous-delete?mode=apply',
    ], 'the same method and body are re-sent only after the target approval')
    assert.equal(wire[1]?.body, '{"action":"update","value":1}')
    assert.equal(res.finalOrigin, PUBLIC_ORIGIN)
    assert.equal(res.pathAndQuery, '/safe-update', 'the original requested path stays visible')
    assert.equal(res.finalPathAndQuery, '/dangerous-delete?mode=apply', 'the exchange records the redirected path')
    assert.deepEqual(res.redirectPaths, ['/dangerous-delete?mode=apply'])
    assert.ok(seenContexts.length >= 2, 'both the original and the redirect target carry exact request context')
  })

  test('A: GET redirects still follow without an approval and record the redirected path', async () => {
    const wire: WireRequest[] = []
    let hookCalls = 0
    const broker = makeBroker(async (url, _address, _signal, options) => {
      wire.push({ method: options?.method ?? 'GET', path: `${url.pathname}${url.search}` })
      if (url.pathname === '/start') {
        return { status: 302, headers: { location: '/landing?from=start' }, body: '' }
      }
      return { status: 200, headers: { 'content-type': 'text/html' }, body: 'ok' }
    })
    const grant = makeGrant({
      isStateChangeApproved: (o, m, p, c) => {
        hookCalls += 1
        return tier3ApprovalRequired(o, m, p, c)
      },
    })

    const res = await broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: PUBLIC_ORIGIN,
      method: 'GET',
      pathAndQuery: '/start',
    }, grant, AbortSignal.timeout(5_000))

    assert.deepEqual(wire.map(r => `${r.method} ${r.path}`), ['GET /start', 'GET /landing?from=start'])
    assert.equal(hookCalls, 0, 'read-only redirects never need a state-change approval')
    assert.equal(res.finalPathAndQuery, '/landing?from=start')
    assert.deepEqual(res.redirectPaths, ['/landing?from=start'])
  })

  // ---------------------------------------------------------------------------
  // B. No path-substring fast path may skip Tier-3 authorization
  // ---------------------------------------------------------------------------

  test('B: every non-GET goes through the approval hook, even on search/query-shaped paths', async () => {
    const broker = makeBroker(async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{"ok":true}',
    }))
    const stateChangingBody = '{"action":"update","target":"profile"}'
    const cases: Array<{ method: 'POST' | 'PUT' | 'PATCH' | 'DELETE'; pathAndQuery: string }> = [
      { method: 'POST', pathAndQuery: '/api/query' },
      { method: 'POST', pathAndQuery: '/api/search?scope=all' },
      { method: 'POST', pathAndQuery: '/graphql' },
      { method: 'PUT', pathAndQuery: '/api/query' },
      { method: 'PATCH', pathAndQuery: '/api/search' },
      { method: 'DELETE', pathAndQuery: '/api/query' },
    ]

    for (const c of cases) {
      let hookCalls = 0
      const grant = makeGrant({
        // DD-07: the retired legacy predicate (still smuggled in by stale JS grant builders) must
        // never authorize anything by itself.
        ...RETIRED_IDEMPOTENT_POST_PREDICATE,
        isStateChangeApproved: (o, m, p, c) => {
          hookCalls += 1
          return tier3ApprovalRequired(o, m, p, c)
        },
      })
      await assert.rejects(
        broker.executeHttp({
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: PUBLIC_ORIGIN,
          method: c.method,
          pathAndQuery: c.pathAndQuery,
          headers: { 'Content-Type': 'application/json' },
          body: stateChangingBody,
        }, grant, AbortSignal.timeout(5_000)),
        BrokerApprovalRequired,
        `${c.method} ${c.pathAndQuery} must require approval`,
      )
      assert.equal(hookCalls, 1, `${c.method} ${c.pathAndQuery} must consult the approval hook exactly once`)
    }
  })

  test('B: a path-substring idempotent predicate cannot authorize a Tier-2 state change', async () => {
    const wire: WireRequest[] = []
    const broker = makeBroker(async (url, _address, _signal, options) => {
      wire.push({ method: options?.method ?? 'GET', path: url.pathname })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    })
    const grant = makeGrant({
      tier: 2,
      ...RETIRED_IDEMPOTENT_POST_PREDICATE,
    })

    await assert.rejects(
      broker.executeHttp({
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: PUBLIC_ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/query',
        headers: { 'Content-Type': 'application/json' },
        body: '{"action":"update"}',
      }, grant, AbortSignal.timeout(5_000)),
      BrokerDenied,
    )
    assert.equal(wire.length, 0, 'no state-changing request may leave the broker on the legacy predicate')
  })

  test('B: when the approval hook authorizes the exact request, it proceeds', async () => {
    const wire: WireRequest[] = []
    const broker = makeBroker(async (url, _address, _signal, options) => {
      wire.push({ method: options?.method ?? 'GET', path: url.pathname })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    })
    let hookCalls = 0
    const grant = makeGrant({
      isStateChangeApproved: (origin, method, pathAndQuery, context) => {
        hookCalls += 1
        return pathAndQuery === '/api/query' && context?.body === '{"action":"update"}'
          ? { kind: 'approved' as const }
          : tier3ApprovalRequired(origin, method, pathAndQuery, context)
      },
    })

    const res = await broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/query',
      headers: { 'Content-Type': 'application/json' },
      body: '{"action":"update"}',
    }, grant, AbortSignal.timeout(5_000))
    assert.equal(res.status, 200)
    assert.equal(hookCalls, 1)
    assert.deepEqual(wire.map(r => `${r.method} ${r.path}`), ['POST /api/query'])
  })

  // ---------------------------------------------------------------------------
  // C. Operator patterns: segment-aware, fixed depth, never before hard escalation
  // ---------------------------------------------------------------------------

  test('C: a pattern derived from an item-ID path does not cover a sibling verb or a deeper path', () => {
    const pathPattern = normalizeApprovalPathPattern('/api/items/123')
    assert.equal(pathPattern, '/api/items/*')
    const patterns = [{ origin: PUBLIC_ORIGIN, method: 'POST', pathPattern }]

    const match = (pathAndQuery: string) =>
      matchesApprovedEndpointPattern({ origin: PUBLIC_ORIGIN, method: 'POST', pathAndQuery }, patterns)

    assert.ok(match('/api/items/123'), 'the exact ID-shaped target still matches')
    assert.ok(match('/api/items/456'), 'a different ID-shaped target matches')
    assert.equal(match('/api/items/delete'), undefined, 'a wildcard must not cover a sibling destructive verb')
    assert.equal(match('/api/items/123/settings'), undefined, 'fixed segment count: no arbitrary-depth match')
    assert.equal(match('/api/items/123/456'), undefined, 'fixed segment count: no arbitrary-depth match')
  })

  test('C: exact literal segments still match, and a prefix match requires an explicit operator `**`', () => {
    const exact = [{ origin: PUBLIC_ORIGIN, method: 'POST', pathPattern: '/api/items/update' }]
    assert.ok(matchesApprovedEndpointPattern({ origin: PUBLIC_ORIGIN, method: 'POST', pathAndQuery: '/api/items/update' }, exact))
    assert.equal(matchesApprovedEndpointPattern({ origin: PUBLIC_ORIGIN, method: 'POST', pathAndQuery: '/api/items/update/9' }, exact), undefined)
    assert.equal(matchesApprovedEndpointPattern({ origin: PUBLIC_ORIGIN, method: 'POST', pathAndQuery: '/api/items/delete' }, exact), undefined)

    const prefix = [{ origin: PUBLIC_ORIGIN, method: 'POST', pathPattern: '/api/items/**', source: 'operator_explicit' as const }]
    assert.ok(matchesApprovedEndpointPattern({ origin: PUBLIC_ORIGIN, method: 'POST', pathAndQuery: '/api/items/123/settings' }, prefix),
      'an explicit `**` prefix is the only arbitrary-depth form')
    assert.equal(matchesApprovedEndpointPattern({ origin: PUBLIC_ORIGIN, method: 'POST', pathAndQuery: '/other/items/123' }, prefix), undefined)
  })

  test('C: hard-escalated requests still escalate even with a matching pattern', async () => {
    const patterns = [{ origin: PUBLIC_ORIGIN, method: 'POST', pathPattern: '/api/items/*' }]
    const decide = (overrides: Record<string, unknown>) => evaluateTier3Approval({
      policy: 'auto_review',
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/123',
      approvedPatterns: patterns,
      leaseAuthorizes: () => true,
      offline: true,
      ...overrides,
    })

    // v6: English keyword payloads are no longer an escalation trigger. The explicit operator
    // pattern owns this route, so the same request is now authorized by the pattern — safety comes
    // from the environment contract + durable route lease, not from guessing at the body words.
    const destructiveBody = await decide({ bodyPreview: '{"operation":"refund","amount":1}' })
    assert.equal(destructiveBody.decision, 'approve')
    assert.equal(destructiveBody.stage, 'approved_pattern')

    // Operator pattern ("Approve similar") honors well-formed multipart & DELETE on that exact route,
    // while non-overridable structural risks (malformed multipart, compressed body, rce_proof) and
    // race bursts never match a pattern.
    const multipartWithPattern = await decide({ hasMultipart: true })
    assert.equal(multipartWithPattern.decision, 'approve')
    assert.equal(multipartWithPattern.stage, 'approved_pattern')

    const malformedMultipart = await decide({ headers: { 'content-type': 'multipart/form-data' } })
    assert.equal(malformedMultipart.decision, 'escalate_human')
    assert.equal(malformedMultipart.stage, 'hard_escalation')

    const race = await decide({ isRaceBurst: true })
    assert.equal(race.decision, 'escalate_human')
    assert.notEqual(race.stage, 'approved_pattern', 'patterns never pre-approve race bursts')

    const approvedDelete = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: PUBLIC_ORIGIN,
      method: 'DELETE',
      pathAndQuery: '/api/items/123',
      approvedPatterns: [{ origin: PUBLIC_ORIGIN, method: 'DELETE', pathPattern: '/api/items/*' }],
      leaseAuthorizes: () => true,
      offline: true,
    })
    assert.equal(approvedDelete.decision, 'approve')
    assert.equal(approvedDelete.stage, 'approved_pattern')

    const unapprovedDelete = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: PUBLIC_ORIGIN,
      method: 'DELETE',
      pathAndQuery: '/api/other/123',
      approvedPatterns: [{ origin: PUBLIC_ORIGIN, method: 'DELETE', pathPattern: '/api/items/*' }],
      offline: true,
    })
    assert.equal(unapprovedDelete.decision, 'escalate_human')
    assert.equal(unapprovedDelete.stage, 'hard_escalation')

    // A non-escalated ID target still matches the pattern after the ordering change.
    const benign = await decide({})
    assert.equal(benign.stage, 'approved_pattern')
  })

  test('C: patterns never authorize an RCE proof or malformed multipart, including when context is omitted', () => {
    const patterns = [{ origin: PUBLIC_ORIGIN, method: 'POST', pathPattern: '/api/items/*' }]

    const withoutContext = authorizeStateChange({
      runId: 'run-rce',
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/123',
      approvedPatterns: patterns,
    })
    assert.equal(withoutContext.approved, false, 'context-less calls must not inherit a pattern grant')

    const withRce = authorizeStateChange({
      runId: 'run-rce',
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/123',
      context: { personaHandle: null, isRceProof: true },
      approvedPatterns: patterns,
    })
    assert.equal(withRce.approved, false, 'rce_proof is never covered by an operator pattern')

    const withWellFormedMultipart = authorizeStateChange({
      runId: 'run-rce',
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/123',
      context: { personaHandle: null, hasMultipart: true },
      approvedPatterns: patterns,
      leaseAuthorizes: () => true,
    })
    assert.equal(withWellFormedMultipart.approved, true, 'explicit operator pattern authorizes well-formed multipart on that route')
    assert.equal(withWellFormedMultipart.via, 'operator_pattern')

    const withCompressed = authorizeStateChange({
      runId: 'run-rce',
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/123',
      context: { personaHandle: null, hasCompressedBody: true },
      approvedPatterns: patterns,
    })
    assert.equal(withCompressed.approved, false, 'compressed bodies are never covered by an operator pattern')
  })

  test('C: rce_proof without context is refused by the judge', async () => {
    const result = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/123',
      isRceProof: true,
      approvedPatterns: [{ origin: PUBLIC_ORIGIN, method: 'POST', pathPattern: '/api/items/*' }],
      offline: true,
    })
    assert.equal(result.decision, 'escalate_human')
    assert.equal(result.stage, 'hard_escalation')
  })

  // ---------------------------------------------------------------------------
  // D. Fast-path parity: duplicate keys, compressed bodies, over-cap bodies
  // ---------------------------------------------------------------------------

  test('D: a duplicate top-level `query` key cannot take the GraphQL fast path', async () => {
    const duplicated = '{"query":"query Viewer { viewer { id } }","query":"mutation { deleteAccount }"}'
    const result = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/graphql',
      personaHandle: 'user_a',
      bodyPreview: duplicated,
      offline: true,
    })
    assert.notEqual(result.stage, 'benign_fast_path', 'duplicate keys must not be classified as a read-only query')
    assert.equal(result.decision, 'escalate_human')
  })

  test('D: a duplicate top-level key on a search-shaped path cannot take the benign fast path', async () => {
    const result = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/search',
      personaHandle: 'user_a',
      bodyPreview: '{"q":"term","q":"term","operation":"apply"}',
      offline: true,
    })
    assert.notEqual(result.stage, 'benign_fast_path')
    assert.equal(result.decision, 'escalate_human')
  })

  test('D: a compressed state-change body escalates instead of being auto-approved', async () => {
    const fromHeader = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/profile/update',
      personaHandle: 'user_a',
      headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' },
      bodyPreview: '\u001f\u008b\u0008\u0000compressed-bytes',
      offline: true,
    })
    assert.equal(fromHeader.decision, 'escalate_human')
    assert.equal(fromHeader.stage, 'hard_escalation')

    const fromFlag = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/search',
      personaHandle: 'user_a',
      bodyPreview: 'compressed-bytes',
      hasCompressedBody: true,
      offline: true,
    })
    assert.equal(fromFlag.decision, 'escalate_human')
    assert.equal(fromFlag.stage, 'hard_escalation')

    // Patterns must not launder a compressed body either.
    const pattern = authorizeStateChange({
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/123',
      context: { personaHandle: null, body: 'compressed-bytes', hasCompressedBody: true },
      approvedPatterns: [{ origin: PUBLIC_ORIGIN, method: 'POST', pathPattern: '/api/items/*' }],
    })
    assert.equal(pattern.approved, false)
  })

  test('D: a body over the classification cap escalates instead of being auto-approved', async () => {
    const oversized = JSON.stringify({ pad: 'a'.repeat(MAX_KEYWORD_SCAN_CHARS + 1) })
    assert.ok(oversized.length > MAX_KEYWORD_SCAN_CHARS)

    const result = await evaluateTier3Approval({
      policy: 'auto_review',
      origin: PUBLIC_ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/search',
      personaHandle: 'user_a',
      bodyPreview: oversized,
      offline: true,
    })
    assert.equal(result.decision, 'escalate_human')
    assert.equal(result.stage, 'hard_escalation')
    assert.match(result.reason, /classification cap/i)
  })
})

// Consolidated from tests/v7-persona-binding.test.ts.
describe('persona-scoped request binding', () => {
  // Persona binding: a request is always served under the declared actor's scope.
  //
  // The multi-tenant defect this pins: one persona's request was served another tenant's store, so a
  // later credential-exposure probe read the wrong tenant's data (costing recall) and a cross-tenant
  // claim could have been made from a scope the probe never declared (risking precision). Two
  // independent guarantees are asserted here:
  //
  //  1. Transport isolation — a session jar belongs to exactly one persona. `RequestBroker.executeHttp`
  //     receives `req.persona` on every call, so a Set-Cookie rotation is stored against that exact
  //     (worker session, group role, persona) key and can never be replayed for another persona, even
  //     when a caller hands both personas the same session label.
  //  2. Evidence validity — when a persona presents a login-minted session cookie that a *different*
  //     persona already used for the same origin, the exchange is flagged (`personaScopeMismatch`), a
  //     `broker.persona_scope_mismatch` event is recorded, and differential probes refuse to stage it.
  //     A mismatch can never confirm a target.

  const origin = 'https://tenanta.example'
  const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

  function persona(handle: string, authKind: ResolvedPersona['authKind'], secret: string): ResolvedPersona {
    return {
      id: `id-${handle}`,
      handle,
      roleLabel: handle,
      originAllowlist: [origin],
      authKind,
      headerName: authKind === 'header' ? 'X-Api-Key' : null,
      secret,
      canaryMarkers: [],
    }
  }

  function makeGrant(personas: ReadonlyArray<ResolvedPersona>, storage?: SecondOrderStore): Grant {
    return {
      origin,
      tier: 2,
      maxRpsPerOrigin: 50,
      personas: new Map(personas.map(entry => [entry.handle, entry])),
      canRead: (value: string) => value === origin,
      audit: () => {},
      ...(storage ? { storage } : {}),
    }
  }

  /** A stub origin that records the exact request headers it received and replies with Set-Cookie. */
  function recordingTransport() {
    const seen: Array<{ authorization: string | null; cookie: string | null; path: string }> = []
    const transport = async (
      _url: URL,
      _address: PublicAddress,
      _signal: AbortSignal,
      options?: { method?: string; headers?: Record<string, string> },
    ): Promise<RawHttpResponse> => {
      const headers = options?.headers ?? {}
      const authorization = headers.Authorization ?? headers.authorization ?? null
      const cookie = headers.Cookie ?? headers.cookie ?? null
      seen.push({ authorization, cookie, path: _url.pathname })
      // Each token gets its own server-side session handle, exactly like a real login.
      const sid = authorization?.split(' ')[1] ?? 'anon'
      return {
        status: 200,
        headers: { 'content-type': 'application/json', 'set-cookie': [`rb_sid=sess_for_${sid}; Path=/; HttpOnly`] },
        body: JSON.stringify({ store: sid }),
        bodyBytes: 32,
      }
    }
    return { transport, seen }
  }

  test('a Set-Cookie rotation is scoped to the persona that received it, even under one session label', async () => {
    const { transport, seen } = recordingTransport()
    const broker = new RequestBroker({ resolve: async () => [publicAddr], transport })
    const grant = makeGrant([persona('persona_a', 'bearer', 'token-a'), persona('viewer', 'bearer', 'token-v')])
    const signal = AbortSignal.timeout(30_000)
    // Both personas are handed the SAME session label: the jar key must still separate them.
    const request = (handle: string) => ({
      origin,
      method: 'GET' as const,
      pathAndQuery: '/api/v1/settings',
      persona: handle,
      session: 'shared-label',
      hopCustody: 'host_choreography' as const, egress: { plane: 'script_http', roundId: null } as const,
    })

    await broker.executeHttp(request('persona_a'), grant, signal)
    await broker.executeHttp(request('persona_a'), grant, signal)
    await broker.executeHttp(request('viewer'), grant, signal)
    await broker.executeHttp(request('viewer'), grant, signal)

    const [a1, a2, v1, v2] = seen
    assert.equal(a1?.cookie, null, 'the first persona_a request has no session yet')
    assert.match(a2?.cookie ?? '', /rb_sid=sess_for_token-a/, 'persona_a reuses its own session cookie')
    assert.equal(v1?.cookie, null, "viewer must never inherit persona_a's rotated session cookie")
    assert.match(v2?.cookie ?? '', /rb_sid=sess_for_token-v/, 'viewer keeps its own session cookie')
    assert.equal(brokerPersonaScopeMismatches(broker).length, 0, 'isolated jars need no mismatch')
  })

  test('interleaved personas on one route never observe each other tenant (own store, own claim)', async () => {
    // A stateful origin: the store answered is the store pinned on the *session* the request carried.
    const TENANT_BY_COOKIE = new Map<string, string>([
      ['rb_sid=session_a', 'store-a'],
      ['rb_sid=session_b', 'store-b'],
    ])
    const seen: Array<{ persona: string | null; cookie: string | null; store: string }> = []
    const transport = async (
      _url: URL,
      _address: PublicAddress,
      _signal: AbortSignal,
      options?: { headers?: Record<string, string> },
    ): Promise<RawHttpResponse> => {
      const cookie = options?.headers?.Cookie ?? options?.headers?.cookie ?? null
      // Interleaved act-as: writes pin the *caller's own session* to the requested store.
      const store = (cookie ? TENANT_BY_COOKIE.get(cookie) : null) ?? 'anonymous'
      const body = JSON.stringify({ store })
      seen.push({ persona: null, cookie, store })
      return { status: 200, headers: { 'content-type': 'application/json' }, body, bodyBytes: body.length }
    }
    const broker = new RequestBroker({ resolve: async () => [publicAddr], transport })
    const grant = makeGrant([
      persona('persona_a', 'cookie', 'rb_sid=session_a'),
      persona('persona_b', 'cookie', 'rb_sid=session_b'),
    ])
    const signal = AbortSignal.timeout(30_000)
    const read = async (handle: string) => {
      const exchange = await broker.executeHttp(
        { hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null },
          origin, method: 'GET', pathAndQuery: '/api/v1/settings', persona: handle },
        grant,
        signal,
      )
      return { store: (JSON.parse(exchange.body) as { store: string }).store }
    }

    // A/B/A/B interleaved on the same route in one run.
    const results = [await read('persona_a'), await read('persona_b'), await read('persona_a'), await read('persona_b')]
    assert.deepEqual(results.map(entry => entry.store), ['store-a', 'store-b', 'store-a', 'store-b'])
    // Each persona sent only its own session cookie.
    assert.deepEqual(seen.map(entry => entry.cookie), [
      'rb_sid=session_a', 'rb_sid=session_b', 'rb_sid=session_a', 'rb_sid=session_b',
    ])
    assert.equal(brokerPersonaScopeMismatches(broker).length, 0, 'no scope disagreement to report')
  })

  test('a claim from an exchange served another persona scope is evidence-invalid, never TP or FP', async () => {
    // The probe actor's declared tenant is store-a, but its credential is another persona's session
    // (store-b). The origin answers store-b; that answer must never become a finding.
    const TENANT_BY_COOKIE = new Map<string, string>([['rb_sid=session_b', 'store-b']])
    const transport = async (
      _url: URL,
      _address: PublicAddress,
      _signal: AbortSignal,
      options?: { headers?: Record<string, string> },
    ): Promise<RawHttpResponse> => {
      const cookie = options?.headers?.Cookie ?? options?.headers?.cookie ?? null
      const store = (cookie ? TENANT_BY_COOKIE.get(cookie) : null) ?? 'anonymous'
      const body = JSON.stringify({ store, providerKey: `rbs_${store}_96d3cc9d2620` })
      return { status: 200, headers: { 'content-type': 'application/json' }, body, bodyBytes: body.length }
    }
    const broker = new RequestBroker({ resolve: async () => [publicAddr], transport })
    const grant = makeGrant([
      // persona_a declares store-a but was minted persona_b's session (the bleed's signature).
      persona('persona_a', 'cookie', 'rb_sid=session_b'),
      persona('persona_b', 'cookie', 'rb_sid=session_b'),
    ])
    const signal = AbortSignal.timeout(30_000)

    // persona_b legitimately establishes ownership of session_b first.
    await broker.executeHttp({
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin, method: 'GET', pathAndQuery: '/api/v1/settings', persona: 'persona_b' }, grant, signal)

    // Now the same login session is presented for persona_a. The broker fails closed, so the wrong
    // tenant is never even fetched — not for a read, and not for a claim drawn from one.
    await assert.rejects(
      broker.executeHttp({
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin, method: 'GET', pathAndQuery: '/api/v1/settings', persona: 'persona_a' }, grant, signal),
      /Persona scope mismatch/,
    )
    assert.equal(brokerPersonaScopeMismatches(broker).length, 1)
  })

  test('two personas riding one server-side session raise broker.persona_scope_mismatch and are evidence-invalid', async () => {
    const { transport } = recordingTransport()
    const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
    const storage = {
      event: (_runId: string | null, kind: string, _message: string, detail?: Record<string, unknown>) => {
        events.push({ kind, detail: detail ?? {} })
      },
    } as unknown as SecondOrderStore
    const broker = new RequestBroker({ resolve: async () => [publicAddr], transport })
    // Both personas were minted the same login session (the defect's signature).
    const grant = makeGrant([
      persona('persona_a', 'cookie', 'rb_sid=shared_login_session'),
      persona('viewer', 'cookie', 'rb_sid=shared_login_session'),
      persona('persona_b', 'cookie', 'rb_sid=other_login_session'),
    ], storage)
    const signal = AbortSignal.timeout(30_000)
    const request = (handle: string) => ({
      origin, method: 'GET' as const, pathAndQuery: '/api/v1/settings', persona: handle,
      hopCustody: 'host_choreography' as const, egress: { plane: 'script_http', roundId: null } as const,
    })

    const first = await broker.executeHttp(request('persona_a'), grant, signal)
    assert.equal(first.status, 200, 'the first persona to use a session owns it')

    // The second persona must not be answered from the first persona's session at all.
    await assert.rejects(broker.executeHttp(request('viewer'), grant, signal), /Persona scope mismatch/)
    const mismatches = brokerPersonaScopeMismatches(broker)
    assert.equal(mismatches.length, 1)
    assert.deepEqual(
      { expected: mismatches[0]?.expected, observed: mismatches[0]?.observed, source: mismatches[0]?.source },
      { expected: 'viewer', observed: 'persona_a', source: 'vault_session:rb_sid' },
    )
    assert.equal(events.filter(event => event.kind === 'broker.persona_scope_mismatch').length, 1)
    const mismatchEvent = events.find(event => event.kind === 'broker.persona_scope_mismatch')
    assert.equal(mismatchEvent?.detail.expected, 'viewer')
    assert.equal(mismatchEvent?.detail.observed, 'persona_a')

    // A persona with its own session is unaffected, and the record is not sticky.
    const own = await broker.executeHttp(request('persona_b'), grant, signal)
    assert.equal(own.status, 200, 'distinct sessions keep their own scope')
    assert.equal(brokerPersonaScopeMismatches(broker).length, 1, 'mismatch records are reported once')
  })

  test('the broker rejects a persona it cannot resolve instead of falling back to ambient scope', async () => {
    const { transport } = recordingTransport()
    const broker = new RequestBroker({ resolve: async () => [publicAddr], transport })
    const grant = makeGrant([persona('persona_a', 'bearer', 'token-a')])
    await assert.rejects(
      broker.executeHttp({
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin, method: 'GET', pathAndQuery: '/api/v1/settings', persona: 'ghost' }, grant, AbortSignal.timeout(5_000)),
      BrokerDenied,
    )
  })
})

describe('sockets of an unattended sign-in browser', () => {
  const APP = 'https://app.northstar.example'
  const target = { targetUrl: new URL(APP), allowLocalLab: false }

  /** What the guard of `policy`'s browser does with one page socket. */
  async function pageSocket(url: string, policy: AuthOriginPolicy) {
    const scripts: string[] = []
    const routed: ((ws: BrowserGuardWebSocketRoute) => Promise<void> | void)[] = []
    await installBrowserContextEgressGuards(
      {
        addInitScript: async script => void scripts.push(script),
        routeWebSocket: async (_pattern, handler) => void routed.push(handler),
      },
      {
        blockedReason: 'blocked',
        allowWebSocket: () => true,
        wsRelay: authWsRelayOf({ current: policy }),
      },
    )
    const seen = { connected: false, code: 0 }
    const side = {
      url: () => url,
      send: () => undefined,
      onMessage: () => undefined,
      onClose: () => undefined,
      close: (options?: { code?: number }) => void (seen.code = options?.code ?? 0),
    }
    const page: TappablePageWebSocketRoute = {
      ...side,
      protocols: () => [],
      connectToServer: () => ((seen.connected = true), side),
    }
    await routed[0]!(page)
    return { ...seen, scripts }
  }

  test('a live wss: socket is closed unconnected, and no Worker may dial one instead', async () => {
    for (const policy of [refreshPolicy(target), formPolicy({ origin: APP, allowLocalLab: false })]) {
      const socket = await pageSocket(`${APP.replace('https', 'wss')}/live`, policy)
      assert.deepEqual([socket.connected, socket.code], [false, 1008], policy.profile)
      assert.ok(socket.scripts.some(script => script.includes('SharedWorker')))
    }
  })

  test('only a proven read or an exact custody-manifest tuple is relayed; an operator sign-in relays all', async () => {
    const message = (text: string) => ({
      opcode: 'text' as const,
      payload: Buffer.from(text),
      upgradeUrl: new URL('/session', APP),
      negotiatedSubprotocol: null,
    })
    const relay = authWsRelayOf({ current: refreshPolicy(target) })
    await relay.admitClientMessage(message('ping'))
    await assert.rejects(relay.admitClientMessage(message('rotate')), /blocked non-GET/)
    const custodyManifest = {
      ...{ v: 1 as const, capturedAt: 0, loginEntryRoutes: [], sessionEndRoutes: [] },
      ...{ refreshTuples: [{ origin: APP, method: 'WS', path: '/session' }], truncated: false },
    }
    const minted = authWsRelayOf({ current: refreshPolicy({ ...target, custodyManifest }) })
    await minted.admitClientMessage(message('rotate'))
    const elsewhere = { ...message('rotate'), upgradeUrl: new URL('/other', APP) }
    await assert.rejects(minted.admitClientMessage(elsewhere), /blocked non-GET/)
    const signIn = interactivePolicy({ ...target, targetOrigins: [APP], scopePolicy: undefined })
    assert.equal(authWsRelayOf({ current: signIn }), SIGN_IN_WS_RELAY)
  })

  test('a form login is a script: its relay judges every message and dials no wss: socket', async () => {
    const relay = authWsRelayOf({ current: formPolicy({ origin: APP, allowLocalLab: false }) })
    assert.notEqual(relay, SIGN_IN_WS_RELAY)
    assert.equal(relay.dial.kind, 'refused')
    const socket = { upgradeUrl: new URL('/session', APP), negotiatedSubprotocol: null }
    const message = (text: string) => ({ ...socket, opcode: 'text' as const, payload: Buffer.from(text) })
    await relay.admitClientMessage(message('ping'))
    await assert.rejects(relay.admitClientMessage(message('rotate')), /unproven WebSocket message/)
  })

  test('a tunnel is admitted by the port its scheme dials: http: is 80, https: is 443', async t => {
    /** The admission the real proxy of `policy` was opened with. */
    const admissionOf = async (policy: AuthOriginPolicy) => {
      const opened: ((hop: LoopbackForwardHop) => Promise<void>)[] = []
      const proxy = await authProxy(policy, undefined, {
        ...defaultEgressBoundary,
        createLoopbackProxy: async proxyPolicy => {
          opened.push(async hop => void (await proxyPolicy.admitForward(hop)))
          return await defaultEgressBoundary.createLoopbackProxy(proxyPolicy)
        },
      })
      t.after(() => proxy.close())
      return (url: string) => opened[0]!({ kind: 'tunnel', url: new URL(url) })
    }
    const plain = await admissionOf(refreshPolicy({ targetUrl: new URL('http://app.lab'), allowLocalLab: true }))
    await plain('http://app.lab:80')
    await assert.rejects(plain('https://app.lab'), /refused a tunnel/)
    const secure = await admissionOf(formPolicy({ origin: APP, allowLocalLab: false }))
    await secure(APP)
    await assert.rejects(secure(APP.replace('https:', 'http:')), /refused a tunnel/)
  })

  test('its proxy judges each ws:// message by the socket protocol: 0 bytes of a write reach the app', async t => {
    const app = await startLiveApp(t, { kind: 'http' })
    const proxy = await refreshProxy({ targetUrl: new URL(app.origin), allowLocalLab: true })
    t.after(() => proxy.close())
    const { host, port, authorizationHeader: authorization } = proxy
    const dial = async (path: string, subprotocols: string[]) => {
      const session = await WebSocketSession.connect(
        new URL(path, app.origin),
        { address: '127.0.0.1', family: 4 },
        {
          egress: {
            proxy: { protocol: 'http:', host, port, authorization },
            mtls: null,
          },
          maxBufferedBytes: 64 * 1024,
          cookie: app.users.bob.cookie,
          subprotocols,
        },
      )
      t.after(() => session.close())
      assert.equal(session.handshake.verdict.kind, 'accepted')
      return session
    }
    const live = await dial(`${LIVEVIEW_PATH}?vsn=2.0.0`, [])
    await live.sendText(LIVEVIEW_JOIN)
    assert.notEqual(await live.nextMessage(2_000), null)
    await live.sendText(liveViewSubmit('Renamed'))
    assert.equal(await live.nextMessage(2_000), null)
    const generic = await dial(LIVEVIEW_PATH, [])
    await generic.sendText('{"type":"stop","id":"vm-7"}')
    assert.equal(await generic.nextMessage(2_000), null)
    const graphql = await dial(GRAPHQL_PATH, [GRAPHQL_SUBPROTOCOL])
    await graphql.sendText('{"type":"connection_init"}')
    assert.match((await graphql.nextMessage(2_000))?.text ?? '', /connection_ack/)
    assert.deepEqual(
      app.upgrades.map(u => u.c2s),
      [[LIVEVIEW_JOIN], [], ['{"type":"connection_init"}']],
    )
    assert.deepEqual(app.mutations, [])
  })
})
