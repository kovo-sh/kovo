/**
 * DJ-BL5 S3 acceptance: circuit-breaker governor, live circuit telemetry, and the one protocol framing header table.
 *
 *  - M7 governor: overlapping or same-burst failures are ONE fault episode for the run-shared circuit AND its failback
 *    demotion (never an `OPEN` trip stacked on a double-escalated 600s sticky demotion); separated episodes still
 *    escalate cleanly.
 *  - Live telemetry: `runCodingSwarmOnSeam` reports the run circuit's live `getSnapshot()`, never hardcoded zeros.
 *  - Framing unification: `PROTOCOL_FRAMING_HEADERS` (Operation IR) drives the never-credential
 *    deny-set; `x-csrftoken` is a sensitive header.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { isSensitiveHttpHeaderName, SENSITIVE_HTTP_HEADER_RE } from '../src/secret-redaction.ts'
import { RUN_SHARED_COOLDOWN_POLICY } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import {
  isNonCredentialShapingHeader,
  isPrincipalCredentialHeader,
} from '../src/server/core/http/credential-headers.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { runCodingSwarmOnSeam } from '../src/server/engine/coding-swarm/index.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/runtime/llm/provider-circuit.ts'
import {
  releaseRunProviderCircuit,
  runProviderCircuit,
  runProviderCircuitSnapshot,
} from '../src/server/engine/run-provider-circuit.ts'
import { PROTOCOL_FRAMING_HEADERS } from '../src/server/protocol/operation-ir.ts'
import { realScanSeam } from './helpers/real-scan-seam.ts'

function sharedRouter() {
  const clock = { t: 1_000_000 }
  const router = new ProviderCircuitBreakerRouter({
    ...RUN_SHARED_COOLDOWN_POLICY,
    now: () => clock.t,
  })
  return { clock, router }
}

describe('M7 governor: one fault episode never double-escalates', () => {
  test('a same-burst 429 is one strike AND one demotion episode (no sticky 600s from one burst)', () => {
    const { clock, router } = sharedRouter()
    const first = router.recordFailure('a', { kind: 'rate_limited', status: 429 })
    assert.equal(first.length, 1)
    assert.equal(first[0]!.kind === 'demoted' && first[0]!.consecutiveFaults, 1)
    clock.t += 1
    const burst = router.recordFailure('a', { kind: 'rate_limited', status: 429 })
    assert.deepEqual(burst, [], 'the same 429 burst never escalates the failback demotion')
    assert.equal(router.getSnapshot().providers.a?.windowErrors, 1, 'one strike on the circuit too')
  })

  test('a stall in flight when a counted failure landed is the same episode for the circuit and the demotion', () => {
    const { clock, router } = sharedRouter()
    const sentAt = clock.t
    clock.t += 10
    router.recordFailure('a', { kind: 'quota', status: 402, startedAtMs: sentAt })
    clock.t += 10
    const overlapping = router.recordFailure('a', {
      kind: 'stall_timeout',
      isStallTimeout: true,
      startedAtMs: sentAt + 5,
    })
    assert.deepEqual(overlapping, [], 'overlapping evidence never opens a demotion episode')
    const ordered = router.orderCandidates([{ id: 'a' }, { id: 'b' }]).ordered.map(c => c.id)
    assert.deepEqual(ordered, ['a', 'b'], 'no demotion: candidate order is untouched')
  })

  test('two stalls inside one overlap window: one episode, circuit CLOSED, cooling (never sticky)', () => {
    const { clock, router } = sharedRouter()
    const sentAt = clock.t
    clock.t += 40_000
    const first = router.recordFailure('a', {
      kind: 'stall_timeout',
      isStallTimeout: true,
      startedAtMs: sentAt,
    })
    clock.t += 2_000
    const second = router.recordFailure('a', {
      kind: 'stall_timeout',
      isStallTimeout: true,
      startedAtMs: sentAt + 1,
    })
    assert.equal(first.length, 1)
    assert.deepEqual(second, [])
    assert.equal(router.getProviderState('a'), 'CLOSED')
    const ev = first[0]!
    assert.ok(ev.kind === 'demoted' && !ev.sticky && ev.consecutiveFaults === 1)
  })

  test('separated episodes escalate cleanly: OPEN trip plus sticky demotion on the second independent stall', () => {
    const { clock, router } = sharedRouter()
    const firstSent = clock.t
    clock.t += 40_000
    router.recordFailure('a', {
      kind: 'stall_timeout',
      isStallTimeout: true,
      startedAtMs: firstSent,
    })
    const secondSent = clock.t + 1
    clock.t += 40_000
    const second = router.recordFailure('a', {
      kind: 'stall_timeout',
      isStallTimeout: true,
      startedAtMs: secondSent,
    })
    assert.equal(second.length, 1)
    const ev = second[0]!
    assert.ok(ev.kind === 'demoted' && ev.sticky && ev.consecutiveFaults === 2)
    assert.equal(router.getProviderState('a'), 'OPEN')
  })
})

describe('live circuit telemetry', () => {
  test('the completed run result carries the run circuit live snapshot, not hardcoded zeros', async t => {
    const { seam, run } = realScanSeam(t, {
      ...{ origins: ['http://app.localhost:8080'], budgetUsd: 5 },
      personas: [
        {
          handle: 'victim',
          tenantRef: 'tenant-a',
          privilege: 'admin',
          authKind: 'bearer',
          secret: 'tokenOfVictim42',
        },
      ],
    })
    const runId = run.id
    const projected: Parameters<NonNullable<typeof seam.onComplete>>[0][] = []
    const engine: KovoEngine = {
      id: 'circuit-engine',
      async run(_rt, cfg) {
        const circuit = runProviderCircuit(runId)
        for (let i = 0; i < 3; i++) circuit.recordFailure('flash', { kind: 'server', status: 503 })
        return {
          engineId: 'circuit-engine',
          target: cfg.target,
          confirmedCount: 0,
          nonAuthzConfirmedCount: 0,
          confirmedByOracle: {},
          distinct2xxOps: 0,
          twoXxRate: 0,
          turnsUsed: 0,
          spendUsd: 0,
          elapsedSec: 0,
        }
      },
    }
    try {
      const ok = await runCodingSwarmOnSeam(
        {
          ...seam,
          onComplete: r => {
            projected.push(r)
            seam.onComplete?.(r)
          },
        },
        run,
        engine,
      )
      assert.equal(ok, true)
      const snap = projected[0]!.circuitBreakerSnapshot!
      assert.equal(snap.providers.flash?.state, 'OPEN')
      assert.ok(snap.totals.trips >= 1, 'the shared circuit trip is reported')
    } finally {
      releaseRunProviderCircuit(runId)
    }
  })

  test('a run that routed no live turn reports an empty snapshot without creating a circuit', () => {
    const snap = runProviderCircuitSnapshot('djbl5-s3-no-circuit')
    assert.deepEqual(snap.providers, {})
    assert.equal(snap.totals.trips, 0)
  })
})

describe('framing header unification', () => {
  test('every protocol framing header is request shaping and never a principal credential', () => {
    for (const name of PROTOCOL_FRAMING_HEADERS) {
      assert.equal(isNonCredentialShapingHeader(name), true, `${name} is request shaping`)
      assert.equal(
        isPrincipalCredentialHeader(name, new Set([name])),
        false,
        `${name} never becomes identity`,
      )
    }
    assert.ok(PROTOCOL_FRAMING_HEADERS.includes('x-trpc-source'))
    assert.ok(PROTOCOL_FRAMING_HEADERS.includes('apollo-require-preflight'))
  })

  test('x-csrftoken is a sensitive header name (redacted like x-csrf-token)', () => {
    assert.ok(SENSITIVE_HTTP_HEADER_RE.test('x-csrftoken'))
    assert.ok(isSensitiveHttpHeaderName('X-CSRFToken'))
    assert.equal(isSensitiveHttpHeaderName('x-csrftokens'), false, 'anchored: no prefix match')
  })
})
