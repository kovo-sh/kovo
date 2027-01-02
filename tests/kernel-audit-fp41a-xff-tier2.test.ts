/**
 * @kernel
 * FP-41a (<5s, $0): `xff_ratelimit_bypass` has no Tier-1 confirmation. An app that resolves the client address correctly
 * but runs one in-memory limiter per worker answers the spoofed arms from a fresh worker: falling counters, a reset, a
 * control that keeps counting. The host cannot attest that one limiter served every arm, so that trace and a real bypass
 * look the same on the wire. The evaluator and its pointer arm are deleted, and the prove route keeps its custody checks
 * and leaves every attested round `effect_policy_open` for the Tier-2 policy review.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import type { ProveEvidenceBinding } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleXffRateLimitRound } from '../src/server/verify/coding-prove/prove-xff-ratelimit-route.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

const ORIGIN = 'https://app.example.test'
const PATH = '/api/search'
const T0 = 1_796_169_600_000
/** Two workers with their own limiter (limit 10): the balancer sends the spoofed pair to the idle one. */
const PER_WORKER_ROUND = [
  { role: 'baseline', client: '198.51.98.7', remaining: 9 },
  { role: 'baseline', client: '198.51.98.7', remaining: 8 },
  { role: 'baseline', client: '198.51.98.7', remaining: 7 },
  { role: 'spoofed', client: '198.51.98.8', remaining: 9 },
  { role: 'spoofedFollowUp', client: '198.51.98.8', remaining: 8 },
  { role: 'postSpoofControl', client: '198.51.98.7', remaining: 6 },
] as const

interface Round {
  readonly factLog: HostFactLog
  readonly exchanges: readonly RecordedProveExchange[]
}

/** Records the round; `gapOf` overlays what the host failed to record on one arm's fact. */
function recordRound(gapOf: (arm: number) => Partial<HostExchangeFactInput> = () => ({})): Round {
  const factLog = new HostFactLog()
  const exchanges = PER_WORKER_ROUND.map((arm, i) => {
    const exchangeId = `fp41a-${i + 1}`
    const wire = {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: PATH,
      status: 200,
      requestHeaders: { 'x-forwarded-for': `${arm.client}, 198.51.99.1, 198.51.99.2, 198.51.99.3` },
      responseHeaders: {
        'ratelimit-limit': '10',
        'ratelimit-remaining': String(arm.remaining),
        'ratelimit-reset': '60',
      },
      egressIp: '93.184.216.10',
    }
    const ts = T0 + 500 * i
    factLog.recordExchange({
      ...wire,
      seq: i + 1,
      exchangeId,
      rawRequestBody: null,
      rawResponseBody: '{}',
      actor: null,
      timestampMs: ts,
      startedAt: ts - 5,
      endedAt: ts,
      wireAuthCustody: {
        wireCredentialAtoms: [],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: { kind: 'unbound' },
      },
      ...gapOf(i),
    })
    return {
      ...wire,
      exchangeId,
      seq: i + 1,
      path: PATH,
      responseBody: '{}',
      actorPersona: 'anonymous',
      credentialFingerprint: null,
      roleTag: arm.role,
      usedHandles: [],
    } as unknown as RecordedProveExchange
  })
  return { factLog, exchanges }
}

const INPUT: ProofScriptInput = { oracle: 'xff_ratelimit_bypass', mode: 'xff_bypass', script: '' }

function settle(
  { factLog, exchanges }: Round,
  evidence: ProveEvidenceBinding = {
    kind: 'recorded',
    factLog,
    recordedIds: new Set(exchanges.map(e => e.exchangeId)),
  },
) {
  const core = testProveHostCore({ runId: 'run-fp41a', targetOrigin: ORIGIN, evidence })
  const state = { exchanges, browserAttestations: [] } as unknown as RoundState
  const out = settleXffRateLimitRound(core, state, INPUT)
  assert.equal(out.confirmed, false, JSON.stringify(out))
  return out
}

describe('FP-41a: xff_ratelimit_bypass is unconfirmable on Tier 1 (@kernel)', () => {
  it('has no pointer arm and no facade binding, and an untyped pointer is refused', () => {
    const { factLog, exchanges } = recordRound()
    const input = {
      baseline: exchanges.slice(0, 3),
      spoofed: exchanges[3],
      spoofedFollowUp: exchanges[4],
      postSpoofControl: exchanges[5],
    }
    assertXffCaseUnconfirmable(input, 'per-worker round', factLog)
  })

  it('an attested round is left open for the policy review', () => {
    const out = settle(recordRound())
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.equal(out.pathTemplate, PATH)
  })

  it('an unbound fact log is refused', () => {
    const out = settle(recordRound(), { kind: 'unbound', reason: 'test_no_fact_log' })
    assert.equal(out.reasonCode, 'fact_log_unbound')
  })

  for (const [name, gap, why] of [
    ['egress address', { egressIp: undefined }, /no broker-observed egress address/],
    ['clock stamp', { timestampMs: undefined }, /no host clock stamp/],
    ['credential custody', { wireAuthCustody: undefined }, /no attested wire credential identity/],
  ] as const)
    it(`one arm recorded without its ${name} is unattested`, () => {
      const out = settle(recordRound(i => (i === 5 ? (gap as object) : {})))
      assert.equal(out.reasonCode, 'xff_arm_unattested', JSON.stringify(out))
      assert.match(out.hint ?? '', why)
    })

  it('an arm this round never recorded is unattested', () => {
    const round = recordRound()
    const recordedIds = new Set(round.exchanges.slice(1).map(e => e.exchangeId))
    const out = settle(round, { kind: 'recorded', factLog: round.factLog, recordedIds })
    assert.equal(out.reasonCode, 'xff_arm_unattested')
  })
})
