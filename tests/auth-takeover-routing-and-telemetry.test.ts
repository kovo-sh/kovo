/**
 * Auth-state-machine (account takeover) routing + per-op high-impact telemetry (hermetic, <5s, no network):
 *   (a) the `auth_state` high-impact sink compiles to the kernel `auth_state_machine` oracle (never `protocol-state`);
 *   (b) account-takeover aliases are not `verify_finding` oracles: cited exchanges reject `unknown_oracle` without
 *       dialing (takeovers settle and persist through the coding prove host receipt);
 *   (c) `prove.authTakeover` / `prove.fileBoundary` bump `rpc.prove.<op>.{calls,refused,confirmed,rejected}`;
 *   (d) a kernel-attested authenticated takeover scores PR:L (pre-auth bypass stays PR:N).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HIGH_IMPACT_KIND_META } from '../src/server/discovery/audit/sink-high-impact-families.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { confirmedCvssOf } from '../src/server/verify/confirmed-finding-copy.ts'
import {
  handleProveHighImpact,
  proveOutcomeOf,
} from '../src/server/verify/rpc/prove-high-impact-handlers.ts'
import type { UniversalProveHost } from '../src/server/verify/rpc/universal-prove-handlers.ts'

describe('auth_state high-impact sink routing', () => {
  it('compiles auth_state_transition to the auth_state_machine kernel oracle', () => {
    assert.deepEqual(HIGH_IMPACT_KIND_META.auth_state_transition, [
      'high_impact',
      'auth_state_machine',
    ])
    assert.equal(
      Object.values(HIGH_IMPACT_KIND_META).some(([, oracle]) => oracle === 'protocol-state'),
      false,
    )
  })
})

describe('verify_finding account-takeover aliases', () => {
  for (const oracle of ['auth_state_machine', 'account_takeover', 'session_fixation']) {
    it(`${oracle} with cited exchanges rejects unknown_oracle without dialing`, async () => {
      let dials = 0
      const out = await executeVerifyFinding(
        { oracle, exchangeIds: ['ex-1'] },
        {
          factLog: new HostFactLog({ runId: 'run-ato-routing' }),
          personas: new Map(),
          transport: async () => {
            dials += 1
            throw new Error('unknown oracles never dial')
          },
        },
      )
      assert.equal(dials, 0)
      assert.equal(out.verified, false, 'an unregistered alias never verifies (0 FP)')
      if (out.verified) return
      assert.equal(out.failureCode, 'unknown_oracle')
    })
  }
})

describe('per-op high-impact prove telemetry', () => {
  const fakeHost = (counters: string[]): UniversalProveHost =>
    ({
      bump: (c: string) => counters.push(c),
      scrubRecord: <T>(v: T): T => v,
      fsSentinel: () => undefined,
      capturedTemplate: () => undefined,
    }) as unknown as UniversalProveHost

  it('a refused authTakeover bumps calls + refused (+ code); no request is sent', async () => {
    const counters: string[] = []
    const out = await handleProveHighImpact(
      fakeHost(counters),
      'prove.authTakeover',
      { persona: 'mallory', baseline: { path: '/x' } },
      'nonce',
    )
    assert.equal(proveOutcomeOf(out).outcome, 'refused')
    assert.deepEqual(
      counters.filter(c => c.startsWith('rpc.prove.')),
      [
        'rpc.prove.auth_takeover.calls',
        'rpc.prove.auth_takeover.refused',
        'rpc.prove.auth_takeover.refused.auth_takeover_spec_incomplete',
      ],
    )
  })

  it('a sentinel-less fileBoundary bumps calls + refused (+ code)', async () => {
    const counters: string[] = []
    await handleProveHighImpact(fakeHost(counters), 'prove.fileBoundary', {}, 'nonce')
    assert.deepEqual(
      counters.filter(c => c.startsWith('rpc.prove.')),
      [
        'rpc.prove.file_boundary.calls',
        'rpc.prove.file_boundary.refused',
        'rpc.prove.file_boundary.refused.file_boundary_sentinel_unavailable',
      ],
    )
  })

  it('classifies confirmed / rejected rounds and drops unsafe codes', () => {
    assert.deepEqual(proveOutcomeOf({ confirmed: true, rounds: [{}] }), {
      outcome: 'confirmed',
      code: null,
    })
    assert.deepEqual(
      proveOutcomeOf({ confirmed: false, rejectedBy: 'readback_not_ok', rounds: [{}] }),
      {
        outcome: 'rejected',
        code: 'readback_not_ok',
      },
    )
    assert.equal(proveOutcomeOf({ rejectedBy: 'Bad Code/../x', rounds: [{}] }).code, null)
  })
})

describe('auth_state_machine CVSS profile', () => {
  const score = (requiredRole?: string) =>
    confirmedCvssOf({
      vulnClass: 'auth_bypass',
      method: 'POST',
      hostCustody: true,
      receipt: { receipt: requiredRole ? { requiredRole } : {} },
    })

  it('a kernel-attested authenticated takeover is PR:L; a pre-auth bypass stays PR:N', () => {
    const takeover = score('mallory')!
    assert.equal(takeover.components.PR, 'L')
    assert.equal(takeover.components.C, 'H')
    assert.equal(takeover.components.I, 'H')
    assert.equal(score()!.components.PR, 'N')
    assert.ok(takeover.score < score()!.score)
  })
})
