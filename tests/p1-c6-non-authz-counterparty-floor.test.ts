/**
 * P1 candidate 6 proof (rung 1, `<5s`, `$0`): the counterparty-witness floor (`isUnwitnessedRead`) must not refuse a
 * NON-authz claim, which never depends on another principal's data.
 *   TP twin     a `forced_session_invalidation` host gap: the member reads `/api/me`, changes their password, and
 *               the old session's replay of `/api/me` is still served its own profile. One persona, no counterparty:
 *               the read reaches the reviewer from source (`source_only`): an ordinary body alone never proves the claim.
 *   clean twin  the old session's replay is answered 401: refused (`probe_not_served`).
 *   authz arm   the same served read under an access-control / tenancy capsule stays refused: an own-row read there is
 *               exactly what the floor exists for.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { publicServeRefutes } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const ORIGIN = 'http://app-a.test'
const PROFILE = { id: 'u-17', email: 'member@app-a.test', displayName: 'Member Seventeen' }

const fact = (
  exchangeId: string,
  seq: number,
  method: string,
  path: string,
  status: number,
  body?: unknown,
  sent?: unknown,
): KisFact => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  path,
  requestHeaders: { 'content-type': 'application/json' },
  ...(sent === undefined ? {} : { requestBody: JSON.stringify(sent) }),
  status,
  ...(body === undefined ? {} : { responseBody: JSON.stringify(body), responseJson: body }),
  actorPersona: 'member',
  actorTenant: 'tenant-a',
  isAnonymous: false,
})

/** The session-invalidation round; `replayStatus` is what the old session's replay of `/api/me` was answered. */
function roundFacts(replayStatus: 200 | 401): KisFact[] {
  return [
    fact('me-before', 1, 'GET', '/api/me', 200, PROFILE),
    fact(
      'password-change',
      2,
      'POST',
      '/api/me/password',
      200,
      { ok: true },
      {
        currentPassword: 'old-pass-4b1e',
        newPassword: 'new-pass-9c2d',
      },
    ),
    replayStatus === 200
      ? fact('probe', 3, 'GET', '/api/me', 200, PROFILE)
      : fact('probe', 3, 'GET', '/api/me', 401, { error: 'session expired' }),
  ]
}

const hostGap = (oracle: string, facts: readonly KisFact[]): KernelInputSnapshotV1 =>
  captureHostGapSnapshot({
    oracle,
    reasonCode: 'missing_protocol_state_custody',
    reason: 'no verified jar transition seals the session rotation',
    missingFact: null,
    facts,
    claims: {
      probe: 'probe',
      anonControls: [],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
    },
    canaries: [],
  })

const settle = (s: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  return settled.kind === 'refused'
    ? settled.reason
    : settled.kind === 'live_effect'
      ? `live_effect:${settled.effect.kind}`
      : settled.kind
}

describe('P1-C6: counterparty-witness floor on a non-authz session-invalidation round', () => {
  test('TP twin: the old session still served after a password change stays reviewable', () => {
    assert.equal(
      settle(hostGap('forced_session_invalidation', roundFacts(200))),
      'source_only',
      'a session-end claim has no counterparty; the floor must not refuse it',
    )
  })

  test('clean twin: the old session answered 401 is refused', () => {
    assert.equal(
      settle(hostGap('forced_session_invalidation', roundFacts(401))),
      'probe_not_served',
    )
  })

  test('authz arm: the same own-profile read under a tenancy capsule stays refused', () => {
    assert.equal(
      settle(hostGap('tenancy_canary', roundFacts(200))),
      'wire_read_lacks_counterparty_data',
    )
  })
})

/** The floor is scoped like the anonymous-public veto (`publicServeRefutes`), on a single mint-less read as well. */
describe('P1-C6: the floor follows publicServeRefutes on a lone read', () => {
  const body = { id: 41, state: 'archived', title: 'quarterly-notes' }
  const lone = [fact('probe', 1, 'GET', '/api/items/41', 200, body)]

  test('a non-authz claim with a mint-less disclosure is not refused for lacking a counterparty', () => {
    const s = hostGap('forced_session_invalidation', lone)
    assert.equal(publicServeRefutes(s), false)
    assert.equal(settle(s), 'source_only')
  })

  test('clean twin: the same mint-less read under a tenancy claim keeps the counterparty floor', () => {
    const s = hostGap('tenancy_canary', lone)
    assert.equal(publicServeRefutes(s), true)
    assert.equal(settle(s), 'wire_read_lacks_counterparty_data')
  })
})
