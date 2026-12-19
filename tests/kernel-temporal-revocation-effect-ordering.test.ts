// @kernel
/**
 * Temporal revocation oracle: the host-witnessed revocation EFFECT (`after` refused 401) must be bound to the
 * labelled revocation event, so it must be observed before the post-revoke replay. Otherwise a revocation that
 * happened after the replay (and is never passed to the oracle) can stand in for the labelled event: an unrelated
 * 2xx POST is labelled `logout`, the replay still reads private data because nothing was revoked yet, and a later
 * real logout produces the 401 `after` read.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  evaluateTemporalRevocation,
  type TemporalRevocationInput,
} from '../src/server/kernel/oracles/temporal-revocation.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const T = 'https://app.target.test'
const xch = (
  id: string,
  seq: number,
  path: string,
  status: number,
  o: Partial<WitnessedWireExchange> = {},
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: T,
    method: 'GET',
    path,
    status,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })

const notes = '{"notes":[{"body":"private plan v7"}]}'
const bound = {
  principal: 'v',
  credentialFingerprint: 'fp-t',
  requestHeaders: { authorization: 'Bearer t' },
}
const anon = xch('a', 1, '/api/admin/notes', 401, { responseBody: '{"error":"x"}' })
const base = xch('b', 2, '/api/admin/notes', 200, { ...bound, responseBody: notes })
const effectBefore = xch('eb', 3, '/api/profile', 200, { ...bound, responseBody: '{"name":"v"}' })

describe('temporal revocation effect ordering', () => {
  it('clean twin: effect 401 observed between the revocation and the replay still confirms', () => {
    const input: TemporalRevocationInput = {
      mode: 'same_surface_reuse',
      revocationKind: 'logout',
      revokedCredentialFingerprint: 'fp-t',
      baselineAuthRead: base,
      anonControl: anon,
      revocationEvent: xch('r', 4, '/api/logout', 204, { ...bound, method: 'POST' }),
      revocationEffect: {
        before: effectBefore,
        after: xch('ea', 5, '/api/profile', 401, { ...bound, responseBody: '{"error":"x"}' }),
      },
      postRevokeReplay: xch('p', 6, '/api/admin/notes', 200, { ...bound, responseBody: notes }),
    }
    const res = evaluateTemporalRevocation(input)
    assert.equal(res.confirmed, true, res.reason)
  })

  it('an effect 401 observed only after the replay cannot witness the labelled revocation', () => {
    // seq4: a non-read 2xx POST on another surface labelled as the logout (revokes nothing).
    // seq5: the replay still succeeds because the credential is live.
    // seq6: a real logout, never passed to the oracle. seq7: the effect `after` read is refused 401.
    const input: TemporalRevocationInput = {
      mode: 'same_surface_reuse',
      revocationKind: 'logout',
      revokedCredentialFingerprint: 'fp-t',
      baselineAuthRead: base,
      anonControl: anon,
      revocationEvent: xch('r', 4, '/api/settings', 200, {
        ...bound,
        method: 'POST',
        responseBody: '{"ok":true}',
      }),
      postRevokeReplay: xch('p', 5, '/api/admin/notes', 200, { ...bound, responseBody: notes }),
      revocationEffect: {
        before: effectBefore,
        after: xch('ea', 7, '/api/profile', 401, { ...bound, responseBody: '{"error":"x"}' }),
      },
    }
    const res = evaluateTemporalRevocation(input)
    assert.equal(
      res.confirmed,
      false,
      'a 401 effect observed after the replay must not confirm the replay as post-revocation reuse',
    )
    assert.equal(res.rejectedBy, 'revocation_effect_unwitnessed')
  })
})
