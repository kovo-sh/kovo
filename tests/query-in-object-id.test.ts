/**
 * Rung-1 (pure, `$0`, SYNTHETIC app): a recorded path can be the whole request line, and its query is no part of the id
 * before it. `/docs/7?expand=owner` names record `7`, so an earlier grant on it is tied to the probe, and an owner stated
 * there counts, exactly as on `/docs/7`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { requestObjectOf } from '../src/server/verify/policy-corroboration/denial-object-binding.ts'
import { preWriteRecordOf } from '../src/server/verify/policy-corroboration/pre-write-owner.ts'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  priorRunExchangesOf,
  probeReachOf,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { grantFactOf } from './helpers/earlier-grants.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const fact = (exchangeId: string, seq: number, over: Partial<KisFact>): KisFact => ({
  ...{ exchangeId, seq, origin: 'http://app-a.test', method: 'GET', path: '/', status: 200 },
  ...{ actorPersona: 'member_b', actorTenant: 'team-a', isAnonymous: false },
  ...{ stateUniverse: { kind: 'canonical' }, requestHeaders: {}, responseHeaders: JSON_TYPE },
  ...over,
})

describe('an earlier grant on the probed record', () => {
  const UUID = '3f2b8c1e-5d47-4a90-9c16-7be0d2a4f815'
  /** What the capsule makes of the owner's `POST /docs/<shared>/share` before a read of `path`. */
  function readingsOf(path: string, shared: string) {
    const grant = fact('grant', 1, {
      ...{ method: 'POST', path: `/docs/${shared}/share`, actorPersona: 'owner_a' },
      ...{ requestHeaders: JSON_TYPE, requestBody: '{"visibility":"team"}' },
      responseBody: '{"ok":true}',
    })
    // The answer states no id, so the path alone names the record.
    const probe = fact('probe', 2, { path, responseBody: '{"title":"Plan"}' })
    const s = exportSnapshotOf([grant, probe], 'probe')
    const claims = { ...s.claims, transcript: ['probe'], priorRunGrants: ['grant'] }
    const snapshot = { ...s, claims }
    return {
      object: probeReachOf(snapshot, probe).object(grant),
      touching: priorRunExchangesOf(snapshot).touching.map(f => f.exchangeId),
      pollution: grantFactOf(snapshot, NO_RUN_AUTHORITY)?.code ?? null,
    }
  }
  const TIED = { object: true, touching: ['grant'], pollution: SEALED_GRANT_BEFORE_PROBE }
  const UNTIED = { object: false, touching: [], pollution: null }

  for (const id of ['7', UUID])
    for (const query of ['', '?expand=owner', '?tag=a&tag=b', '?next=/teams/9'])
      test(`/docs/${id}${query}: the grant is tied, one on another record is not`, () => {
        assert.deepEqual(readingsOf(`/docs/${id}${query}`, id), TIED)
        assert.deepEqual(readingsOf(`/docs/${id}${query}`, '8'), UNTIED)
      })
})

describe('the owner a read stated before the probe', () => {
  const probe = fact('probe', 5, {
    ...{ method: 'PATCH', path: '/orders/7', requestHeaders: JSON_TYPE },
    ...{ requestBody: '{"note":"x"}', responseBody: '{"id":7,"user_id":2}' },
  })
  const referencesOf = (readPath: string, beside: readonly KisFact[] = []) => {
    const read = fact('read', 1, {
      ...{ path: readPath, actorPersona: 'owner_a', responseBody: '{"id":7,"user_id":1}' },
    })
    const snapshot = exportSnapshotOf([read, ...beside, probe], 'probe')
    const probed = requestObjectOf('/orders/{id}', probe.path)
    return preWriteRecordOf(snapshot, probe, probed, new Set(['1', '2']))?.references ?? null
  }
  const patch = (path: string): KisFact =>
    fact('patch', 3, {
      ...{ method: 'PATCH', path, actorPersona: 'owner_a', requestHeaders: JSON_TYPE },
      ...{ requestBody: '{"user_id":2}', responseBody: '{"ok":true}' },
    })
  const OWNER = [{ name: 'user', value: '1' }]

  for (const path of ['/orders/7', '/orders/7?expand=user', '/orders/7?next=/teams/9']) {
    test(`${path}: the owner is stated`, () => {
      assert.deepEqual(referencesOf(path), OWNER)
    })
    test(`${path}: a write on the record in between ends it, with or without a query`, () => {
      assert.equal(referencesOf(path, [patch('/orders/7')]), null)
      assert.equal(referencesOf(path, [patch('/orders/7?notify=1')]), null)
    })
    test(`${path}: a write on another record leaves it standing`, () => {
      assert.deepEqual(referencesOf(path, [patch('/orders/8?notify=1')]), OWNER)
    })
  }
  test('CLEAN: the queried read of another record states nothing', () => {
    assert.equal(referencesOf('/orders/8?expand=user'), null)
  })
})
