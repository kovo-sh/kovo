/**
 * Thin wire, non-authz claims (rung 1, `<5s`, `$0`, unmocked): real host-gap capsules through the real `$0` check.
 *   - a non-authz claim is never refused for carrying the actor's own host mint;
 *   - a route whose effect shows in the probe's own answer (`effectPlane: 'response'`) is settled on that answer, so a
 *     sensor that saw no row change does not refute its `POST`; the answer alone proves nothing (`source_only`);
 *   - clean twins: every authz claim and every state-plane claim keeps both vetoes on the same wire facts.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  describeOracles,
  routeEffectPlaneOf,
  routeSettlesNonAuthz,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  thinWireEffectOf,
  type SealedEffectSource,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type { KisCanary, KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const OWN_MINT = 'kovo-own-5b1e77c0d924'

/** SYNTHETIC: a DB sensor that bracketed the probe cleanly and saw no row change. */
const SENSOR_SAW_NOOP: SealedEffectSource = {
  runId: 'run',
  port: {
    kind: 'bound',
    effectForProbe: (_runId, probeExchangeId) => ({
      kind: 'db_row_noop',
      probeExchangeId,
      plane: 'db_row',
      custody: 'bracketed_clean',
      captureIntegrity: 'complete',
      attestationSha256: 'e'.repeat(64),
    }),
  },
}

const ownCanary: KisCanary = {
  value: OWN_MINT,
  purpose: 'victim_seed',
  ownerPersona: 'member-a',
  ownerTenant: 'tenant-a',
  mintedInExchangeId: null,
  mintedSeq: 0,
}

interface Probe {
  readonly method: 'GET' | 'POST'
  readonly status?: number
  readonly body?: unknown
  readonly headers?: Record<string, string>
}

const settle = (oracle: string, p: Probe, effects: SealedEffectSource): string => {
  const body = p.body ?? { rendered: '7006652', note: OWN_MINT }
  const probe: KisFact = {
    exchangeId: 'probe',
    seq: 1,
    origin: 'http://127.0.0.1:4000',
    method: p.method,
    path: '/fixture-b/preview',
    requestHeaders: { 'content-type': 'application/json' },
    ...(p.method === 'POST' ? { requestBody: { tpl: '{{1234*5678}}' } } : {}),
    status: p.status ?? 200,
    responseHeaders: p.headers ?? { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    actorPersona: 'member-a',
    actorTenant: 'tenant-a',
  }
  const gap = captureHostGapSnapshot(
    {
      oracle,
      reasonCode: 'host_gap',
      reason: 'host rejected the round',
      missingFact: null,
      facts: [probe],
      claims: { probe: 'probe', anonControls: [], controls: [], transcript: ['probe'] },
      canaries: [ownCanary],
    },
    { personas: [{ handle: 'member-a', tenantRef: 'tenant-a', role: 'member' }] },
  )
  const s = thinWireEffectOf(gap, effects)
  switch (s.kind) {
    case 'refused':
      return s.reason
    case 'source_only':
      return s.kind
    case 'live_effect':
      return s.effect.kind === 'disclosure' ? `disclosure:${s.effect.mint}` : s.effect.kind
  }
}

describe('response-plane non-authz claims', () => {
  for (const method of ['GET', 'POST'] as const)
    for (const [name, effects] of [
      ['no sensor', WIRE_ONLY],
      ['a db_row_noop', SENSOR_SAW_NOOP],
    ] as const)
      test(`compute_expr ${method} with the actor's own mint and ${name} is reviewed from source, never refused`, () => {
        assert.equal(settle('compute_expr', { method }, effects), 'source_only')
      })

  test('an answer that shows nothing is no disclosure', () => {
    const post = (p: Omit<Probe, 'method'>, effects = WIRE_ONLY): string =>
      settle('compute_expr', { method: 'POST', ...p }, effects)
    assert.equal(post({ body: {} }), 'source_only', 'no leaf')
    assert.equal(post({ body: {} }, SENSOR_SAW_NOOP), 'db_sensor_confirmed_noop')
    assert.equal(post({ headers: { 'x-kovo-truncated': '1' } }), 'source_only', 'a cut body')
    const redirect = (location: string) => post({ status: 302, headers: { location } })
    assert.equal(redirect('/fixture-b/9'), 'source_only', 'a Post-Redirect-Get serves no answer')
    assert.equal(redirect('/login'), 'probe_not_served', 'a login bounce landed nothing')
    assert.equal(post({ status: 403 }), 'probe_not_served')
  })
})

describe('clean twins keep their vetoes', () => {
  test('tenancy_canary: own mint and a no-op POST are refused', () => {
    assert.equal(settle('tenancy_canary', { method: 'GET' }, WIRE_ONLY), 'own_object_disclosed')
    assert.equal(
      settle('tenancy_canary', { method: 'GET' }, SENSOR_SAW_NOOP),
      'own_object_disclosed',
    )
    assert.equal(
      settle('tenancy_canary', { method: 'POST' }, SENSOR_SAW_NOOP),
      'db_sensor_confirmed_noop',
    )
    assert.equal(settle('tenancy_canary', { method: 'POST' }, WIRE_ONLY), 'source_only')
  })

  for (const oracle of ['temporal_revocation', 'mixed_op_race', 'protocol_state'])
    test(`${oracle}: a state-plane non-authz POST is refused on a no-op`, () => {
      assert.equal(settle(oracle, { method: 'POST' }, SENSOR_SAW_NOOP), 'db_sensor_confirmed_noop')
      assert.equal(settle(oracle, { method: 'POST' }, WIRE_ONLY), 'source_only')
    })
})

describe('the declared effect plane', () => {
  test('every authz route claims state, and so does an unroutable name', () => {
    const response = describeOracles().filter(r => r.spec.effectPlane === 'response')
    assert.ok(response.some(r => r.canonical === 'compute_expr'))
    assert.ok(response.every(routeSettlesNonAuthz))
    assert.equal(routeEffectPlaneOf('no_such_route'), 'state')
    assert.equal(routeEffectPlaneOf('ssti'), 'response', 'an alias follows its route')
  })
})
