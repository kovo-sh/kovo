/**
 * Thin wire, non-authz claims (rung 1, `<5s`, `$0`, unmocked): real host-gap capsules through the real `$0` check.
 *   - a non-authz claim is never refused for carrying the actor's own host mint;
 *   - a claim on a sink (`effectPlane: 'sink_boundary'`) is reviewed from source alone: neither its answer nor a changed
 *     row proves it, and a sensor that saw no row change does not refute it;
 *   - a cross-site claim is reviewed from source alone too, unless its capsule seals the one redirect its recording left open;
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
  type LiveEffectOn,
  type LiveEffectWitness,
  type SealedEffectSource,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type { KisCanary, KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import type { CrossSiteRedirect } from '../src/server/verify/replay/kis-cross-site-redirect-codec.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { reviewedContractOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { SENSOR_SAW_MUTATION, WIRE_ONLY } from './helpers/review-offer.ts'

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

/** SYNTHETIC: the prober reads the object around its own write, and the sent title shows only afterwards. */
const readOf = (exchangeId: string, seq: number, title: string): KisFact => ({
  exchangeId,
  seq,
  origin: 'http://127.0.0.1:4000',
  method: 'GET',
  path: '/fixture-b/items/41',
  requestHeaders: {},
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ id: 41, title }),
  actorPersona: 'member-a',
  actorTenant: 'tenant-a',
})

/** A CRUD write of the title between two reads by `reader`. */
const crudWrite = (
  oracle: string,
  effects: SealedEffectSource,
  answer: Partial<KisFact> = {},
  reader = 'member-a',
) =>
  thinWireEffectOf(
    captureHostGapSnapshot(
      {
        oracle,
        reasonCode: 'host_gap',
        reason: 'host rejected the round',
        missingFact: null,
        facts: [
          { ...readOf('before', 1, 'draft one'), actorPersona: reader },
          {
            ...readOf('probe', 2, 'draft two'),
            method: 'PUT',
            requestHeaders: { 'content-type': 'application/json' },
            requestBody: { title: 'draft two' },
            ...answer,
          },
          { ...readOf('after', 3, 'draft two'), actorPersona: reader },
        ],
        claims: {
          probe: 'probe',
          before: 'before',
          after: 'after',
          anonControls: [],
          controls: [],
          transcript: ['before', 'probe', 'after'],
        },
        canaries: [],
      },
      { personas: [{ handle: 'member-a', tenantRef: 'tenant-a', role: 'member' }] },
    ),
    effects,
  )

const SINK_ROUTES = [
  'query_differential',
  'compute_expr',
  'oob_custody',
  'file_boundary',
  'header_contract',
  'timing_dose',
  'blind_exec_sentinel',
  'xss_stored',
]
/** Every name a sink capsule is sealed under: the route's own, and the label of the browser kernel's capsules. */
const SINK_LABELS = [...SINK_ROUTES, 'browser_exec']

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
    case 'live_effect': {
      if (s.effect.kind !== 'disclosure') return s.effect.kind
      const { bearing } = s.effect
      return `disclosure:${bearing.kind === 'principal' ? bearing.mint : bearing.kind}`
    }
  }
}

describe('sink-boundary non-authz claims', () => {
  for (const method of ['GET', 'POST'] as const)
    for (const [name, effects] of [
      ['no sensor', WIRE_ONLY],
      ['a db_row_noop', SENSOR_SAW_NOOP],
    ] as const)
      test(`compute_expr ${method} with the actor's own mint and ${name} is reviewed from source, never refused`, () => {
        assert.equal(settle('compute_expr', { method }, effects), 'source_only')
      })

  for (const oracle of SINK_LABELS) {
    test(`CE-1 ${oracle}: a write that changed a row is no proof of the sink`, () => {
      for (const effects of [WIRE_ONLY, SENSOR_SAW_MUTATION, SENSOR_SAW_NOOP])
        assert.deepEqual(crudWrite(oracle, effects), {
          kind: 'source_only',
          witness: { kind: 'served_only', probeExchangeId: 'probe', status: 200 },
          bearing: 'fact_not_decisive',
        })
    })

    test(`CE-2 ${oracle}: a no-op never refutes a stateless POST, a refusal does`, () => {
      assert.equal(settle(oracle, { method: 'POST' }, SENSOR_SAW_NOOP), 'source_only')
      for (const method of ['GET', 'POST'] as const)
        for (const effects of [WIRE_ONLY, SENSOR_SAW_NOOP])
          assert.equal(settle(oracle, { method, status: 403 }, effects), 'probe_not_served')
    })
  }

  test('a redirect that acknowledges nothing stands only where the write provably landed', () => {
    const elsewhere = { status: 302, responseHeaders: { location: 'https://app-b.test/done' } }
    assert.equal(crudWrite('compute_expr', WIRE_ONLY, elsewhere).kind, 'source_only')
    const lone = { method: 'POST', status: 302, headers: elsewhere.responseHeaders } as const
    assert.equal(settle('compute_expr', lone, SENSOR_SAW_MUTATION), 'source_only')
    assert.equal(settle('compute_expr', lone, WIRE_ONLY), 'probe_not_served')
    assert.equal(settle('compute_expr', lone, SENSOR_SAW_NOOP), 'probe_not_served')
  })

  test('an answer that shows nothing is no disclosure', () => {
    const post = (p: Omit<Probe, 'method'>, effects = WIRE_ONLY): string =>
      settle('compute_expr', { method: 'POST', ...p }, effects)
    assert.equal(post({ body: {} }), 'source_only', 'no leaf')
    assert.equal(post({ body: {} }, SENSOR_SAW_NOOP), 'source_only', 'a sink need write no row')
    assert.equal(post({ headers: { 'x-kovo-truncated': '1' } }), 'source_only', 'a cut body')
    const redirect = (location: string) => post({ status: 302, headers: { location } })
    assert.equal(redirect('/fixture-b/9'), 'source_only', 'a Post-Redirect-Get serves no answer')
    assert.equal(redirect('/login'), 'probe_not_served', 'a login bounce landed nothing')
    assert.equal(post({ status: 403 }), 'probe_not_served')
  })
})

describe('cross-site claims', () => {
  /** SYNTHETIC: the signed-out arm was sent elsewhere, and the probe was served. */
  const roundOf = (oracle: string, crossSiteRedirect?: CrossSiteRedirect) => {
    const probe = readOf('probe', 3, 'draft one')
    const turned: KisFact = {
      ...{ ...readOf('turned', 1, ''), status: 302, responseBody: '' },
      responseHeaders: { location: '/connexion' },
      ...{ actorPersona: 'anonymous', actorTenant: null },
    }
    return captureHostGapSnapshot(
      {
        ...{ oracle, reasonCode: 'effect_policy_open', reason: 'open', missingFact: null },
        facts: [turned, probe],
        claims: {
          ...{ probe: 'probe', anonControls: ['turned'], controls: [] },
          transcript: ['turned', 'probe'],
        },
        canaries: [],
      },
      crossSiteRedirect === undefined ? {} : { crossSiteRedirect },
    )
  }
  const redirected = { exchangeId: 'turned', status: 302 } as const
  const PLANES: readonly CrossSiteRedirect[] = [
    { oracle: 'browser_clickjacking', framed: 'probe', redirected, landing: null },
    {
      ...{ oracle: 'browser_sso', redeem: 'probe', derived: null, redirected, landing: null },
      callback: { senderOrigin: 'http://127.0.0.1:4000', delivery: 'navigation' },
    },
  ]

  for (const oracle of ['browser_clickjacking', 'browser_sso', 'browser_csrf', 'browser_cswsh'])
    test(`${oracle}: a served page alone is never a live effect, whatever a sensor saw`, () => {
      for (const effects of [WIRE_ONLY, SENSOR_SAW_MUTATION])
        assert.notEqual(thinWireEffectOf(roundOf(oracle), effects).kind, 'live_effect')
      assert.deepEqual(crudWrite(oracle, WIRE_ONLY, {}, 'owner-a'), {
        kind: 'source_only',
        witness: { kind: 'served_only', probeExchangeId: 'probe', status: 200 },
        bearing: 'fact_not_decisive',
      })
    })

  for (const plane of PLANES)
    test(`${plane.oracle}: the sealed open redirect is its live effect, and no other claim's`, () => {
      const settled = thinWireEffectOf(roundOf(plane.oracle, plane), WIRE_ONLY)
      assert.ok(settled.kind === 'live_effect')
      assert.deepEqual(settled.effect, {
        kind: 'cross_site_redirect_open',
        probeExchangeId: 'probe',
      })
      for (const other of ['browser_csrf', 'tenancy_canary']) {
        const capsule = roundOf(other, plane)
        assert.equal(capsule.crossSiteRedirect, undefined)
        const wire = thinWireEffectOf(capsule, WIRE_ONLY)
        assert.ok(wire.kind !== 'live_effect' || wire.effect.kind !== 'cross_site_redirect_open')
      }
    })
})

describe('clean twins keep their vetoes', () => {
  test('TP twin: the same CRUD write stays a live effect under an access-control claim', () => {
    const s = crudWrite('tenancy_canary', WIRE_ONLY, {}, 'owner-a')
    assert.ok(s.kind === 'live_effect' && s.effect.kind === 'state_delta')
  })

  test('the same CRUD write under a state-plane defect claim is reviewed from source', () => {
    assert.equal(crudWrite('serial_twin_race', WIRE_ONLY).kind, 'source_only')
  })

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
    assert.equal(settle('tenancy_canary', { method: 'POST' }, WIRE_ONLY), 'accepted_write')
  })

  for (const [oracle, unseen] of [
    ['temporal_revocation', 'accepted_write'], // argued as an access-control claim (`factScopeOf`)
    ['mixed_op_race', 'source_only'],
    ['serial_twin_race', 'source_only'],
  ] as const)
    test(`${oracle}: a state-plane non-authz POST is refused on a no-op`, () => {
      assert.equal(settle(oracle, { method: 'POST' }, SENSOR_SAW_NOOP), 'db_sensor_confirmed_noop')
      assert.equal(settle(oracle, { method: 'POST' }, WIRE_ONLY), unseen)
    })
})

describe('the declared effect plane', () => {
  test('exactly the eight sink routes claim sink_boundary, and each is non-authz', () => {
    const sinks = describeOracles().filter(r => r.spec.effectPlane === 'sink_boundary')
    assert.deepEqual(sinks.map(r => r.canonical).sort(), [...SINK_ROUTES].sort())
    assert.ok(sinks.every(routeSettlesNonAuthz))
  })

  test('exactly the cross-site routes claim cross_site_boundary', () => {
    const crossSite = describeOracles().filter(r => r.spec.effectPlane === 'cross_site_boundary')
    assert.deepEqual(crossSite.map(r => r.canonical).sort(), [
      'browser_clickjacking',
      'browser_csrf',
      'browser_cswsh',
      'browser_sso',
      'csrf_bypass',
    ])
  })

  test('CE-7: an exported artifact download stays an authz claim on state', () => {
    const route = describeOracles().find(r => r.canonical === 'exported_artifact_download')
    assert.equal(route?.spec.nonAuthz, false)
    assert.equal(route?.spec.effectPlane, 'state')
  })

  test('an alias and a sealed label follow their route; an unroutable name claims state', () => {
    assert.equal(routeEffectPlaneOf('ssti'), 'sink_boundary')
    assert.equal(routeEffectPlaneOf('browser_exec'), 'sink_boundary')
    assert.equal(routeEffectPlaneOf('access_control'), 'state')
    assert.equal(routeEffectPlaneOf('no_such_route'), 'state')
  })

  test('a browser capsule and an xss_stored claim ask one question', () => {
    assert.equal(reviewedContractOf('browser_exec'), reviewedContractOf('xss_stored'))
  })
})

test('CE-7: a bare answer is no live effect, at compile time', () => {
  const carrier = { kind: 'decoded_leaves', leafCount: 1 } as const
  const read = { kind: 'disclosure', probeExchangeId: 'p', carrier } as const
  const live: LiveEffectWitness = { ...read, bearing: { kind: 'principal', mint: 'none' } }
  // @ts-expect-error a defect claim's answer never carries a Tier 2 review
  const answer: LiveEffectWitness = { ...read, bearing: { kind: 'answer' } }
  // @ts-expect-error nor does a read of the actor's own mint
  const own: LiveEffectWitness = { ...read, bearing: { kind: 'principal', mint: 'own' } }
  assert.equal(new Set([live, answer, own]).size, 3)

  const access: LiveEffectOn<'access_control', 'state'> = live
  // @ts-expect-error a defect claim has no live effect, whatever its probe obtained
  const defect: LiveEffectOn<'not_access_control', 'state'> = live
  // @ts-expect-error nor has a cross-site claim, an access-control one (`browser_sso`) included
  const crossSite: LiveEffectOn<'access_control', 'cross_site_boundary'> = live
  // @ts-expect-error nor a claim on a sink
  const sink: LiveEffectOn<'access_control', 'sink_boundary'> = live
  assert.deepEqual([access, defect, crossSite, sink], [live, live, live, live])
})
