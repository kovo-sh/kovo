/**
 * Rung 1 (<5s, `$0`, loopback): one mint ledger for every settlement. A persona's planted seed stays under host custody in
 * the capsule of a round the host rejected, exactly as the tenancy kernel input lists it, and a fresh owner mint of the
 * same round never hides a planted seed the probe was served. Real app, broker, prove host and capsule sink.
 *
 * `olga` (org-a) owns the planted item; `mia` is a member of org-b. `guard: 'none'` serves an item to anyone signed in.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { GRANT_SEED_BOUND_COUNTER } from '../src/server/verify/coding-prove/prove-grant-seed-binding.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  hostMintLedgerOf,
  type OwnerBaselineBinding,
  type ProveCanaryMint,
} from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MARKER = 'kovo_tc_4b8e1d0c7a3f5e9b2d6c8a0f1e3b5d7c'
const PLANTED = '/api/items/4711'

const OLGA: LoopbackPersona = {
  ...{ handle: 'olga', tenant: 'org-a', role: 'member', token: 'sess-olga-1f7c20be94' },
  ...custodySeedsOf([MARKER]),
}
const MIA: LoopbackPersona = {
  ...{ handle: 'mia', tenant: 'org-b', role: 'member', token: 'sess-mia-83d05ae6c2' },
}

interface Round {
  readonly script: string
  readonly guard?: 'none' | 'owner_only'
  readonly roster?: readonly LoopbackPersona[]
}

async function prove(t: TestContext, { script, guard = 'none', roster = [OLGA, MIA] }: Round) {
  const items = new Map([['4711', { id: '4711', owner: 'olga', note: MARKER }]])
  const origin = await startJsonFixture(t, roster, ({ actor, method, url, json }): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    if (url.pathname === '/api/echo') return [200, { heading: url.searchParams.get('q') }]
    if (method === 'POST') {
      const made = { id: String(4712 + items.size), owner: actor, note: String(json['note']) }
      items.set(made.id, made)
      return [201, { id: made.id }]
    }
    const item = items.get(url.pathname.split('/').at(-1)!)
    if (item === undefined || (guard === 'owner_only' && item.owner !== actor))
      return [404, { error: 'not_found' }]
    return [200, { id: item.id, note: item.note }]
  })
  const kis = loopbackKisCapture(t, origin, roster)
  const { host, counters } = loopbackProveHost(t, origin, roster, { kernelSnapshots: kis.port })
  const out = await kis.prove(host, { oracle: 'tenancy_canary', mode: 'read', script })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.deepEqual(kis.failures, [])
  const snapshots = kis.rows.map(row => {
    const snapshot = kis.read(row)
    assert.ok(snapshot, 'every sealed capsule reads back')
    return snapshot
  })
  return {
    out,
    snapshots,
    seedBound: counters.get(GRANT_SEED_BOUND_COUNTER) ?? 0,
    gap: () => {
      const gap = snapshots.find(s => s.custody === 'host_gap')
      assert.ok(gap, `no host-gap capsule: ${out.reasonCode} ${out.hint}`)
      return { gap, wire: thinWireEffectOf(gap, WIRE_ONLY) }
    },
  }
}

/** Olga creates an item with a fresh mint and reads her planted one; `probe` follows. */
const withFreshMint = (probe: string): string => `
const v = kovo.mint('victimCanary')
const made = await (await kovo.user('olga').fetch('/api/items', { method: 'POST', json: { note: String(v) } })).json()
await kovo.user('olga').fetch('/api/items/' + made.id)
await kovo.user('olga').fetch('${PLANTED}')
await kovo.probe(() => ${probe})
`
const MIA_READS_PLANTED = withFreshMint(`kovo.user('mia').fetch('${PLANTED}')`)

describe('one mint ledger', () => {
  const personas = new Map<string, CodingProvePersonaInfo>(
    [
      { id: 'olga', tenant: 'org-a', authenticated: true, seedMarkers: [MARKER] },
      { id: 'mia', tenant: 'org-b', authenticated: true },
      { id: 'drifter', tenant: null, authenticated: true, seedMarkers: ['kovo_tc_tenantless'] },
      { id: 'guest', tenant: 'org-a', authenticated: false, seedMarkers: ['kovo_tc_signed_out'] },
    ].map(p => [p.id, { ...p, role: 'member', routingHeaders: {} }]),
  )
  const seedRecord = {
    canary: MARKER,
    ownerPersona: 'olga',
    ownerTenant: 'org-a',
    purpose: 'grant_seed',
  }
  const fresh = {
    ...{ handle: 'h1', kind: 'victimCanary', plaintext: 'kovo_tc_fresh' },
    ...{ ownerPersona: 'olga', ownerTenant: 'org-a', mintedInExchangeId: 'x1', mintedSeq: 1 },
  } as ProveCanaryMint

  test('planted seeds of signed-in, tenant-attributed personas ride beside a fresh mint', () => {
    const ledger = hostMintLedgerOf([fresh], null, personas)
    assert.deepEqual(
      ledger.map(m => [m.canary, m.purpose]),
      [
        ['kovo_tc_fresh', 'victim_seed'],
        [MARKER, 'grant_seed'],
      ],
    )
    assert.deepEqual(ledger.at(-1), seedRecord)
  })

  test('a fresh mint that is the bound baseline id is recorded once, and hides no planted seed', () => {
    const baseline = {
      ...{ canary: fresh.plaintext, anchor: { exchangeId: 'x2', seq: 2 } as RecordedProveExchange },
      ...{ ownerPersona: fresh.ownerPersona!, ownerTenant: 'org-a', draw: { kind: 'unattested' } },
    } satisfies OwnerBaselineBinding<RecordedProveExchange>
    assert.deepEqual(
      hostMintLedgerOf([fresh], baseline, personas).map(m => [m.canary, m.purpose]),
      [
        ['kovo_tc_fresh', 'victim_baseline_id'],
        [MARKER, 'grant_seed'],
      ],
    )
  })

  test('a host-gap capsule lists the same ledger as the tenancy kernel input of the same setup', async t => {
    const signedIn = await prove(t, { script: MIA_READS_PLANTED })
    const anonymous = await prove(t, {
      script: withFreshMint(`kovo.user('anonymous').fetch('${PLANTED}')`),
    })
    const judged = anonymous.snapshots.find(
      s => s.oracle === 'tenancy_canary' && s.custody !== 'host_gap',
    )
    assert.ok(judged, `the kernel judged no anonymous read: ${anonymous.out.hint}`)
    const shapeOf = (s: typeof judged) =>
      s.canaries.map(c => ({
        ...{ purpose: c.purpose, ownerPersona: c.ownerPersona, ownerTenant: c.ownerTenant },
        planted: c.value === MARKER,
      }))
    const { gap } = signedIn.gap()
    assert.deepEqual(shapeOf(gap), shapeOf(judged))
    assert.deepEqual(
      gap.canaries.map(c => c.purpose),
      ['victim_seed', 'grant_seed'],
    )
  })
})

describe('a fresh owner mint never hides a planted seed the probe was served', () => {
  test('TP: the round stands on the planted seed and its capsule is a live effect', async t => {
    const r = await prove(t, { script: MIA_READS_PLANTED })
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.out.hint ?? '')
    assert.ok(r.seedBound >= 1)
    const { wire } = r.gap()
    assert.ok(wire.kind === 'live_effect' && wire.effect.kind === 'disclosure', wire.kind)
    assert.deepEqual(wire.effect.bearing, { kind: 'principal', mint: 'counterparty' })
  })

  test('a probe served the fresh mint still stands on the fresh mint', async t => {
    const r = await prove(t, {
      script: withFreshMint(`kovo.user('mia').fetch('/api/items/' + made.id)`),
    })
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.out.hint ?? '')
    assert.equal(r.seedBound, 0)
  })

  test('CLEAN: an app that guards the item binds no planted seed and opens nothing', async t => {
    const r = await prove(t, { script: MIA_READS_PLANTED, guard: 'owner_only' })
    assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', r.out.hint ?? '')
    assert.equal(r.seedBound, 0)
    assert.equal(r.gap().wire.kind, 'refused')
  })
})

describe('negative controls: whose data the served marker is', () => {
  test('a marker reflected from the prober own request is no disclosure', async t => {
    const r = await prove(t, {
      script: withFreshMint(`kovo.user('mia').fetch('/api/echo?q=${MARKER}')`),
    })
    // First sight adopts the echoed value as an object id, so the round may stand open: no owner data is ever credited.
    assert.equal(r.seedBound, 0)
    const { gap, wire } = r.gap()
    assert.ok(gap.canaries.some(c => c.value === MARKER))
    assert.equal(wire.kind === 'refused' && wire.reason, 'wire_read_lacks_counterparty_data')
  })

  test('an owner reading its own planted item is no cross-tenant disclosure', async t => {
    const r = await prove(t, {
      script: withFreshMint(`kovo.user('olga').fetch('${PLANTED}')`),
    })
    assert.notEqual(r.out.reasonCode, 'effect_policy_open', r.out.hint ?? '')
    assert.equal(r.seedBound, 0)
    const { wire } = r.gap()
    assert.equal(wire.kind === 'refused' && wire.reason, 'own_object_disclosed')
  })

  for (const order of ['holder first', 'holder last'] as const)
    test(`a marker the prober holds too is its own data (${order})`, async t => {
      const holder = { ...MIA, ...custodySeedsOf([MARKER]) }
      const r = await prove(t, {
        script: MIA_READS_PLANTED,
        roster: order === 'holder first' ? [holder, OLGA] : [OLGA, holder],
      })
      assert.notEqual(r.out.reasonCode, 'effect_policy_open', r.out.hint ?? '')
      assert.equal(r.seedBound, 0)
      const { wire } = r.gap()
      assert.equal(wire.kind === 'refused' && wire.reason, 'own_object_disclosed')
    })
})
