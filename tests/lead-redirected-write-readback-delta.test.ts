/**
 * Rung-1 (<5s, `$0`, 127.0.0.1 only): a lower-role write answered by a redirect that is no Post-Redirect-Get (another
 * origin, a prefixed path) still opens an advisory lead when the owner's sealed readback shows the value it wrote. Real
 * `CodingProveHost` + broker + kernel + live KIS taps, then the production selector and thin wire over the capsule.
 *   TP     the write landed: one lead, and the thin wire reads the same `state_delta`;
 *          the anonymous caller being sent to the same place takes nothing from that proof;
 *   CLEAN  the same redirect with nothing written, or a login redirect, admits no lead, shared with the anonymous
 *          caller or not.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'org-a', role: 'owner', token: 'tok-owner-a2-4be1' },
  { handle: 'mia', tenant: 'org-a', role: 'member', token: 'tok-mia-a2-97cd' },
]
const SETTINGS = '/workspace/settings'
const CROSS_ORIGIN = 'http://127.0.0.1:9/workspace/settings'
const PREFIXED = `/en${SETTINGS}`

const SCRIPT = `
  const put = (who, title) => kovo.user(who).fetch('${SETTINGS}', { method: 'PUT', json: { title } });
  const read = who => kovo.user(who).fetch('${SETTINGS}');
  await put('anonymous', 'nobody');
  await kovo.control('privilegedControl', () => put('owner', 'owner-set'));
  await kovo.control('beforeRead', () => read('owner'));
  await kovo.probe(() => put('mia', 'retitled by mia'));
  await kovo.control('afterRead', () => read('owner'));
`

interface App {
  /** Where the member's write is redirected. */
  readonly location: string
  readonly commits: boolean
  /** Where an anonymous write is redirected (`undefined`: it is answered `401`). */
  readonly anonLocation?: string
}

async function sealedRound(t: TestContext, app: App) {
  let title = 'draft'
  const origin = await startJsonFixture(
    t,
    PERSONAS,
    ({ actor, method, url, json }): FixtureReply => {
      if (url.pathname !== SETTINGS) return [404, { error: 'not_found' }]
      if (actor === null)
        return app.anonLocation === undefined
          ? [401, { error: 'unauthenticated' }]
          : [303, {}, { location: app.anonLocation }]
      if (method === 'PUT') {
        if (actor === 'owner' || app.commits) title = String(json.title)
        if (actor === 'mia') return [303, {}, { location: app.location }]
      }
      return [200, { id: 'ws_1', title }]
    },
  )
  const kis = loopbackKisCapture(t, origin, PERSONAS)
  const { host } = loopbackProveHost(t, origin, PERSONAS, {
    kernelSnapshots: kis.port,
    redirects: 'recorded',
  })
  const out = await kis.prove(host, { oracle: 'intra_tenant_rbac', script: SCRIPT })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.deepEqual(kis.failures, [])
  const rows = kis.rows.map(r => {
    const snapshot = kis.read(r)
    assert.ok(snapshot, `${r.id} hydrates`)
    return { id: r.id, snapshot }
  })
  const probed = rows.find(({ snapshot: s }) =>
    s.facts.some(f => f.exchangeId === s.claims.probe && f.status === 303),
  )
  assert.ok(probed, `the redirected probe was sealed: ${JSON.stringify(out)}`)
  return {
    selection: selectWireLeads({ rows, confirmed: [] }),
    wire: thinWireEffectOf(probed.snapshot, WIRE_ONLY),
    reasonCode: probed.snapshot.reasonCode,
  }
}

describe('a redirected write is judged by its sealed readback', { concurrency: true }, () => {
  for (const [name, location] of [
    ['another origin', CROSS_ORIGIN],
    ['a prefixed path', PREFIXED],
  ] as const) {
    test(`TP: ${name}, the write landed: one advisory lead`, async t => {
      const { selection, wire, reasonCode } = await sealedRound(t, { location, commits: true })
      assert.equal(reasonCode, 'effect_policy_open')
      assert.equal(wire.kind === 'live_effect' && wire.effect.kind, 'state_delta')
      assert.deepEqual(
        selection.leads.map(l => l.operationKey),
        [`PUT ${SETTINGS}`],
        JSON.stringify([...selection.drops]),
      )
    })

    test(`CLEAN: ${name}, nothing written: no lead`, async t => {
      const { selection, wire } = await sealedRound(t, { location, commits: false })
      assert.equal(wire.kind === 'refused' && wire.reason, 'probe_not_served')
      assert.deepEqual(selection.leads, [])
      assert.ok(selection.drops.has('probe_not_live_2xx'))
    })
  }

  test('TP: the write landed, though the anonymous caller is redirected to the same place', async t => {
    for (const location of [CROSS_ORIGIN, '/workspace']) {
      const app = { location, anonLocation: location, commits: true }
      const { selection } = await sealedRound(t, app)
      assert.deepEqual(
        selection.leads.map(l => l.operationKey),
        [`PUT ${SETTINGS}`],
        JSON.stringify([...selection.drops]),
      )
    }
  })

  test('CLEAN: a login redirect, or one the anonymous caller gets too with nothing written, is no live probe', async t => {
    for (const app of [
      { location: '/login', commits: true },
      { location: CROSS_ORIGIN, anonLocation: CROSS_ORIGIN, commits: false },
      { location: '/workspace', anonLocation: '/workspace', commits: false },
      { location: '/workspace?saved=1', anonLocation: '/workspace?denied=1', commits: false },
    ]) {
      const { selection } = await sealedRound(t, app)
      assert.deepEqual(selection.leads, [], app.location)
      assert.ok(selection.drops.has('probe_not_live_2xx'), app.location)
    }
  })
})
