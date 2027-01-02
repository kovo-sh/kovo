/**
 * Rung-1 (<5s, `$0`, loopback only) pins for slots a round fills more than once, and for the one probe it proves:
 *   - a `serial_twin_race` holds one `freshState` / `beforeRead` / `afterRead` per twin (a later twin adds its exchange);
 *   - a second `kovo.probe` is refused and never sent; once the script caught it, the first probe settles alone;
 *   - an unused extra victimCanary never hides the hop that really broke (`missingOwnerCanaryDiagnostic`).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const recorded = (exchangeId: string, seq: number, roleTag?: string): RecordedProveExchange => ({
  exchangeId,
  seq,
  origin: 'http://127.0.0.1:1',
  method: 'GET',
  path: '/fixture-a/coupons/c',
  pathAndQuery: '/fixture-a/coupons/c',
  query: {},
  rawRequestUrl: '/fixture-a/coupons/c',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'member_a',
  actorTenant: 'org_a',
  actorRole: null,
  credentialFingerprint: 'fp-member-a',
  usedHandles: [],
  ...(roleTag === undefined ? {} : { roleTag }),
})

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'sess-owner-0b7c1d9e44' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'sess-peer-61f2a8c03d' },
]

describe('a race binds one freshState / beforeRead / afterRead per twin', () => {
  it('serial_twin_race: a later twin adds its exchanges to the slots, never strips the first twin of them', async t => {
    let next = 0
    // Clean app: a coupon is redeemed once, atomically.
    const redeemed = new Set<string>()
    const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
      if (actor === null) return [401, { error: 'unauthorized' }]
      if (method === 'POST' && url.pathname === '/coupons')
        return [201, { code: `cpn-${++next}a7f3` }]
      const code = String(json['code'] ?? url.searchParams.get('code'))
      if (method === 'GET') return [200, { code, balance: redeemed.has(code) ? 90 : 100 }]
      if (redeemed.has(code)) return [409, { error: 'already_redeemed' }]
      redeemed.add(code)
      return [200, { ok: true }]
    })
    const { host } = loopbackProveHost(t, origin, PERSONAS)
    const out = await host.runProofScript({
      oracle: 'serial_twin_race',
      script: `
        const owner = kovo.user('owner')
        await kovo.setup(async () => (await (await owner.fetch('/coupons', { method: 'POST', json: {} })).json()).code)
        const redeem = code => () => owner.fetch('/redeem', { method: 'POST', json: { code } })
        await kovo.probe(code => kovo.sync([redeem(code), redeem(code)]), {
          observe: code => owner.fetch('/coupon?code=' + code),
          params: { statePath: 'balance' },
        })`,
    })
    assert.equal(out.confirmed, false, 'clean app: 0 FP')
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    const held = (slot: string) => (out.trace ?? []).filter(l => l.includes(` [${slot}] `)).length
    const slots = ['freshState', 'beforeRead', 'parallel', 'serial', 'afterRead']
    assert.deepEqual(slots.map(held), [2, 2, 2, 2, 2], JSON.stringify(out.trace))
  })
})

describe('one script proves one probe', () => {
  const run = async (t: TestContext, probes: string) => {
    // Clean app: only the owner reads its item.
    const origin = await startJsonFixture(t, PERSONAS, ({ actor }) =>
      actor === 'owner' ? [200, { id: '7' }] : [403, { error: 'forbidden' }],
    )
    const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
    const script = `
      const read = id => () => kovo.user('peer').fetch('/api/items/' + id)
      await kovo.user('owner').fetch('/api/items/7')
      ${probes}
    `
    return { counters, out: await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script }) }
  }

  it('a second probe is refused', async t => {
    const { out } = await run(t, 'await kovo.probe(read(7))\nawait kovo.probe(read(8))')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.match(out.hint ?? '', /kovo\.probe: a script proves one probe/)
  })

  it('a caught second probe never reaches the wire: the first one settles alone (0 FP)', async t => {
    const { out } = await run(
      t,
      'await kovo.probe(read(7))\ntry { await kovo.probe(read(8)) } catch {}\nawait kovo.control("afterRead", read(7))',
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out))
    assert.ok(
      (out.trace ?? []).some(l => l.includes('/api/items/7')),
      JSON.stringify(out.trace),
    )
    assert.ok(!(out.trace ?? []).some(l => l.includes('/api/items/8')), JSON.stringify(out.trace))
  })

  it('clean twin: one probe settles and rejects on its own facts (0 FP)', async t => {
    const { out, counters } = await run(t, 'await kovo.probe(read(7))')
    assert.equal(out.confirmed, false)
    assert.notEqual(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.notEqual(out.reasonCode, 'ambiguous_probe_tag', JSON.stringify(out))
    assert.equal(counters.get('coding_prove.universal.ambiguous_probe_tag') ?? 0, 0)
  })
})

describe('missing-owner diagnostic with several victimCanary mints', () => {
  const mint = (handle: string): ProveCanaryMint => ({
    handle,
    kind: 'victimCanary',
    plaintext: `kovo_tc_${handle}`,
  })
  const mints = [mint('sent'), mint('spare')]
  const setup = (usedHandles: readonly string[], status: number): RecordedProveExchange => ({
    ...recorded('s1', 1, 'victimSetup'),
    method: 'POST',
    status,
    usedHandles: [...usedHandles],
  })

  it('an unused spare mint never masks the rejected setup, in either mint order', () => {
    for (const canaries of [mints, [...mints].reverse()]) {
      const out = missingOwnerCanaryDiagnostic(canaries, [setup(['sent'], 422)], 'read')
      assert.equal(out.reasonCode, 'setup_rejected_non2xx', out.hint)
      assert.doesNotMatch(out.hint, /never reached the wire/)
    }
  })

  it('clean twin: no mint on the wire still names the untransmitted handle', () => {
    const out = missingOwnerCanaryDiagnostic(mints, [setup([], 201)], 'read')
    assert.equal(out.reasonCode, 'victim_canary_handle_not_transmitted')
  })

  it('a sent formatted baseline id never stands in for an untransmitted seed', () => {
    const below: ProveCanaryMint = { ...mint('below'), plaintext: 'below', format: 'slug' }
    const out = missingOwnerCanaryDiagnostic(
      [mint('spare'), below],
      [setup(['below'], 201)],
      'read',
    )
    assert.equal(out.reasonCode, 'victim_canary_handle_not_transmitted')
  })
})
