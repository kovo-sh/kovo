/**
 * Rung-1 (<5s, `$0`, loopback only) pins for repeated single `kovo.bind` slots (the `serial_twin_race` pattern):
 *   - binding `freshState` / `beforeRead` / `afterRead` once per twin in one round keeps BOTH twins' exchanges in the
 *     slot (a later `kovo.bind` call adds, never strips the first binding);
 *   - a send-time / `kovo.diff` / host tag on a slot still leaves it on the first explicit binding (unchanged);
 *   - repeated bindings stay round-scoped (a fresh round's first binding moves the slot again);
 *   - an unrecorded id, a forged response, an array (no declared `kovo.d.ts` spelling) and a second exclusive slot on
 *     the same exchange all fail closed without recording anything;
 *   - several `kovo.prove` calls fill the ONE probe slot several times: the round rejects `ambiguous_probe_tag` naming
 *     the steps, while one call over the same transcript settles its probe;
 *   - an unused extra victimCanary never hides the hop that really broke (`missingOwnerCanaryDiagnostic`).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import {
  applyProveBindCall,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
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

const tags = (exchanges: readonly RecordedProveExchange[]): Array<[string, string | undefined]> =>
  exchanges.map(e => [e.exchangeId, e.roleTag])

const misuse = (fn: () => void, message: RegExp): void =>
  assert.throws(
    fn,
    (e: unknown) => e instanceof ProveSandboxApiMisuseError && message.test(e.message),
  )

describe('kovo.bind repeated single slots', () => {
  it('serial_twin_race: one freshState / beforeRead / afterRead per twin, bound call by call, keeps both twins', () => {
    const ids = ['f1', 'b1', 's1', 's2', 'a1', 'f2', 'b2', 'p1', 'p2', 'a2']
    const exchanges = ids.map((id, i) => recorded(id, i + 1))
    const bindings = newProveRoundBindings()
    const bind = (slots: Record<string, unknown>): void =>
      applyProveBindCall(bindings, exchanges, slots)
    // Serial twin, then the parallel twin, in the script's own send order (a response object or an id).
    bind({ freshState: { exchangeId: 'f1', status: 200 } })
    bind({ beforeRead: 'b1' })
    bind({ serial: ['s1', 's2'] })
    bind({ afterRead: 'a1' })
    bind({ freshState: 'f2' })
    bind({ beforeRead: { exchangeId: 'b2' } })
    bind({ parallel: ['p1', 'p2'] })
    bind({ afterRead: 'a2' })
    assert.deepEqual(tags(exchanges), [
      ['f1', 'freshState'],
      ['b1', 'beforeRead'],
      ['s1', 'serial'],
      ['s2', 'serial'],
      ['a1', 'afterRead'],
      ['f2', 'freshState'],
      ['b2', 'beforeRead'],
      ['p1', 'parallel'],
      ['p2', 'parallel'],
      ['a2', 'afterRead'],
    ])
    // Re-binding an exchange to the slot it already holds is idempotent.
    bind({ afterRead: 'a1' })
    assert.equal(exchanges.filter(e => e.roleTag === 'afterRead').length, 2)
    assert.equal(bindings.explicit, true)
  })

  it('a send-time tag still leaves the slot on the first explicit binding; later bindings add', () => {
    const exchanges = [recorded('sent', 1, 'afterRead'), recorded('r1', 2), recorded('r2', 3)]
    const bindings = newProveRoundBindings()
    applyProveBindCall(bindings, exchanges, { afterRead: 'r1' })
    assert.deepEqual(tags(exchanges), [
      ['sent', undefined],
      ['r1', 'afterRead'],
      ['r2', undefined],
    ])
    applyProveBindCall(bindings, exchanges, { afterRead: 'r2' })
    assert.deepEqual(tags(exchanges), [
      ['sent', undefined],
      ['r1', 'afterRead'],
      ['r2', 'afterRead'],
    ])
  })

  it('repeated bindings are round-scoped: a fresh round moves the slot again', () => {
    const exchanges = [recorded('r1', 1, 'freshState'), recorded('r2', 2)]
    applyProveBindCall(newProveRoundBindings(), exchanges, { freshState: 'r2' })
    assert.deepEqual(tags(exchanges), [
      ['r1', undefined],
      ['r2', 'freshState'],
    ])
  })

  it('fails closed on an unrecorded id, a forged response, an array and a second exclusive slot', () => {
    const exchanges = [recorded('f1', 1), recorded('f2', 2)]
    const bindings = newProveRoundBindings()
    applyProveBindCall(bindings, exchanges, { freshState: 'f1' })
    misuse(
      () => applyProveBindCall(bindings, exchanges, { freshState: 'nope' }),
      /kovo\.bind freshState: nope is not a recorded exchange of this round/,
    )
    misuse(
      () =>
        applyProveBindCall(bindings, exchanges, {
          freshState: { exchangeId: 'forged', status: 200 },
        }),
      /forged is not a recorded exchange of this round/,
    )
    misuse(
      () => applyProveBindCall(bindings, exchanges, { freshState: ['f1', 'f2'] }),
      /kovo\.bind freshState: expected an exchangeId or a kovo\.http response/,
    )
    misuse(
      () => applyProveBindCall(bindings, exchanges, { beforeRead: 'f1' }),
      /f1 already holds slot "freshState"/,
    )
    // Nothing above recorded a binding: f2 is untouched and the first binding stands alone.
    assert.deepEqual(tags(exchanges), [
      ['f1', 'freshState'],
      ['f2', undefined],
    ])
    assert.deepEqual([...(bindings.boundSlots.get('freshState') ?? [])], ['f1'])
    assert.equal(bindings.boundSlots.has('beforeRead'), false)
  })
})

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'sess-owner-0b7c1d9e44' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'sess-peer-61f2a8c03d' },
]

describe('several kovo.prove calls in one script', () => {
  const run = async (t: TestContext, proves: string) => {
    // Clean app: only the owner reads its item.
    const origin = await startJsonFixture(t, PERSONAS, ({ actor }) =>
      actor === 'owner' ? [200, { id: '7' }] : [403, { error: 'forbidden' }],
    )
    const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
    const script = `
      const read = id => () => kovo.http('peer', { method: 'GET', url: '/api/items/' + id })
      await kovo.http('owner', { method: 'GET', url: '/api/items/7' })
      ${proves}
    `
    return { counters, out: await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script }) }
  }

  it('rejects ambiguous_probe_tag naming every step that fills the probe slot', async t => {
    const { out, counters } = await run(
      t,
      'await kovo.prove({ probe: read(7) }); await kovo.prove({ probe: read(8) })',
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'ambiguous_probe_tag', JSON.stringify(out))
    assert.match(out.hint ?? '', /steps #\d+, #\d+ all fill the probe slot/)
    assert.match(out.hint ?? '', /one kovo\.prove call/)
    assert.equal(counters.get('coding_prove.universal.ambiguous_probe_tag'), 1)
  })

  it('clean twin: one kovo.prove call settles its probe and rejects on its own facts (0 FP)', async t => {
    const { out, counters } = await run(t, 'await kovo.prove({ probe: read(7) })')
    assert.equal(out.confirmed, false)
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
