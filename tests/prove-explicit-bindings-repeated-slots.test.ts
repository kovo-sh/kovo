/**
 * Rung-1 (<5s, `$0`, no network) pins for repeated single `kovo.bind` slots (the `serial_twin_race` pattern):
 *   - binding `freshState` / `beforeRead` / `afterRead` once per twin in one round keeps BOTH twins' exchanges in the
 *     slot (a later `kovo.bind` call adds, never strips the first binding);
 *   - a send-time / `kovo.diff` / host tag on a slot still leaves it on the first explicit binding (unchanged);
 *   - repeated bindings stay round-scoped (a fresh round's first binding moves the slot again);
 *   - an unrecorded id, a forged response, an array (no declared `kovo.d.ts` spelling) and a second exclusive slot on
 *     the same exchange all fail closed without recording anything.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  applyProveBindCall,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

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
