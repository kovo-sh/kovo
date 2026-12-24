/**
 * pmr-6e0df3405a6e (@kernel): a protocol-state readback that records no header plane never borrows another arm's.
 * Before, `readGroupBinding` swapped the first arm's header record into any arm recording none, so an after-readback
 * (or clean twin) whose target-selecting header was never observed was credited as plane-bound and a reflecting
 * reader CONFIRMED. Every arm now binds on its own recorded planes: a selector header recorded on one side only
 * fails closed (`after_readback_echo`); the same header on every arm, or no header record on any arm, still binds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateAuthorityTwinMassAssign,
  type AuthorityTwinMassAssignInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { readGroupBinding } from '../src/server/kernel/oracles/protocol-state-readback.ts'
import * as H from '../src/server/kernel/oracles/protocol-state-helpers.ts'

const ORIGIN = 'https://app.example.test'
const SELECTOR = { 'x-org-id': 'org-a' }
const CANARY = 'kovo-pp-canary-6e0df3405a'
type Headers = Readonly<Record<string, string>> | undefined
const who = { principalId: 'mallory', credentialFingerprint: 'fp-mallory' }
const arm = (exchangeId: string, seq: number, method: string, extra: Record<string, unknown>) => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery: '/api/v1/settings',
  status: 200,
  ...who,
  ...extra,
})
const withHeaders = (h: Headers) =>
  h === undefined ? {} : { requestHeaders: h === null ? h : { ...h } }

function input(before: Headers, twin: Headers, after: Headers): AuthorityTwinMassAssignInput {
  return {
    vulnClass: 'prototype_pollution',
    restrictedWritePath: ['__proto__', 'kovoPolluted'],
    restrictedReadPath: ['kovoPolluted'],
    attackerValue: CANARY,
    benignFieldPath: ['theme'],
    benignValue: 'dark',
    beforeReadback: arm('pp-before', 1, 'GET', {
      responseJson: { theme: 'light', locale: 'en' },
      ...withHeaders(before),
    }),
    // The twin writes record an observed empty header plane (only the readbacks' records vary here).
    benignControlWrite: arm('pp-benign', 2, 'PATCH', {
      requestHeaders: {},
      requestJson: { theme: 'dark' },
      responseJson: { ok: true },
    }),
    cleanTwinReadback: arm('pp-twin', 3, 'GET', {
      responseJson: { theme: 'dark', locale: 'en' },
      ...withHeaders(twin),
    }),
    probeWrite: arm('pp-probe', 4, 'PATCH', {
      requestHeaders: {},
      // JSON.parse keeps `__proto__` an own key (a literal would set the prototype instead).
      requestJson: JSON.parse(`{"__proto__":{"kovoPolluted":"${CANARY}"}}`),
      responseJson: { ok: true },
    }),
    afterReadback: arm('pp-after', 5, 'GET', {
      responseJson: { theme: 'dark', locale: 'en', kovoPolluted: CANARY },
      ...withHeaders(after),
    }),
    transcript: [],
  } as unknown as AuthorityTwinMassAssignInput
}

const ECHO = 'authority_twin_mass_assign_after_readback_echo'

describe('protocol-state readback header-record binding (pmr-6e0df3405a6e, @kernel)', () => {
  it('rejects an after-readback recording no header plane against a selector-carrying before-readback', () => {
    const v = evaluateAuthorityTwinMassAssign(input(SELECTOR, SELECTOR, undefined))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, ECHO)
  })

  it('rejects a clean twin recording no header plane between selector-carrying readbacks', () => {
    const v = evaluateAuthorityTwinMassAssign(input(SELECTOR, undefined, SELECTOR))
    assert.equal(v.rejectedBy, ECHO)
  })

  it('rejects when only a later readback records the selector header', () => {
    assert.equal(
      evaluateAuthorityTwinMassAssign(input(undefined, undefined, SELECTOR)).rejectedBy,
      ECHO,
    )
  })

  it('rejects a readback whose header record is null (an unobserved plane, never an empty one)', () => {
    const unobserved = null as unknown as Headers
    for (const [b, t, a] of [
      [undefined, undefined, unobserved],
      [unobserved, {}, {}],
      [unobserved, unobserved, unobserved],
    ] as const) {
      const v = evaluateAuthorityTwinMassAssign(input(b, t, a))
      assert.equal(v.rejectedBy, ECHO, `${JSON.stringify([b, t, a])}: ${v.reason}`)
    }
  })

  it('clean twin: the same selector header on every readback confirms; no header record on any never does', () => {
    const v = evaluateAuthorityTwinMassAssign(input(SELECTOR, SELECTOR, SELECTOR))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
    // Arm-identity W1 R3 Part B (c60-cd586bcd7f): an unrecorded request header plane is unobserved (`null`), never
    // an observed empty one, so readbacks recording none never prove their request carried no echo.
    const unrecorded = evaluateAuthorityTwinMassAssign(input(undefined, undefined, undefined))
    assert.equal(unrecorded.confirmed, false)
  })

  it('readGroupBinding keeps the views but marks a one-sided header record unbound (the readGroup feed)', () => {
    const i = input(SELECTOR, SELECTOR, undefined)
    const arms = [i.beforeReadback!, i.cleanTwinReadback!, i.afterReadback!]
    const targets = arms.map(a => H.targetOf(a)!)
    const g = readGroupBinding(arms, targets, ORIGIN, 'one_principal')
    assert.ok(g, 'one decoded read')
    assert.equal(g.bound, false)
    const all = input(SELECTOR, SELECTOR, SELECTOR)
    const bound = [all.beforeReadback!, all.cleanTwinReadback!, all.afterReadback!]
    assert.equal(
      readGroupBinding(
        bound,
        bound.map(a => H.targetOf(a)!),
        ORIGIN,
        'one_principal',
      )?.bound,
      true,
    )
  })
})
