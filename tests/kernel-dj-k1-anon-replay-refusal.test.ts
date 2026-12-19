// @kernel
/**
 * DJ-K1 `anonReplayRefusal` unit pins: the wire-attested credential-free identity (broker custody atoms veto a request
 * whose header names look anonymous), the method-override bar, the leak veto in every scope, the REST 2xx soft-denial
 * refusal ban, and the `write_protected` CSRF bar. Only the request / outcome fields the helper reads are set.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  anonReplayRefusal,
  isCredentialFreeAnon,
  type AnonReplayArm,
} from '../src/server/kernel/support/anon-replay-refusal.ts'

const fact = (over: Partial<Record<keyof FactExchange, unknown>>): FactExchange =>
  ({
    exchangeId: 'anon-1',
    transport: 'rest',
    method: 'PUT',
    status: 401,
    requestHeaders: {},
    attestedAuthHeaders: [],
    hasAuthHeaders: false,
    wireAuthCustody: null,
    semanticOutcome: 'denied',
    semanticOutcomeBasis: 'code',
    hasTypedDenialError: false,
    isSubstantive: false,
    ...over,
  }) as unknown as FactExchange
const arm = (f: FactExchange, fingerprint: string | null = null): AnonReplayArm => ({
  labelledAnon: true,
  fingerprint,
  fact: f,
})
const atom = { carrier: 'query', name: 'k', valueHmac: 'h'.repeat(64) }
const custody = (atoms: readonly unknown[]) => ({
  wireCredentialAtoms: atoms,
  setCookieTransitions: [],
  livenessAblatedAtomHmac: null,
  hostPersonaBinding: { kind: 'unbound' },
})
const AUTH = { kind: 'auth_denied' } as const

describe('DJ-K1 anonReplayRefusal', () => {
  it('credits a credential-free 401 and refuses every identity gap', () => {
    assert.deepEqual(anonReplayRefusal(arm(fact({})), AUTH, false), {
      kind: 'refused',
      basis: 'status',
    })
    assert.equal(isCredentialFreeAnon({ ...arm(fact({})), labelledAnon: false }), false)
    assert.equal(isCredentialFreeAnon(arm(fact({}), 'kis-fp:someone')), false)
    assert.equal(isCredentialFreeAnon(arm(fact({ hasAuthHeaders: true }))), false)
    assert.equal(
      isCredentialFreeAnon(arm(fact({ requestHeaders: { authorization: 'Bearer x' } }))),
      false,
    )
  })

  it('a broker wire credential atom (query carrier) voids the anonymous identity', () => {
    assert.equal(isCredentialFreeAnon(arm(fact({ wireAuthCustody: custody([]) }))), true)
    const f = fact({ wireAuthCustody: custody([atom]) })
    assert.deepEqual(anonReplayRefusal(arm(f), AUTH, false), {
      kind: 'not_refused',
      cause: 'not_credential_free',
    })
  })

  it('a method override or a served canary is never a refusal', () => {
    const over = fact({ requestHeaders: { 'x-http-method-override': 'GET' } })
    assert.equal(anonReplayRefusal(arm(over), AUTH, false).kind, 'not_refused')
    assert.deepEqual(anonReplayRefusal(arm(fact({ status: 403 })), AUTH, true), {
      kind: 'not_refused',
      cause: 'leaks',
    })
  })

  it('a REST 2xx soft denial is never denied_or_not_found; a non-2xx code-basis denial is', () => {
    const scope = { kind: 'denied_or_not_found' } as const
    assert.equal(anonReplayRefusal(arm(fact({ status: 200 })), scope, false).kind, 'not_refused')
    assert.equal(anonReplayRefusal(arm(fact({ status: 400 })), scope, false).kind, 'refused')
    const textBasis = fact({ status: 400, semanticOutcomeBasis: 'text' })
    assert.equal(anonReplayRefusal(arm(textBasis), scope, false).kind, 'not_refused')
  })

  it('write_protected credits 403 only when no ambient / anti-forgery header rides either side', () => {
    const f = fact({ status: 403 })
    assert.equal(
      anonReplayRefusal(arm(f), { kind: 'write_protected', ambientFree: true }, false).kind,
      'refused',
    )
    assert.equal(
      anonReplayRefusal(arm(f), { kind: 'write_protected', ambientFree: false }, false).kind,
      'not_refused',
    )
    assert.equal(anonReplayRefusal(arm(f), { kind: 'unauthenticated' }, false).kind, 'not_refused')
  })
})
