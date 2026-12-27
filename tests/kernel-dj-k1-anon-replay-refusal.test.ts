// @kernel
/**
 * DJ-K1 `anonReplayRefusal` unit pins: the wire-attested credential-free identity (broker custody atoms veto a request
 * whose header names look anonymous), the method-override bar, the leak veto in every scope, the REST 2xx soft-denial
 * refusal ban, and the `write_protected` CSRF bar. Only the request / outcome fields the helper reads are set.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  anonIdentityOf,
  anonReplayRefusal,
  isCredentialFreeAnon,
  type AnonReplayArm,
} from '../src/server/kernel/support/anon-replay-refusal.ts'
import { sealWireAuthCustody } from '../src/server/kernel/support/evidence-binding-types.ts'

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
/** No recorded exchange beside the stub fact: the arm's graph proves no followed login bounce (S2e). */
const NO_GRAPH_EVIDENCE = buildOracleFactGraph([])
const arm = (f: FactExchange, fingerprint: string | null = null): AnonReplayArm => ({
  labelledAnon: true,
  fingerprint,
  fact: f,
  graph: NO_GRAPH_EVIDENCE,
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

describe('DJ-7 S2 guest-bound anonymous arm: asymmetric refusal', () => {
  const G1 = 'a'.repeat(64),
    G2 = 'b'.repeat(64)
  const cookie = (valueHmac: string, name = 'app_session') => ({
    carrier: 'cookie',
    name,
    valueHmac,
  })
  const guestCustody = (
    atoms: readonly unknown[],
    guestAtomHmacs: readonly string[] | undefined,
    hostPersonaBinding: unknown = { kind: 'unbound' },
  ) => ({
    ...custody(atoms),
    hostPersonaBinding,
    ...(guestAtomHmacs === undefined ? {} : { guestAtomHmacs }),
  })
  const guestFact = (status: number, over: Partial<Record<keyof FactExchange, unknown>> = {}) =>
    fact({
      status,
      origin: 'http://127.0.0.1:1',
      pathAndQuery: '/api/docs/7',
      wireAuthCustody: guestCustody([cookie(G1), cookie(G2, 'XSRF-TOKEN')], [G1, G2]),
      ...over,
    })
  const WRITE = { kind: 'write_protected', ambientFree: true } as const

  it('identity: guest-only cookies are guest_bound and NEVER credential-free', () => {
    const g = arm(guestFact(401))
    assert.equal(anonIdentityOf(g), 'guest_bound')
    assert.equal(isCredentialFreeAnon(g), false)
    assert.equal(anonIdentityOf(arm(fact({}))), 'credential_free')
    assert.equal(anonIdentityOf(arm(fact({ wireAuthCustody: custody([]) }))), 'credential_free')
  })

  it('a guest-bound arm credits a wire 401 and a login bounce only', () => {
    assert.deepEqual(anonReplayRefusal(arm(guestFact(401)), AUTH, false), {
      kind: 'refused',
      basis: 'status',
    })
    assert.equal(anonReplayRefusal(arm(guestFact(401)), WRITE, false).kind, 'refused')
    const bounce = guestFact(302, { responseHeaders: { location: '/login?next=/api/docs/7' } })
    assert.equal(
      anonReplayRefusal(arm(bounce), { kind: 'denied_or_not_found' }, false).kind,
      'refused',
    )
    // pmr-210d3d4f2a8d: with no auth-shaped status the guest arm rests on the followed bounce and names its gap.
    for (const status of [200, 204, 403, 404, 419, 500]) {
      for (const scope of [AUTH, WRITE, { kind: 'denied_or_not_found' } as const])
        assert.deepEqual(
          anonReplayRefusal(arm(guestFact(status)), scope, false),
          { kind: 'not_refused', cause: 'not_redirect' },
          `guest ${status} under ${scope.kind}`,
        )
    }
    // A non-login 3xx is no auth-shaped refusal either.
    const other = guestFact(302, { responseHeaders: { location: '/dashboard' } })
    assert.equal(
      anonReplayRefusal(arm(other), { kind: 'denied_or_not_found' }, false).kind,
      'not_refused',
    )
  })

  it('header / query carriers, unlisted cookies, a persona binding or missing guest set stay credentialed', () => {
    const cases = [
      guestCustody([{ carrier: 'header', name: 'authorization', valueHmac: G1 }], [G1]),
      guestCustody([{ carrier: 'query', name: 'k', valueHmac: G1 }], [G1]),
      guestCustody([cookie(G1), cookie(G2, 'other')], [G1]),
      guestCustody([cookie(G1)], undefined),
      guestCustody([cookie(G1)], []),
      guestCustody([cookie(G1)], [G1], {
        kind: 'persona',
        personaHandle: 'alice',
        atomHmacs: [G1],
      }),
    ]
    for (const c of cases) {
      const a = arm(fact({ wireAuthCustody: c }))
      assert.equal(anonIdentityOf(a), 'credentialed', JSON.stringify(c))
      assert.deepEqual(anonReplayRefusal(a, AUTH, false), {
        kind: 'not_refused',
        cause: 'not_credential_free',
      })
    }
    // The label / fingerprint / header-plane bars still apply before any guest reading.
    assert.equal(anonIdentityOf({ ...arm(guestFact(401)), labelledAnon: false }), 'credentialed')
    assert.equal(anonIdentityOf(arm(guestFact(401), 'kis-fp:x')), 'credentialed')
    assert.equal(anonIdentityOf(arm(guestFact(401, { hasAuthHeaders: true }))), 'credentialed')
    // A guest-bound leak or method override is vetoed exactly like a credential-free one.
    assert.equal(anonReplayRefusal(arm(guestFact(401)), AUTH, true).kind, 'not_refused')
  })

  describe('DJ-7 S2c live cookie-only header plane (CSRF-warmed guest request)', () => {
    const LIVE_HEADERS = {
      cookie: 'app_session=g1; XSRF-TOKEN=x1',
      origin: 'http://app.local',
      referer: 'http://app.local/items',
      'x-xsrf-token': 'x1',
    }
    const LIVE_ATTESTED = ['cookie', 'origin', 'referer', 'x-xsrf-token']
    const live = (over: Partial<Record<keyof FactExchange, unknown>> = {}) =>
      guestFact(302, {
        responseHeaders: { location: '/login?next=/api/docs/7' },
        hasAuthHeaders: true,
        attestedAuthHeaders: LIVE_ATTESTED,
        requestHeaders: LIVE_HEADERS,
        ...over,
      })

    it('TP: a guest cookie + shaping headers reads guest_bound and credits a 302 login bounce', () => {
      const a = arm(live())
      assert.equal(anonIdentityOf(a), 'guest_bound')
      assert.equal(isCredentialFreeAnon(a), false)
      assert.deepEqual(anonReplayRefusal(a, { kind: 'denied_or_not_found' }, false), {
        kind: 'refused',
        basis: 'status',
      })
      // The guest session is still only credited for an auth-shaped refusal.
      assert.equal(anonReplayRefusal(arm(live({ status: 403 })), AUTH, false).kind, 'not_refused')
    })

    it('clean twins: any non-cookie credential header beside the guest cookie stays credentialed', () => {
      for (const extra of [
        { authorization: 'Bearer tok' },
        { authorization: '' },
        { 'x-api-key': 'k1' },
      ] as ReadonlyArray<Record<string, string>>) {
        const a = arm(live({ requestHeaders: { ...LIVE_HEADERS, ...extra } }))
        assert.equal(anonIdentityOf(a), 'credentialed', JSON.stringify(extra))
        assert.deepEqual(anonReplayRefusal(a, { kind: 'denied_or_not_found' }, false), {
          kind: 'not_refused',
          cause: 'not_credential_free',
        })
      }
      // An attested custom credential header fails closed even when stripped from the request plane.
      assert.equal(
        anonIdentityOf(arm(live({ attestedAuthHeaders: ['cookie', 'x-custom-auth'] }))),
        'credentialed',
      )
      assert.equal(
        anonIdentityOf(
          arm(
            live({
              attestedAuthHeaders: ['cookie', 'x-custom-auth'],
              requestHeaders: { ...LIVE_HEADERS, 'x-custom-auth': 'c1' },
            }),
          ),
        ),
        'credentialed',
      )
    })

    it('clean twins: a non-guest cookie atom, an empty plane or missing custody never read guest_bound / credential_free', () => {
      const foreign = guestCustody(
        [cookie(G1), cookie(G2, 'XSRF-TOKEN'), cookie('c'.repeat(64), 'remember')],
        [G1, G2],
      )
      assert.equal(anonIdentityOf(arm(live({ wireAuthCustody: foreign }))), 'credentialed')
      assert.equal(
        anonIdentityOf(arm(live({ requestHeaders: {}, attestedAuthHeaders: [] }))),
        'credentialed',
      )
      assert.equal(anonIdentityOf(arm(live({ wireAuthCustody: null }))), 'credentialed')
      assert.equal(anonIdentityOf(arm(live({ wireAuthCustody: custody([]) }))), 'credentialed')
      const persona = guestCustody([cookie(G1), cookie(G2, 'XSRF-TOKEN')], [G1, G2], {
        kind: 'persona',
        personaHandle: 'alice',
        atomHmacs: [G1],
      })
      assert.equal(anonIdentityOf(arm(live({ wireAuthCustody: persona }))), 'credentialed')
      // A cookie-only plane without the fact builder's auth flag still reads credentialed when custody is absent.
      assert.equal(
        anonIdentityOf(arm(live({ hasAuthHeaders: false, wireAuthCustody: null }))),
        'credentialed',
      )
    })
  })

  describe('DJ-7 S2d broker-redacted cookie plane (cookie named only in attestedAuthHeaders)', () => {
    const REDACTED_HEADERS = {
      'x-requested-with': 'XMLHttpRequest',
      accept: 'application/json',
      'content-type': 'application/json',
    }
    const redacted = (over: Partial<Record<keyof FactExchange, unknown>> = {}) =>
      guestFact(302, {
        responseHeaders: { location: '/login?next=/api/docs/7' },
        hasAuthHeaders: true,
        attestedAuthHeaders: ['cookie', 'origin', 'referer', 'x-xsrf-token'],
        requestHeaders: REDACTED_HEADERS,
        ...over,
      })

    it('TP: a redacted guest cookie reads guest_bound and credits a 302 login bounce', () => {
      const a = arm(redacted())
      assert.equal(anonIdentityOf(a), 'guest_bound')
      assert.equal(isCredentialFreeAnon(a), false)
      assert.deepEqual(anonReplayRefusal(a, { kind: 'denied_or_not_found' }, false), {
        kind: 'refused',
        basis: 'status',
      })
      assert.equal(
        anonReplayRefusal(arm(redacted({ status: 403 })), AUTH, false).kind,
        'not_refused',
      )
    })

    it('clean twins: a redacted non-cookie credential header stays credentialed', () => {
      for (const attested of [
        ['cookie', 'authorization'],
        ['cookie', 'x-custom-auth'],
        ['cookie', 'x-api-key'],
        ['authorization'],
      ]) {
        const a = arm(redacted({ attestedAuthHeaders: attested }))
        assert.equal(anonIdentityOf(a), 'credentialed', JSON.stringify(attested))
        assert.deepEqual(anonReplayRefusal(a, { kind: 'denied_or_not_found' }, false), {
          kind: 'not_refused',
          cause: 'not_credential_free',
        })
      }
    })

    it('clean twins: an unexplained auth flag, missing custody or a non-guest atom stays credentialed', () => {
      assert.equal(
        anonIdentityOf(arm(redacted({ requestHeaders: {}, attestedAuthHeaders: [] }))),
        'credentialed',
      )
      assert.equal(
        anonIdentityOf(arm(redacted({ attestedAuthHeaders: ['origin', 'referer'] }))),
        'credentialed',
      )
      assert.equal(anonIdentityOf(arm(redacted({ wireAuthCustody: null }))), 'credentialed')
      assert.equal(anonIdentityOf(arm(redacted({ wireAuthCustody: custody([]) }))), 'credentialed')
      const foreign = guestCustody([cookie(G1), cookie('c'.repeat(64), 'remember')], [G1])
      assert.equal(anonIdentityOf(arm(redacted({ wireAuthCustody: foreign }))), 'credentialed')
      const header = { carrier: 'header', name: 'authorization', valueHmac: G2 }
      const mixed = guestCustody([cookie(G1), header], [G1, G2])
      assert.equal(anonIdentityOf(arm(redacted({ wireAuthCustody: mixed }))), 'credentialed')
      const persona = guestCustody([cookie(G1)], [G1], {
        kind: 'persona',
        personaHandle: 'alice',
        atomHmacs: [G1],
      })
      assert.equal(anonIdentityOf(arm(redacted({ wireAuthCustody: persona }))), 'credentialed')
    })
  })

  it('seal: guest HMACs keep only on-wire cookie atoms disjoint from the persona binding; malformed seals []', () => {
    const plane = (c: unknown) => ({ kind: 'projected', custody: c }) as never
    const sealed = (c: unknown) => sealWireAuthCustody(plane(c))?.guestAtomHmacs ?? []
    const header = { carrier: 'header', name: 'authorization', valueHmac: G2 }
    assert.deepEqual(sealed(guestCustody([cookie(G1)], [G1])), [G1])
    assert.deepEqual(sealed(guestCustody([cookie(G1), header], [G1, G2])), [G1])
    assert.deepEqual(sealed(guestCustody([cookie(G1)], [G1, 'c'.repeat(64)])), [G1])
    assert.deepEqual(
      sealed(
        guestCustody([cookie(G1), cookie(G2, 'x')], [G1, G2], {
          kind: 'persona',
          personaHandle: 'alice',
          atomHmacs: [G2],
        }),
      ),
      [G1],
    )
    for (const bad of [undefined, null, 'x', [G1, ''], [G1, 7], {}])
      assert.deepEqual(sealed(guestCustody([cookie(G1)], bad as never)), [], JSON.stringify(bad))
    // A guest-free custody seals byte-identically to its pre-DJ-7 record (no field written).
    assert.equal(
      'guestAtomHmacs' in (sealWireAuthCustody(plane(custody([cookie(G1)]))) ?? {}),
      false,
    )
  })
})
