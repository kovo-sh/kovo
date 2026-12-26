/**
 * GEN10 sign-off P0-7 (@kernel, <2s, $0): `temporal_revocation` `same_surface_reuse` compares credential bindings through
 * the broker-sealed HMAC atoms of each arm (`wireAuthCustody`), never a redacted plaintext plane; the wire-auth custody
 * plane is covered by the host seal; the prove-host custody gate exempts a script-tagged login arm only on host
 * attestation. 2B-4: the revocation verdicts settle on the causal kernel (`./helpers/temporal-legacy-causal.ts`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  HostWireAuthCustody,
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  sealWitnessedWireExchange,
  witnessedExchangeError,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { scrubbedPlaneCustodyGap } from '../src/server/verify/coding-prove/prove-temporal-revocation-custody.ts'
import {
  settleLegacyTemporalPin,
  type LegacyTemporalArm,
  type LegacyTemporalInput,
} from './helpers/temporal-legacy-causal.ts'

const hmac = (v: string): WireBindingHmac => v.repeat(64).slice(0, 64) as WireBindingHmac
const atom = (
  name: string,
  value: string,
  carrier: WireCredentialAtom['carrier'] = 'cookie',
): WireCredentialAtom => ({ carrier, name, valueHmac: hmac(value) })
const projected = (
  atoms: readonly WireCredentialAtom[],
  binding: HostWireAuthCustody['hostPersonaBinding'] = { kind: 'unbound' },
): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: binding,
  },
})
/** `sealed` re-frozen with `over` applied and its host seal digest transplanted: valid only if the digest ignores `over`. */
function transplant(sealed: WitnessedWireExchange, over: Partial<WitnessedWireExchange>) {
  const forged = { ...sealed, ...over }
  for (const sym of Object.getOwnPropertySymbols(sealed))
    Object.defineProperty(forged, sym, { value: Reflect.get(sealed, sym) })
  return Object.freeze(forged) as WitnessedWireExchange
}
/** A deep-frozen custody plane, frozen the way the seal freezes it. */
const frozenPlane = (atoms: readonly WireCredentialAtom[]): WireAuthCustodyPlane =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness('w-plane'),
    seq: 0,
    origin: 'https://app.target.test',
    method: 'GET',
    path: '/',
    status: 200,
    principal: '',
    wireAuthCustody: projected(atoms),
  }).wireAuthCustody!

const T = 'https://app.target.test'
const PROFILE = '{"email":"member.private@fixture-a.test","displayName":"Member Private"}'
const DENIED = '{"error":"denied"}'
/** Token revocation of a disposable API key carried on `x-api-key` (vault-scrubbed text, broker header atom). */
function apiKeyRevocation(opts: { replayKey?: string; custody?: boolean } = {}) {
  const keyed = (key: string): Partial<LegacyTemporalArm> => ({
    principal: 'member',
    credentialFingerprint: 'fp-member',
    requestHeaders: { 'x-api-key': '[redacted:disposable]' },
    ...(opts.custody === false
      ? {}
      : {
          wireAuthCustody: projected([atom('x-api-key', key, 'header')], {
            kind: 'persona',
            personaHandle: 'member',
            atomHmacs: [hmac(key)],
          }),
        }),
  })
  const arm = (
    witness: string,
    seq: number,
    path: string,
    status: number,
    o: Partial<LegacyTemporalArm>,
  ): LegacyTemporalArm => ({
    witness,
    seq,
    origin: T,
    method: 'GET',
    path,
    status,
    principal: 'anonymous',
    credentialFingerprint: '',
    responseHeaders: { 'content-type': 'application/json' },
    ...o,
  })
  const input: LegacyTemporalInput = {
    mode: 'same_surface_reuse',
    revocationKind: 'token_revoke',
    revokedCredentialFingerprint: 'fp-member',
    anonControl: arm('w-key-anon', 1, '/api/me', 401, { responseBody: DENIED }),
    baselineAuthRead: arm('w-key-base', 2, '/api/me', 200, {
      ...keyed('k'),
      responseBody: PROFILE,
    }),
    revocationEffect: {
      before: arm('w-key-eb', 3, '/api/settings', 200, {
        ...keyed('k'),
        responseBody: '{"theme":"dark"}',
      }),
      after: arm('w-key-ea', 5, '/api/settings', 401, { ...keyed('k'), responseBody: DENIED }),
    },
    revocationEvent: arm('w-key-rev', 4, '/api/keys/current/revoke', 204, {
      ...keyed('k'),
      method: 'POST',
    }),
    postRevokeReplay: arm('w-key-replay', 6, '/api/me', 200, {
      ...keyed(opts.replayKey ?? 'k'),
      responseBody: PROFILE,
    }),
  }
  return settleLegacyTemporalPin('temporal-api-key', input)
}

describe('disposable API keys bind through their broker header atom (@kernel)', () => {
  it('the revoked API key still served the private read: confirms', () => {
    const v = apiKeyRevocation()
    assert.equal(v.confirmed, true, `${v.rejectedBy}`)
  })
  it('clean twin: the replay presented another API key behind the same scrubbed header', () => {
    const v = apiKeyRevocation({ replayKey: 'n' })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_witness_other_grant')
  })
  it('fail closed: a scrubbed API key header without broker custody is unobservable', () => {
    const v = apiKeyRevocation({ custody: false })
    assert.equal(v.confirmed, false)
  })
})

describe('the wire-auth custody plane is covered by the host seal', () => {
  const ex = (over: Partial<WitnessedWireExchange> = {}) =>
    sealWitnessedWireExchange({
      hostWitness: createHostVerifiedExchangeWitness('w-seal-1'),
      seq: 1,
      origin: 'https://app.target.test',
      method: 'GET',
      path: '/api/me',
      status: 200,
      principal: 'member',
      ...over,
    })
  it('custody-free exchanges carry no custody key (their digests stay byte-identical)', () => {
    assert.equal('wireAuthCustody' in ex(), false)
    assert.equal(witnessedExchangeError(ex(), 'x'), null)
  })
  it('sealed custody is a deep-frozen copy the digest covers', () => {
    const plane = projected([atom('sid', 'a')])
    const sealed = ex({ wireAuthCustody: plane })
    assert.equal(witnessedExchangeError(sealed, 'x'), null)
    assert.ok(Object.isFrozen(sealed.wireAuthCustody))
    // Mutating the caller's plane after sealing never reaches the sealed copy.
    ;(plane as { kind: string }).kind = 'unprojected'
    assert.equal(sealed.wireAuthCustody!.kind, 'projected')
    const control = transplant(sealed, { wireAuthCustody: frozenPlane([atom('sid', 'a')]) })
    assert.equal(witnessedExchangeError(control, 'x'), null, 'control: equal custody re-seals')
    for (const over of [
      { wireAuthCustody: frozenPlane([atom('sid', 'b')]) },
      { wireAuthCustody: frozenPlane([atom('sid', 'a'), atom('csrf', 'c')]) },
      { wireAuthCustody: undefined },
    ])
      assert.equal(witnessedExchangeError(transplant(sealed, over), 'x'), 'x_not_sealed')
  })
})

describe('prove-host custody gate: the login-pair exemption is host-attested, never a script tag', () => {
  type Role = 'baselineAuthRead' | 'postRevokeReplay' | 'freshLoginGranted' | 'freshLoginDenied'
  const persona = (h: string): HostWireAuthCustody['hostPersonaBinding'] => ({
    kind: 'persona',
    personaHandle: 'member',
    atomHmacs: [hmac(h)],
  })
  function gap(planes: Record<Role, WireAuthCustodyPlane>) {
    const facts = new Map<string, Readonly<HostExchangeFact>>()
    const arms = new Map<Role, { exchangeId: string; actorPersona: string | null }>()
    for (const [role, plane] of Object.entries(planes) as [Role, WireAuthCustodyPlane][]) {
      arms.set(role, { exchangeId: `ex-${role}`, actorPersona: 'member' })
      const custody = plane.kind === 'projected' ? plane.custody : undefined
      facts.set(`ex-${role}`, {
        exchangeId: `ex-${role}`,
        requestPlaneVaultScrubbed: true,
        wireAuthCustody: custody,
      } as unknown as HostExchangeFact)
    }
    return scrubbedPlaneCustodyGap(
      arms,
      { sibling: 'loginRepeat' as Role, loginPair: ['freshLoginGranted', 'freshLoginDenied'] },
      id => facts.get(id),
    )
  }
  const session = projected([atom('sid', 's')], persona('s'))
  it('honest: a login pair the broker attests rode no persona vault credential is its own group', () => {
    const login = projected([])
    assert.equal(
      gap({
        baselineAuthRead: session,
        postRevokeReplay: session,
        freshLoginGranted: login,
        freshLoginDenied: login,
      }),
      null,
    )
  })
  it('a tag never excuses a re-minted session arm: tagged arms riding the persona vault credential stay grouped', () => {
    const reminted = projected([atom('sid', 'r')], persona('r'))
    const g = gap({
      baselineAuthRead: session,
      postRevokeReplay: session,
      freshLoginGranted: reminted,
      freshLoginDenied: reminted,
    })
    assert.equal(g?.code, 'temporal_revocation_credential_binding_diverged')
    assert.match(g.hint, /member/)
  })
})
