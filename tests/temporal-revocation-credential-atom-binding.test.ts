/**
 * GEN10 sign-off P0-7 (@kernel, <2s, $0): `temporal_revocation` `same_surface_reuse` compares credential bindings through
 * the broker-sealed HMAC atoms on each `WitnessedWireExchange` (`wireAuthCustody`, covered by the host seal), never a
 * redacted plaintext plane; an opaque (binary) response body binds by its sealed byte digest; the prove-host custody
 * gate exempts a script-tagged login arm only on host attestation. Every TP has a one-edit clean twin that rejects.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type {
  HostWireAuthCustody,
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import {
  evaluateTemporalRevocation,
  type TemporalRevocationInput,
} from '../src/server/kernel/oracles/temporal-revocation.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import {
  sealWitnessedWireExchange,
  witnessedExchangeError,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { scrubbedPlaneCustodyGap } from '../src/server/verify/coding-prove/prove-temporal-revocation-custody.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Json = Record<string, unknown>
const corpus = JSON.parse(
  readFileSync(
    join(ROOT, 'tests', 'parity', 'corpus', 'gen10-signoff-fresh-login-custody-fp.json'),
    'utf8',
  ),
) as { c23Pins: { id: string; request: { input: Json } }[] }
/** Scrubbed-cookie password reset whose every arm carries sealed broker custody (confirms). */
const RESET_TP = corpus.c23Pins.find(p => p.id === 'scrubbed-plane-custody-minted-reset')!.request
  .input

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
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T
const evaluate = (raw: Json) =>
  evaluateTemporalRevocation(brandWitnessed(raw) as unknown as TemporalRevocationInput)
/** `RESET_TP` with `edit` applied to a JSON clone of its input. */
function resetWith(edit: (i: Json & Record<string, Json>) => void) {
  const i = clone(RESET_TP) as Json & Record<string, Json>
  edit(i)
  return evaluate(i)
}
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
const effectArms = (i: Record<string, Json>): Json[] => [
  i.revocationEffect!.before as Json,
  i.revocationEffect!.after as Json,
]

describe('replay / effect / login-pair bindings compare broker-sealed HMAC atoms (@kernel)', () => {
  it('baseline: the scrubbed reset with custody on every arm confirms', () => {
    const v = evaluate(clone(RESET_TP))
    assert.equal(v.confirmed, true, v.reason)
  })

  it('a replay re-minted behind the same scrubbed cookie text (different atom) is not the revoked credential', () => {
    const v = resetWith(i => {
      i.postRevokeReplay!.wireAuthCustody = projected([atom('sid', 'b')])
    })
    assert.equal(v.rejectedBy, 'replay_credential_binding_mismatch')
  })

  it('custody on one side only never binds (one arm atoms, the other a redacted plaintext plane)', () => {
    const v = resetWith(i => {
      delete i.postRevokeReplay!.wireAuthCustody
    })
    assert.equal(v.rejectedBy, 'replay_credential_binding_mismatch')
  })

  it('malformed replay custody (blank HMAC) fails closed', () => {
    const v = resetWith(i => {
      i.postRevokeReplay!.wireAuthCustody = projected([
        { carrier: 'cookie', name: 'sid', valueHmac: ' ' as WireBindingHmac },
      ])
    })
    assert.equal(v.rejectedBy, 'replay_credential_binding_mismatch')
  })

  it('an effect arm on another credential behind the scrubbed plane leaves the revocation effect unwitnessed', () => {
    for (const k of ['before', 'after'] as const) {
      const v = resetWith(i => {
        ;(i.revocationEffect![k] as Json).wireAuthCustody = projected([atom('sid', 'e')])
      })
      assert.equal(v.rejectedBy, 'revocation_effect_unwitnessed', k)
    }
  })

  it('a login pair that rode different credential atoms is not one identical login request', () => {
    const v = resetWith(i => {
      ;(i.freshLoginDenied!.denied as Json).wireAuthCustody = projected([atom('pre', 'x')])
    })
    assert.equal(v.rejectedBy, 'fresh_login_control_not_bound')
  })

  it('forgery: custody swapped onto a sealed replay (digest transplanted) never validates', () => {
    const sealed = brandWitnessed(clone(RESET_TP)) as unknown as TemporalRevocationInput
    const same = transplant(sealed.postRevokeReplay, {})
    assert.equal(
      witnessedExchangeError(same, 'replay'),
      null,
      'control: the transplant itself seals',
    )
    const forged = transplant(sealed.postRevokeReplay, {
      wireAuthCustody: frozenPlane([atom('sid', 'b')]),
    })
    assert.equal(witnessedExchangeError(forged, 'replay'), 'replay_not_sealed')
    const v = evaluateTemporalRevocation({ ...sealed, postRevokeReplay: forged })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'post_revoke_replay_not_sealed')
  })
})

/** Token revocation of a disposable API key carried on `x-api-key` (vault-scrubbed text, broker header atom). */
function apiKeyRevocation(opts: { replayKey?: string; custody?: boolean } = {}) {
  const i = clone(RESET_TP) as Json & Record<string, Json>
  Object.assign(i, { revocationKind: 'token_revoke' })
  delete i.freshLoginDenied
  i.revocationEvent!.path = '/api/keys/current/revoke'
  const keyed = (x: Json, key: string) => {
    x.requestHeaders = { 'x-api-key': '[redacted:disposable]' }
    if (opts.custody === false) delete x.wireAuthCustody
    else x.wireAuthCustody = projected([atom('x-api-key', key, 'header')])
  }
  for (const x of [i.baselineAuthRead!, i.revocationEvent!, ...effectArms(i)]) keyed(x, 'k')
  keyed(i.postRevokeReplay!, opts.replayKey ?? 'k')
  return evaluate(i)
}

describe('disposable API keys bind through their broker header atom (@kernel)', () => {
  it('the revoked API key still served the private read: confirms', () => {
    const v = apiKeyRevocation()
    assert.equal(v.confirmed, true, v.reason)
  })
  it('clean twin: the replay presented another API key behind the same scrubbed header', () => {
    assert.equal(
      apiKeyRevocation({ replayKey: 'n' }).rejectedBy,
      'replay_credential_binding_mismatch',
    )
  })
  it('fail closed: a scrubbed API key header without broker custody is unobservable', () => {
    assert.equal(
      apiKeyRevocation({ custody: false }).rejectedBy,
      'replay_credential_binding_mismatch',
    )
  })
})

/** Non-UTF-8 private document bytes (`0xff` never decodes as UTF-8 text). */
const DOC = Buffer.from([0x25, 0x50, 0x44, 0x46, 0xff, 0xfe, 0x00, 0x81, 0x9a, 0x42, 0x7f, 0xc3])
const OTHER = Buffer.from([0x25, 0x50, 0x44, 0x46, 0xff, 0xfe, 0x00, 0x81, 0x9a, 0x42, 0x7f, 0xc4])
type Body = { readonly bytes: Buffer; readonly truncated?: boolean }
/** Logout of a plaintext session whose surface serves an opaque document; `anon` overrides the control body. */
function opaqueLogout(base: Body, replay: Body, anon?: Body) {
  const i = clone(RESET_TP) as Json & Record<string, Json>
  Object.assign(i, { revocationKind: 'logout' })
  delete i.freshLoginDenied
  i.revocationEvent!.path = '/api/session/logout'
  for (const x of [
    i.baselineAuthRead!,
    i.revocationEvent!,
    i.postRevokeReplay!,
    ...effectArms(i),
  ]) {
    x.requestHeaders = { cookie: 'sid=plain-member-session-a1' }
    delete x.wireAuthCustody
  }
  const opaque = (x: Json, b: Body) => {
    delete x.responseBody
    x.responseHeaders = { 'content-type': 'application/octet-stream' }
    x.responseBodyBase64 = b.bytes.toString('base64')
    x.responseBodyTruncated = b.truncated ?? false
  }
  opaque(i.baselineAuthRead!, base)
  opaque(i.postRevokeReplay!, replay)
  if (anon) opaque(i.anonControl!, anon)
  return evaluate(i)
}

describe('opaque response bodies bind by their sealed byte digest (@kernel)', () => {
  it('the revoked session still downloads the identical private bytes: confirms on the digest leaf', () => {
    const v = opaqueLogout({ bytes: DOC }, { bytes: DOC })
    assert.equal(v.confirmed, true, v.reason)
    assert.deepEqual(v.evidence['retainedLeafPaths'], ['opaque:sha256'])
    assert.doesNotMatch(JSON.stringify(v), new RegExp(DOC.toString('base64').slice(0, 8)))
  })
  it('clean twin: different bytes after the revocation retain nothing', () => {
    const v = opaqueLogout({ bytes: DOC }, { bytes: OTHER })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'baseline_no_private_leaf_beyond_anonymous_control')
  })
  it('fail closed: a byte prefix (truncated custody) is never a digest', () => {
    const v = opaqueLogout({ bytes: DOC }, { bytes: DOC, truncated: true })
    assert.equal(v.confirmed, false)
  })
  it('fail closed: an empty body is never a digest', () => {
    const empty = { bytes: Buffer.alloc(0) }
    assert.equal(opaqueLogout(empty, empty).confirmed, false)
  })
  it('clean twin: the anonymous control serves the same bytes (public document)', () => {
    const v = opaqueLogout({ bytes: DOC }, { bytes: DOC }, { bytes: DOC })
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
