/**
 * `alg_none` baseline seal (@kernel; Rung-1, <3s, $0, zero internal mocks): an unsecured forged JWS confirms only
 * against a genuine baseline whose credential in the carrier is a fully witnessed signed JWS, or a host-issued session
 * that the sealed broker wire-auth custody attests carried nothing in that carrier. A missing, unattested, scrubbed,
 * redacted, opaque or already-unsigned baseline fails closed (`jwt-forgery-gate.ts` `headerBaselinePlane`). CC1132-C3: a
 * baseline the broker scrubbed is read off its sealed `jwsCustody` stamp, with no unsecured credential beside it, and a
 * scrubbed bearer never hides a forgery in a cookie or custom header the baseline left empty; an unsecured write is
 * always refused (its baseline is another request). Every verdict runs the real kernel
 * (`createKernel().evaluateCausalProof` -> `adaptJwtOauthBypass` -> `jwtForgeryGate`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { jwsCustodyOf } from '../src/server/core/http/jws-custody.ts'
import type { WireAtomJwsCustody } from '../src/server/core/ports/kernel-host-ports.ts'
import { sealWireAuthCustody } from '../src/server/kernel/support/evidence-binding-types.ts'
import { readJws } from '../src/server/kernel/support/jwt-wire-carrier.ts'
import {
  jwtCausalRequestOf,
  jwtCausalVerdict,
  type JwtCausalOptions,
} from './helpers/jwt-causal-pin.ts'

const seg = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
const SIG_SEG = Buffer.from('genuine-issuer-signature-bytes-01').toString('base64url')
const signedJws = (alg: string) => `${seg({ alg, typ: 'JWT' })}.${seg({ sub: 'u-100' })}.${SIG_SEG}`
const unsecuredJws = (sub = 'u-guest') => `${seg({ alg: 'none', typ: 'JWT' })}.${seg({ sub })}.`

/** A four-arm private-leaf read: genuine baseline, garbage-bearer control, credential-free control, forged probe. */
function round(tamperKind: string) {
  const body = { user: { id: 'u-100', email: 'alice@example.test' }, plan: 'pro' }
  const arm = (exchangeId: string, seq: number, status: number, extra: object) => ({
    exchangeId,
    seq,
    origin: 'https://app.example.test',
    method: 'GET',
    pathAndQuery: '/api/v1/account/me',
    status,
    ...extra,
  })
  return {
    tamperKind,
    validBaseline: arm('g-base', 1, 200, { principalId: 'alice', responseJson: body }),
    invalidControl: arm('g-ctrl', 2, 401, { responseJson: { error: 'invalid_token' } }),
    unauthControl: arm('g-unauth', 3, 401, { responseJson: { error: 'unauthorized' } }),
    tamperedProbe: arm('g-probe', 4, 200, { responseJson: structuredClone(body) }),
  }
}

type Ledger = Array<{
  exchangeId: string
  requestHeaders: Record<string, string>
  wireAuthCustody: unknown
}>
type Req = { ledger: Ledger; effect: { baseline: string } }

const request = (kind: string, o: JwtCausalOptions, edit: (r: Req) => void = () => {}) => {
  const r = structuredClone(jwtCausalRequestOf(round(kind), o)) as unknown as Req
  edit(r)
  return r
}
const baselineOf = (r: Req) => r.ledger.find(e => e.exchangeId === 'g-base')!
const bearer = (t: string) => ({ cookie: 'sid=alice', authorization: `Bearer ${t}` })

const confirms = (r: Req) => {
  const v = jwtCausalVerdict(r)
  assert.equal(v.confirmed, true, String(v.rejectedBy))
}
const rejects = (r: Req, reason?: string) => {
  const v = jwtCausalVerdict(r)
  assert.equal(v.confirmed, false, `expected a refusal (${reason ?? 'any'}), got confirmed`)
  if (reason !== undefined) assert.equal(v.reason, reason, String(v.rejectedBy))
}

describe('alg_none baseline seal: TP preserved', () => {
  it('a signed genuine baseline bearer JWS (HS256 / RS256) vs an accepted unsecured probe confirms', () => {
    confirms(
      request('alg_none', { token: unsecuredJws(), baselineCred: bearer(signedJws('HS256')) }),
    )
    confirms(
      request('alg_none', { token: unsecuredJws(), baselineCred: bearer(signedJws('RS256')) }),
    )
  })
  it('a host-issued session baseline the sealed custody attests carried no bearer confirms', () => {
    confirms(request('alg_none', { token: unsecuredJws() }))
  })
})

describe('alg_none baseline seal: FP fails closed', () => {
  it('a missing baseline (an unsealed or absent cited arm) never confirms', () => {
    rejects(
      request('alg_none', {}, r => (r.effect.baseline = 'g-missing')),
      'arm_uncited',
    )
    rejects(
      request('alg_none', {}, r => {
        r.ledger = r.ledger.filter(e => e.exchangeId !== 'g-base')
      }),
    )
  })
  it('an absent baseline bearer with unattested custody never confirms (the evaluator refuses it first)', () => {
    const unprojected = { kind: 'unprojected', reason: 'broker_unprojected' }
    rejects(
      request('alg_none', {}, r => (baselineOf(r).wireAuthCustody = unprojected)),
      'baseline_not_host_issued',
    )
  })
  it('a scrubbed baseline bearer (custody atom, no header) is unattested', () => {
    const scrubbed = request('alg_none', { baselineCred: bearer(signedJws('HS256')) }, r => {
      const b = baselineOf(r)
      b.requestHeaders = Object.fromEntries(
        Object.entries(b.requestHeaders).filter(([k]) => k.toLowerCase() !== 'authorization'),
      )
    })
    rejects(scrubbed, 'alg_none_baseline_unattested')
  })
  it('a redacted, opaque or non-bearer baseline credential in the carrier is unwitnessed', () => {
    for (const authorization of [
      'Bearer [REDACTED]',
      'Bearer ***',
      'Bearer opaque-session-ref',
      'Basic YWxpY2U6cHc=',
    ]) {
      rejects(
        request('alg_none', { baselineCred: { cookie: 'sid=alice', authorization } }),
        'alg_none_baseline_unwitnessed',
      )
    }
    // A non-canonical (re-padded) signature segment is never read as signed.
    const padded = `${signedJws('HS256')}==`
    rejects(request('alg_none', { baselineCred: bearer(padded) }), 'alg_none_baseline_unsigned')
  })
  it('an already-unsigned baseline JWS makes alg:none the app scheme', () => {
    rejects(
      request('alg_none', { baselineCred: bearer(unsecuredJws('u-100')) }),
      'alg_none_baseline_unsigned',
    )
  })
  it('a relabelled unsecured forgery is held to the same baseline seal', () => {
    for (const kind of ['signature_stripped', 'alg_confusion']) {
      rejects(
        request(kind, {
          token: unsecuredJws(),
          baselineCred: { cookie: 'sid=alice', authorization: 'Bearer [REDACTED]' },
        }),
        'alg_none_baseline_unwitnessed',
      )
    }
  })
})

type Atom = { carrier: string; name: string; valueHmac: string; jwsCustody?: WireAtomJwsCustody }
type Hop = {
  exchangeId: string
  origin: string
  status: number
  requestHeaders: Record<string, string>
  wireAuthCustody: {
    kind: 'projected'
    custody: {
      wireCredentialAtoms: Atom[]
      hostPersonaBinding: { kind: string; atomHmacs?: string[] }
    }
  }
}
const hopOf = (r: unknown, id: string): Hop =>
  (r as { ledger: Hop[] }).ledger.find(e => e.exchangeId === id)!

/** The hop as the live broker records a vault header credential: the value gone, its stamped atom in the persona binding. */
function scrub(hop: Hop, jwsCustody: WireAtomJwsCustody | undefined, name = 'authorization') {
  const { custody } = hop.wireAuthCustody
  const valueHmac = `hmac-vault-${name}`
  hop.requestHeaders[name] = '[redacted]'
  custody.wireCredentialAtoms = [
    ...custody.wireCredentialAtoms.filter(a => a.name !== name),
    { carrier: 'header', name, valueHmac, ...(jwsCustody === undefined ? {} : { jwsCustody }) },
  ]
  custody.hostPersonaBinding.atomHmacs = [
    ...(custody.hostPersonaBinding.atomHmacs ?? []),
    valueHmac,
  ]
}
/** A forged read against a vault bearer baseline the broker scrubbed (`isShown`: as `[redacted]`, else not at all). */
const scrubbedRead = (custody: WireAtomJwsCustody | undefined, isShown = true, kind = 'alg_none') =>
  request(kind, { token: unsecuredJws() }, r => {
    const b = hopOf(r, 'g-base')
    scrub(b, custody)
    if (!isShown) delete b.requestHeaders['authorization']
  })

/** The write of the pinned relabel case: the same poll votes, whose cited baseline rode the owner's session cookie. */
const WRITE_CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-pmr-7e12b2c992c4-alg-none-relabel-write-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { causalSealerPins: CorpusPin[] }
const WRITE = WRITE_CASE.causalSealerPins.find(p => p.id === 'pmr-7e12-write-alg-none')!.request
/** That write with the owner's reads (`ex-2`, the baseline, and `ex-6`) edited alike. */
const write = (edit: (ownerRead: Hop) => void, technique = 'alg_none') => {
  const r = structuredClone(WRITE) as { ledger: Hop[]; forgery: { technique: string } }
  r.forgery.technique = technique
  for (const id of ['ex-2', 'ex-6']) edit(hopOf(r, id))
  return r as unknown as Req
}

describe('alg_none baseline the broker scrubbed: the sealed jwsCustody stamp decides', () => {
  it('TP: a signed_jws stamp confirms, whether the header shows [redacted] or not at all', () => {
    for (const isShown of [true, false]) confirms(scrubbedRead('signed_jws', isShown))
    confirms(scrubbedRead('signed_jws', true, 'signature_stripped'))
  })
  it('FP: an unsecured_jws stamp makes alg:none the app scheme', () => {
    for (const isShown of [true, false])
      rejects(scrubbedRead('unsecured_jws', isShown), 'alg_none_baseline_unsigned')
  })
  it('FP: a non_jws stamp, or a recording without one, witnesses nothing', () => {
    for (const custody of ['non_jws', undefined] as const) {
      rejects(scrubbedRead(custody), 'alg_none_baseline_unwitnessed')
      rejects(scrubbedRead(custody, false), 'alg_none_baseline_unattested')
    }
    rejects(scrubbedRead('SIGNED_JWS' as WireAtomJwsCustody), 'alg_none_baseline_unwitnessed')
  })
  it('FP: a signed stamp in another header, or beside an unsecured one, is no signed baseline', () => {
    rejects(
      request('alg_none', {}, r => {
        scrub(hopOf(r, 'g-base'), 'signed_jws', 'x-auth-token')
        hopOf(r, 'g-base').requestHeaders['authorization'] = '[redacted]'
      }),
      'alg_none_baseline_unwitnessed',
    )
    const twice = scrubbedRead('signed_jws')
    hopOf(twice, 'g-base').wireAuthCustody.custody.wireCredentialAtoms.push({
      ...{ carrier: 'header', name: 'authorization', valueHmac: 'hmac-second' },
      jwsCustody: 'unsecured_jws',
    })
    rejects(twice, 'alg_none_baseline_unsigned')
  })
  it('FP: a stamp never overrides a readable baseline token', () => {
    const r = request('alg_none', { baselineCred: bearer(unsecuredJws('u-100')) }, x => {
      for (const a of hopOf(x, 'g-base').wireAuthCustody.custody.wireCredentialAtoms)
        a.jwsCustody = 'signed_jws'
    })
    rejects(r, 'alg_none_baseline_unsigned')
  })
  it('FP: a server that refuses the unsecured token (401 / 403)', () => {
    for (const status of [401, 403]) {
      const r = scrubbedRead('signed_jws')
      hopOf(r, 'g-probe').status = status
      rejects(r)
    }
  })
})

describe('alg_none beside a sibling credential: any unsecured one is the app scheme', () => {
  type Sibling = readonly ['header' | 'cookie' | 'query', string]
  const SIBLINGS: readonly Sibling[] = [
    ['header', 'x-auth-token'],
    ['cookie', 'token'],
    ['query', 'access_token'],
  ]
  const beside = (r: Req, [carrier, name]: Sibling, jwsCustody: WireAtomJwsCustody) => {
    const atom = { carrier, name, valueHmac: 'hmac-sibling', jwsCustody }
    hopOf(r, 'g-base').wireAuthCustody.custody.wireCredentialAtoms.push(atom)
    return r
  }
  it('FP: a stamped unsecured sibling, whatever the Authorization plane shows', () => {
    for (const sibling of SIBLINGS)
      for (const r of [
        scrubbedRead('signed_jws'),
        scrubbedRead('signed_jws', false),
        request('alg_none', { baselineCred: bearer(signedJws('HS256')) }),
        request('alg_none', {}),
      ])
        rejects(beside(r, sibling, 'unsecured_jws'), 'alg_none_baseline_unsigned')
  })
  it('FP: a readable unsecured sibling header with no stamp', () => {
    const r = scrubbedRead('signed_jws')
    hopOf(r, 'g-base').requestHeaders['x-auth-token'] = unsecuredJws('u-100')
    rejects(r, 'alg_none_baseline_unsigned')
  })
  it('TP: an opaque or signed sibling never hides the forgery', () => {
    for (const sibling of SIBLINGS)
      for (const custody of ['non_jws', 'signed_jws'] as const)
        confirms(beside(scrubbedRead('signed_jws'), sibling, custody))
  })
})

describe('alg_none write: no baseline vouches, it is another request', () => {
  it('FP: a session cookie, a readable or a scrubbed signed bearer, under any label', () => {
    for (const technique of ['alg_none', 'signature_stripped', 'token_derived'])
      for (const edit of [
        () => {},
        (h: Hop) => scrub(h, 'signed_jws'),
        (h: Hop) => scrub(h, 'unsecured_jws'),
        (h: Hop) => scrub(h, 'signed_jws', 'x-auth-token'),
        (h: Hop) => void (h.requestHeaders['authorization'] = `Bearer ${signedJws('HS256')}`),
      ])
        rejects(write(edit, technique), 'alg_none_baseline_uncited')
  })
})

describe('the jwsCustody stamp', () => {
  const raw = (text: string) => Buffer.from(text).toString('base64url')
  const claims = seg({ sub: 'u-100' })
  const TOKENS: readonly (readonly [string, WireAtomJwsCustody])[] = [
    [signedJws('HS256'), 'signed_jws'],
    [signedJws('ES256'), 'signed_jws'],
    [unsecuredJws(), 'unsecured_jws'],
    [`${seg({ alg: 'NoNe' })}.${claims}.`, 'unsecured_jws'],
    [`${seg({ alg: 'none' })}.${claims}.${SIG_SEG}`, 'unsecured_jws'],
    [`${seg({ alg: 'HS256' })}.${claims}.`, 'unsecured_jws'],
    [`${raw('{"alg":"HS256","alg":"none"}')}.${claims}.${SIG_SEG}`, 'non_jws'],
    [`${raw('{"alg":"HS256","\\u0061lg":"none"}')}.${claims}.${SIG_SEG}`, 'non_jws'],
    [`${seg({ typ: 'JWT' })}.${claims}.${SIG_SEG}`, 'non_jws'],
    [`${seg({ alg: 7 })}.${claims}.${SIG_SEG}`, 'non_jws'],
    [`${seg(['alg'])}.${claims}.${SIG_SEG}`, 'non_jws'],
    [`${raw('{"alg":"HS256"')}.${claims}.${SIG_SEG}`, 'non_jws'],
    [`${signedJws('HS256')}==`, 'non_jws'],
    [`${signedJws('HS256')}.x`, 'non_jws'],
    ['opaque-session-ref', 'non_jws'],
    ['a.b.c', 'non_jws'],
    ['', 'non_jws'],
  ]
  it("reads every token as the kernel's own reader does", () => {
    for (const [token, want] of TOKENS) {
      const jws = readJws(token)
      const kernel =
        jws === null || jws.unsecured === null
          ? 'non_jws'
          : jws.signed
            ? 'signed_jws'
            : 'unsecured_jws'
      assert.equal(kernel, want, `kernel: ${token}`)
      assert.equal(jwsCustodyOf('cookie', 'token', token), want, token)
      assert.equal(jwsCustodyOf('header', 'x-auth-token', token), want, token)
      assert.equal(jwsCustodyOf('header', 'Authorization', `Bearer ${token}`), want, token)
      const bare = want === 'unsecured_jws' ? want : 'non_jws'
      assert.equal(jwsCustodyOf('header', 'authorization', token), bare, 'no Bearer scheme')
    }
  })
  it('an unsecured JWS inside a longer value is stamped; a signed one there vouches for nothing', () => {
    const wrappers: readonly ((t: string) => string)[] = [
      t => `Bearer ${t}`,
      t => `Bearer%20${t}`,
      t => `"${t}"`,
      t => `%7B%22token%22%3A%22${t}%22%7D`,
    ]
    for (const wrap of wrappers) {
      assert.equal(jwsCustodyOf('cookie', 'auth', wrap(unsecuredJws())), 'unsecured_jws')
      assert.equal(jwsCustodyOf('cookie', 'auth', wrap(signedJws('HS256'))), 'non_jws')
    }
    assert.equal(
      jwsCustodyOf('header', 'authorization', `Token ${unsecuredJws()}`),
      'unsecured_jws',
    )
    assert.equal(jwsCustodyOf('cookie', 'auth', `%zz ${unsecuredJws()}`), 'unsecured_jws')
    assert.equal(jwsCustodyOf('cookie', 'auth', '%zz'), 'non_jws')
  })
  it('seals as recorded, and as non_jws when absent or unknown', () => {
    const sealed = (jwsCustody: unknown) =>
      sealWireAuthCustody({
        kind: 'projected',
        custody: {
          wireCredentialAtoms: [
            { carrier: 'header', name: 'authorization', valueHmac: 'hmac-a', jwsCustody },
          ],
          ...{ setCookieTransitions: [], livenessAblatedAtomHmac: null },
          hostPersonaBinding: { kind: 'unbound' },
        },
      } as unknown as Parameters<typeof sealWireAuthCustody>[0])?.wireCredentialAtoms[0]?.jwsCustody
    assert.equal(sealed('signed_jws'), 'signed_jws')
    assert.equal(sealed('unsecured_jws'), 'unsecured_jws')
    for (const v of ['non_jws', undefined, null, true, 'signed']) assert.equal(sealed(v), 'non_jws')
  })
})

type CorpusPin = {
  id: string
  side: 'tp' | 'fp'
  request: unknown
  expected: { confirmed: boolean; rejectCode?: string; reason?: string }
}
type Corpus = {
  side: string
  expected: { confirmed: boolean }
  causalSealerPins: CorpusPin[]
}
const corpusOf = (id: string) =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as Corpus

/** Every pin of a corpus case settles on the real causal kernel as recorded. */
function replays(pins: readonly CorpusPin[]) {
  for (const pin of pins) {
    it(`${pin.side}: ${pin.id}`, () => {
      const v = jwtCausalVerdict(pin.request)
      assert.equal(v.confirmed, pin.expected.confirmed, String(v.rejectedBy))
      if (pin.side === 'fp')
        assert.equal(v.rejectedBy, `${pin.expected.rejectCode}:${pin.expected.reason}`)
    })
  }
}

for (const id of [
  'r305-jwt-alg-none-missing-or-unparsed-baseline-fp',
  'r305-cc1132-c3-jwt-alg-none-fp',
  'r305-cc1132-c3-scrubbed-bearer-other-carrier-fp',
]) {
  describe(`corpus ${id} (real causal kernel)`, () => {
    const CASE = corpusOf(id)
    it('is a rejecting FP case pinning both sides', () => {
      assert.equal(CASE.side, 'fp')
      assert.equal(CASE.expected.confirmed, false)
      assert.ok(CASE.causalSealerPins.some(p => p.side === 'tp'))
      assert.ok(CASE.causalSealerPins.some(p => p.side === 'fp'))
    })
    replays(CASE.causalSealerPins)
  })
}
for (const id of [
  'r305-cc1132-c3-jwt-alg-none-tp',
  'r305-cc1132-c3-scrubbed-bearer-other-carrier-tp',
]) {
  describe(`corpus ${id} (real causal kernel)`, () => {
    const CASE = corpusOf(id)
    it('is a confirming case', () => {
      assert.equal(CASE.expected.confirmed, true)
      const pins = CASE.causalSealerPins
      assert.ok(pins.length > 0 && pins.every(p => p.side === 'tp'))
    })
    replays(CASE.causalSealerPins)
  })
}
