/**
 * CFVC sign-off R2 (<1s, pure, rung 1, `@kernel`): the one credit-only request carrier and the one reserved-domain mint
 * scanner in `kernel/support/formatted-canary-custody.ts`.
 *   - `requestCarriesCanary` credits a send only on an exact reading: the raw secret on the target or body, its
 *     `encodeURIComponent` spelling on the target, a cleanly decoded query, or a cleanly decoded body whose single
 *     declared `Content-Type` is `application/x-www-form-urlencoded`. A JSON body is never percent-decoded, and an
 *     unreadable plane or ambiguous `Content-Type` credits nothing.
 *   - `reservedDomainMintsIn` finds exactly the whole-token `email` / `httpsUrl` layouts the deleted
 *     `anon-read-entitlement.ts` regex pair matched (same order, same dedup), judged by the single grammar.
 *   - Pre-birth custody reads the first owner send through that carrier, so a JSON body holding the `%40` spelling is
 *     never the secret's birth.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  formattedMintTokenOf,
  formattedPreBirthVeto,
  MINT_DOMAIN,
  requestCarriesCanary,
  reservedDomainMintsIn,
  type CanaryCarrierRequest,
  type PreBirthReadings,
} from '../src/server/kernel/support/formatted-canary-custody.ts'

const HEX = '5e2b9d7a1c4f80e63b9a2d5c7f1e4a08c3'
const EMAIL = `${HEX}@${MINT_DOMAIN}`
const URL_MINT = `https://${HEX}.${MINT_DOMAIN}/cb`
const FORM = 'application/x-www-form-urlencoded'

const req = (o: Partial<CanaryCarrierRequest>): CanaryCarrierRequest => ({
  target: '/api/contacts',
  contentType: null,
  body: '',
  ...o,
})

describe('requestCarriesCanary: credit-only, Content-Type-gated', () => {
  it('credits raw and exactly decoded spellings', () => {
    assert.ok(requestCarriesCanary(req({ body: JSON.stringify({ email: EMAIL }) }), EMAIL))
    assert.ok(requestCarriesCanary(req({ target: `/api/contacts/${HEX}` }), HEX))
    assert.ok(
      requestCarriesCanary(req({ target: `/c?u=${encodeURIComponent(URL_MINT)}` }), URL_MINT),
    )
    assert.ok(requestCarriesCanary(req({ target: `/c?e=${HEX}%40kovo-mint.invalid` }), EMAIL))
    const form = `email=${HEX}%40kovo-mint.invalid&title=Q3+memo`
    assert.ok(requestCarriesCanary(req({ contentType: FORM, body: form }), EMAIL))
    assert.ok(
      requestCarriesCanary(
        req({ contentType: 'Application/X-WWW-Form-Urlencoded ; charset=utf-8', body: form }),
        EMAIL,
      ),
    )
  })
  it('never percent-decodes a JSON (or undeclared) body', () => {
    const json = JSON.stringify({ email: `${HEX}%40kovo-mint.invalid` })
    assert.equal(
      requestCarriesCanary(req({ contentType: 'application/json', body: json }), EMAIL),
      false,
    )
    const form = `email=${HEX}%40kovo-mint.invalid`
    assert.equal(requestCarriesCanary(req({ contentType: null, body: form }), EMAIL), false)
    assert.equal(requestCarriesCanary(req({ contentType: 'text/plain', body: form }), EMAIL), false)
  })
  it('an unreadable plane, an empty secret or a near-miss credits nothing', () => {
    const bad = `email=${HEX}%40kovo-mint.invalid&x=%zz`
    assert.equal(requestCarriesCanary(req({ contentType: FORM, body: bad }), EMAIL), false)
    assert.equal(requestCarriesCanary(req({ body: 'anything' }), ''), false)
    assert.equal(requestCarriesCanary(req({ body: HEX.slice(1) }), HEX), false)
  })
})

describe('reservedDomainMintsIn: the single grammar, whole tokens only', () => {
  it('finds email and URL mints in text order, emails first, deduplicated', () => {
    const text = `a ${URL_MINT} b "${EMAIL}" c ${EMAIL} d`
    assert.deepEqual(
      reservedDomainMintsIn(text).map(t => [t.value, t.format, t.hexBody]),
      [
        [EMAIL, 'email', HEX],
        [URL_MINT, 'httpsUrl', HEX],
      ],
    )
    assert.deepEqual(
      reservedDomainMintsIn(`https:\\/\\/${HEX}.kovo-mint.invalid/cb`).map(t => t.value),
      [],
      'a JSON-escaped URL is not the raw layout (the caller decodes planes first)',
    )
  })
  it('refuses glued, uppercase, wrong-length and look-alike-domain tokens', () => {
    for (const text of [
      `x${EMAIL}`,
      `.${EMAIL}`,
      `${EMAIL}.example`,
      `${EMAIL}-x`,
      `${HEX.toUpperCase()}@${MINT_DOMAIN}`,
      `${HEX.slice(1)}@${MINT_DOMAIN}`,
      `${HEX}0@${MINT_DOMAIN}`,
      `https://${HEX}.kovo-mint.invalid.example.invalid/cb`,
      `xhttps://${HEX}.kovo-mint.invalid/cb`,
      `${URL_MINT}x`,
      `http://${HEX}.kovo-mint.invalid/cb`,
    ])
      assert.deepEqual(reservedDomainMintsIn(text), [], text)
  })
  it('formattedMintTokenOf lays out every host format with its hex draw', () => {
    const uuid = '7c3e9a1f-5b2d-4e4a-af0c-1b9d3e7a5c2f'
    assert.deepEqual(formattedMintTokenOf(uuid), {
      value: uuid,
      format: 'uuid',
      hexBody: uuid.replaceAll('-', ''),
    })
    assert.equal(formattedMintTokenOf(HEX)?.format, 'slug')
    assert.equal(formattedMintTokenOf(URL_MINT)?.hexBody, HEX)
    assert.equal(formattedMintTokenOf(`kovo_tc_${HEX.slice(0, 32)}`), null)
  })
})

describe('pre-birth custody credits the first owner send through requestCarriesCanary', () => {
  interface X {
    readonly id: string
    readonly at: number
    readonly actorPersona: string | null
    readonly requestHeaders?: Readonly<Record<string, string>>
    readonly body: string
    readonly serves: boolean
  }
  const readings: PreBirthReadings<X> = {
    requestPlanes: x => ['/api/contacts', x.body],
    mayServe: x => x.serves,
    responseHeaderValues: () => [],
    surelyBefore: (a, b) => a.at < b.at,
  }
  const veto = (create: X) => {
    const read: X = { id: 'read', at: 2, actorPersona: 'owner', body: '', serves: true }
    return formattedPreBirthVeto(
      { victimCanary: EMAIL, hostMintLedger: [], probeExchange: read, transcript: [create, read] },
      {
        canary: EMAIL,
        purpose: 'victim_seed',
        ownerPersona: 'owner',
        ownerTenant: 'org-a',
        draw: { kind: 'formatted_mint', format: 'email' },
      },
      x => x.id,
      () => readings,
    )
  }
  const pct = `email=${HEX}%40kovo-mint.invalid`
  it('a form-urlencoded create carrying the %40 spelling is the birth', () => {
    const create: X = {
      id: 'create',
      at: 1,
      actorPersona: 'owner',
      requestHeaders: { 'Content-Type': FORM },
      body: pct,
      serves: true,
    }
    assert.equal(veto(create), false)
  })
  it('a JSON create carrying the %40 spelling, or an ambiguous Content-Type, is no birth (veto)', () => {
    const json: X = {
      id: 'create',
      at: 1,
      actorPersona: 'owner',
      requestHeaders: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: `${HEX}%40kovo-mint.invalid` }),
      serves: true,
    }
    assert.equal(veto(json), true)
    const twoTypes: X = {
      id: 'create',
      at: 1,
      actorPersona: 'owner',
      requestHeaders: { 'content-type': FORM, 'Content-Type': 'application/json' },
      body: pct,
      serves: true,
    }
    assert.equal(veto(twoTypes), true)
  })
})
