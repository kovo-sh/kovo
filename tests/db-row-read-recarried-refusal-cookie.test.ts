/**
 * @kernel R3-05 review pin beside `db-row-read-anon-denial-session-cookie.test.ts`: the cookie value a refused anonymous
 * share link minted is one credential under any spelling, cookie name or credential header, so a probe re-carrying it is
 * an owner grant, never a credited denial. An actor whose own credentials only resemble the mint still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  assertConfirmed,
  deniedReplay,
  ex,
  PEER,
  PEER_PK,
  peerOwnRun,
  PK,
  reasonOf,
  settle,
  snap,
  type BracketScenario,
  type Raw,
  wire,
} from './helpers/dj-dbop-bracket.ts'

type Shape = (r: Raw) => Raw
interface Atom {
  readonly carrier: 'cookie' | 'header'
  readonly name: string
  readonly value: string
}
const VALUE = 'ps-41c7'
const cookie = (name: string, value: string): Atom => ({ carrier: 'cookie', name, value })
const header = (name: string, value: string): Atom => ({ carrier: 'header', name, value })

const recorded =
  (...atoms: readonly Atom[]): Shape =>
  r => {
    const requestHeaders: Record<string, string> = { ...r.requestHeaders }
    for (const { carrier, name, value } of atoms)
      if (carrier === 'cookie') requestHeaders.cookie += `; ${name}=${value}`
      else requestHeaders[name] = value
    return { ...r, requestHeaders }
  }
/** `r` on the sealed broker custody plane only: its persona session, `atoms` beside it and the cookie it `mints`. */
const custodied =
  (atoms: readonly Atom[] = [], mints: string | null = null): Shape =>
  r => {
    const { cookie: _jar, ...requestHeaders } = r.requestHeaders ?? {}
    const seal = ({ carrier, name, value }: Atom) => ({ carrier, name, valueHmac: `hmac:${value}` })
    const session = r.actorPersona == null ? [] : [cookie('sid', r.actorPersona)]
    const custody = {
      wireCredentialAtoms: [...session, ...atoms].map(seal),
      setCookieTransitions:
        mints === null
          ? []
          : [{ kind: 'minted', name: 'pending_share', valueHmac: `hmac:${mints}` }],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        r.actorPersona == null
          ? { kind: 'unbound' }
          : {
              kind: 'persona',
              personaHandle: r.actorPersona,
              atomHmacs: session.map(a => seal(a).valueHmac),
            },
    }
    return {
      ...r,
      requestHeaders,
      wireAuthCustody: { kind: 'projected', custody } as unknown as Raw['wireAuthCustody'],
    }
  }

/** The refused share link minted `mint` before the read bracket; `probe` reshapes the actor's read. */
const shared = (
  probe: Shape,
  mint: string = VALUE,
  sealVisit: Shape = r => r,
  seal: Shape = r => r,
): BracketScenario => ({
  timeline: p => {
    const visit = wire(null, 'GET', `/share/records/${PK}`, 401)
    const setCookie = { 'set-cookie': `pending_share=${mint}; Path=/; HttpOnly` }
    return [
      ex(
        'visit',
        sealVisit({ ...visit, responseHeaders: { ...visit.responseHeaders, ...setCookie } }),
      ),
      snap('sPre'),
      ex('anon', seal(deniedReplay(null, p, 401))),
      ex('outsider', seal(deniedReplay(PEER, p, 403))),
      ex('probe', probe(p)),
      snap('sPost'),
    ]
  },
  peerOwn: p => seal(peerOwnRun(p, PK, PEER_PK)),
})
const live = (...atoms: readonly Atom[]): BracketScenario =>
  shared(custodied(atoms), VALUE, custodied([], VALUE), custodied())

const SCENARIOS: Readonly<Record<string, BracketScenario>> = {
  'unquoted-cookie': shared(recorded(cookie('pending_share', VALUE)), `"${VALUE}"`),
  'quoted-cookie': shared(recorded(cookie('pending_share', `"${VALUE}"`))),
  'renamed-cookie': shared(recorded(cookie('share_grant', VALUE))),
  'renamed-cookie-custody': live(cookie('share_grant', VALUE)),
  'bearer-header': shared(recorded(header('authorization', `Bearer ${VALUE}`))),
  'api-key-header': shared(recorded(header('x-api-key', VALUE))),
  'masked-header': shared(recorded(header('authorization', '[redacted]'))),
  'cross-plane-header-custody': shared(r => ({
    ...custodied([header('x-api-key', VALUE)])(r),
    requestHeaders: r.requestHeaders,
  })),
  'longer-own-value': shared(recorded(cookie('pending_share', `${VALUE}0`))),
  'own-bearer': shared(recorded(header('authorization', 'Bearer own-9'))),
  'own-cookies-custody': live(cookie('pending_share', 'own-9'), header('x-api-key', 'own-8')),
}

interface Pin {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
}

describe('@kernel a refusal cookie re-carried under another spelling, name or header is a handover', () => {
  const file = './parity/corpus/r305-refusal-cookie-recarried-382120ebe573-fp.json'
  const { dbRowRecarriedCookiePins: pins } = JSON.parse(
    readFileSync(new URL(file, import.meta.url), 'utf8'),
  ) as { readonly dbRowRecarriedCookiePins: readonly Pin[] }
  for (const { id, expected } of pins)
    test(id, () => {
      const o = SCENARIOS[id]
      assert.ok(o, `no scenario for pin ${id}`)
      if (expected.confirmed) assertConfirmed(o)
      else assert.equal(reasonOf(settle(o)), expected.reason)
    })

  test('every scenario is pinned exactly once', () => {
    assert.deepEqual(pins.map(p => p.id).sort(), Object.keys(SCENARIOS).sort())
  })
})
