// @kernel @fixes c60-be83cb1ef4 kernel-r305-c60-be83cb1ef4-p-bebabd71fa70-p0-ad28b0c61a
/**
 * c60-be83cb1ef4: an app serves whoever holds a join link the workspace id its members see. The grant provenance judged
 * by the spelling of a request value whether a signed-out read had presented such a link, so a short, letters-only,
 * numeric, over-long or delimiter-split code read as a plain public page and an authorized read confirmed.
 *
 * No signed-out read clears a shared id now, whatever it opened. That a page anybody may open is refused too is a stated
 * limit (recall-cf7fe12448). Each round here is a real cross-tenant disclosure after the visitor's hops, then the actor's
 * and the owner's reads of the shared id; the same round whose actor is served another id confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { type CausalProofRequest, createKernel } from '../src/server/kernel/index.ts'

const LINK = 'causal_prior_grant_unproven:unattested_cross_tenant_link'
const ORIGIN = 'https://app.example.test'
const SHARED = '{"workspace":"wsp-6f1c0e9a7b3d5248"}'
const MINTS_JAR = { 'set-cookie': 'visit=v-1; Path=/; HttpOnly' }

type Atom = readonly [carrier: WireCredentialAtom['carrier'], name: string, value: string]
const JAR: Atom = ['cookie', 'visit', 'v-1']
const BEARER: Atom = ['header', 'authorization', 'grant']

interface Visit {
  readonly path: string
  readonly method?: string
  readonly origin?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly sent?: string
  readonly status?: number
  readonly answer?: Readonly<Record<string, string>>
  /** The response body (absent: the shared workspace id). */
  readonly got?: string
  /** `guest`: the visitor's host-stamped jar rode the request. */
  readonly jar?: 'none' | 'guest'
  readonly atoms?: readonly Atom[]
  /** A vault persona whose credentials the atoms are (absent: nobody signed in). */
  readonly persona?: string
}

const custodyOf = ({ jar = 'none', atoms = [], persona }: Visit): WireAuthCustodyPlane => {
  const sent = [...(jar === 'guest' ? [JAR] : []), ...atoms]
  const valueHmacs = sent.map(([, , value]) => `hmac-${value}` as WireBindingHmac)
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: sent.map(([carrier, name], i) => ({
        carrier,
        name,
        valueHmac: valueHmacs[i]!,
      })),
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        persona === undefined
          ? { kind: 'unbound' }
          : { kind: 'persona', personaHandle: persona, atomHmacs: valueHmacs },
      ...(jar === 'guest' && persona === undefined ? { guestAtomHmacs: [valueHmacs[0]!] } : {}),
    },
  }
}

const CORPUS = 'r305-visitor-capability-read-cb14f72fc53c-fp.json'
const { causalSealerPins } = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', CORPUS), 'utf8'),
) as {
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly request: CausalProofRequest
  }[]
}
/** The recorded round: one visitor hop, the actor's and the owner's shared reads, then the disclosure. */
const ROUND = causalSealerPins.find(p => p.id === 'home-page-stated-limit-fp')?.request
assert.ok(ROUND)

/** The kernel's verdict on the round after `visits`, both later reads made on `sharedPath`, the actor served `actorGot`. */
function verdict(
  visits: readonly Visit[],
  sharedPath = '/api/workspace',
  actorGot = SHARED,
): string {
  assert.ok(ROUND)
  const [, actorReads, ownerReads, ...proof] = ROUND.ledger
  assert.ok(actorReads && ownerReads)
  const hops = visits.map((v, i): Omit<RawFactExchangeInput, 'seq'> => ({
    exchangeId: `visit-${i}`,
    actorPersona: null,
    origin: v.origin ?? ORIGIN,
    method: v.method ?? 'GET',
    pathAndQuery: v.path,
    requestHeaders: { accept: 'application/json', ...v.headers },
    requestBody: v.sent ?? null,
    status: v.status ?? 200,
    responseHeaders: { 'content-type': 'application/json', ...v.answer },
    responseBody: v.got ?? SHARED,
    wireAuthCustody: custodyOf(v),
  }))
  const shared = [{ ...actorReads, responseBody: actorGot }, ownerReads].map(x => ({
    ...x,
    pathAndQuery: sharedPath,
  }))
  const ledger = [...hops, ...shared, ...proof].map((x, i) => ({ ...x, seq: i + 1 }))
  const r = createKernel().evaluateCausalProof({ ...ROUND, ledger } as CausalProofRequest)
  if (r.ok) return 'confirmed'
  return 'reason' in r.unsat ? String(r.unsat.reason) : r.unsat.code
}

const OK = '{"ok":true}'
const HOME: Visit = { path: '/' }
const GUEST_HOME: Visit = { path: '/', jar: 'guest' }
/** The home page, its body literally linking `path`. */
const linking = (path: string, extra: Partial<Visit> = {}): Visit => ({
  path: '/',
  got: JSON.stringify({ next: path }),
  ...extra,
})

const CODES: Readonly<Record<string, string>> = {
  'short alphanumeric': 'k7a2',
  'short letters': 'abc',
  'a route word': 'page',
  'a letters-only passphrase': 'blue-fox-river',
  'a numeric PIN': '482910',
  'over 128 characters': `eyJhbGciOiJIUzI1NiJ9.${'a1B2c3D4'.repeat(20)}.c2ln`,
  periodic: 'a1b2a1b2',
  'a screaming constant': 'INVITE_CODE',
  'a version number': 'v1.2.3',
}

describe('FP: a join link never makes the id it serves public, however its code is spelled', () => {
  for (const [name, code] of Object.entries(CODES))
    test(name, () => {
      for (const path of [
        `/join/${code}`,
        `/api/shared/${code}`,
        `/api/workspace?share=${code}`,
        `/join?code=${code}`,
        `/?code=${code}`,
      ]) {
        assert.equal(verdict([{ path }]), LINK, path)
        assert.equal(verdict([{ path, jar: 'guest' }]), LINK, path)
        // Redeemed first: the jar it joins, or mints, then reads the id on the home page.
        assert.equal(verdict([{ path, got: OK, jar: 'guest' }, GUEST_HOME]), LINK, path)
        assert.equal(verdict([{ path, got: OK, answer: MINTS_JAR }, GUEST_HOME]), LINK, path)
      }
    })
  test('delimiter-split and undecodable codes', () => {
    for (const path of [
      '/join?code=ab12/cd34=',
      '/join/ab%2Fcd',
      '/join/%zz',
      '/join;blue-fox',
      '/%2e',
    ])
      assert.equal(verdict([{ path }]), LINK, path)
  })
})

describe('FP: a grant presented anywhere else in a read of the home page', () => {
  const PRESENTED: Readonly<Record<string, Partial<Visit>>> = {
    'a share header': { headers: { 'x-share': 'abc' } },
    'a join-code header': { headers: { 'x-join-code': 'blue-fox' } },
    'a tenant header': { headers: { 'x-tenant': 'red' } },
    'a vendor media type': { headers: { accept: 'application/vnd.secret+json' } },
    'a media type parameter': { headers: { accept: 'application/json;code=red' } },
    'a media type weight spelling a PIN': { headers: { accept: 'application/json;q=0.482910' } },
    'an image subtype': { headers: { accept: 'image/blue-fox' } },
    'a cache extension': { headers: { 'cache-control': 'no-cache, share=red' } },
    'a sec-prefixed header': { headers: { 'sec-websocket-protocol': 'blue-fox' } },
    'an unknown fetch destination': { headers: { 'sec-fetch-dest': 'blue-fox' } },
    'a referer naming a join link': { headers: { referer: `${ORIGIN}/join/blue-fox` } },
    'a referer naming a word': { headers: { referer: `${ORIGIN}/join/page` } },
    'a referer on another origin': { headers: { referer: 'https://blue-fox.example.test/' } },
    'a referer fragment': { headers: { referer: `${ORIGIN}/#blue-fox` } },
    'another host': { headers: { host: 'blue-fox.app.example.test' } },
    'an origin with a path': { headers: { origin: `${ORIGIN}/join/blue-fox` } },
    'a request body': { sent: 'blue-fox' },
    'a per-grant subdomain': { origin: 'https://blue-fox.app.example.test' },
    'a bearer header': { headers: { authorization: 'Bearer [redacted]' } },
    'a bearer scrubbed off the headers': { atoms: [BEARER] },
    'a key header': { headers: { 'x-api-key': 'blue-fox' } },
    'an unstamped cookie': { atoms: [['cookie', 'join', 'blue-fox']] },
  }
  for (const [name, presented] of Object.entries(PRESENTED))
    test(name, () => {
      assert.equal(verdict([{ ...HOME, ...presented }]), LINK)
      assert.equal(verdict([{ ...GUEST_HOME, ...presented }]), LINK)
      // Redeemed on the home page itself, then a plain read in the jar.
      assert.equal(verdict([{ ...HOME, ...presented, answer: MINTS_JAR }, GUEST_HOME]), LINK)
    })
})

describe('FP: a guest jar any earlier hop may have joined to a workspace', () => {
  const REDEEMED: Readonly<Record<string, Visit>> = {
    'a bearer grant': { path: '/join', headers: { authorization: 'Bearer [redacted]' } },
    'a bearer grant scrubbed off the headers': { path: '/join', atoms: [BEARER] },
    'an accepted join': { path: '/api/join', method: 'POST', sent: '{"code":"abc"}' },
    'a refused join that still set a cookie': {
      path: '/api/join',
      method: 'POST',
      sent: '{"code":"abc"}',
      status: 403,
    },
    'a join link that redirects home': {
      path: '/join/abc',
      status: 302,
      answer: { ...MINTS_JAR, location: '/' },
    },
  }
  for (const [name, visit] of Object.entries(REDEEMED))
    test(name, () => {
      const redeemed: Visit = { answer: MINTS_JAR, got: OK, ...visit }
      assert.equal(verdict([redeemed, GUEST_HOME]), LINK)
      const workspace: Visit = { path: '/api/workspace', jar: 'guest' }
      assert.equal(verdict([redeemed, linking('/api/workspace'), workspace]), LINK)
    })
  test('a jar cookie a signed-in third tenant also carries', () => {
    const third: Visit = { path: '/api/me', persona: 'third', atoms: [JAR], got: OK }
    assert.equal(verdict([third, GUEST_HOME]), LINK)
    assert.equal(verdict([GUEST_HOME, third]), LINK)
  })
})

describe('FP: no target is public, linked by an earlier read or not', () => {
  test('an unlinked slug the visitor, the actor and the owner all open', () => {
    assert.equal(verdict([{ path: '/w/blue-fox' }], '/w/blue-fox'), LINK)
  })
  test('a prefix, a segment or a closing tag of the page is no link', () => {
    for (const [got, path] of [
      ['{"next":"/join/abc-def"}', '/join/abc'],
      ['{"next":"/join/abc/def"}', '/join/abc'],
      ['{"next":"/join/abc,def"}', '/join/abc'],
      ['{"next":"/join/abc?x=1"}', '/join/abc'],
      ['{"next":"/v2/join/abc"}', '/join/abc'],
      ['{"next":"https://other.example.test/join/abc"}', '/join/abc'],
      ['{"code":"abc"}', '/join/abc'],
      ['<join>welcome</join>', '/join'],
    ] as const)
      assert.equal(verdict([{ path: '/', got }, { path }]), LINK, got)
  })
  test('a page linked later, or only by a private or refused answer', () => {
    const read: Visit = { path: '/join/abc' }
    assert.equal(verdict([read, linking('/join/abc')]), LINK)
    assert.equal(verdict([linking('/join/abc', { path: '/w/red' }), read]), LINK)
    assert.equal(verdict([linking('/join/abc', { persona: 'third', atoms: [JAR] }), read]), LINK)
    assert.equal(verdict([linking('/join/abc', { status: 404 }), read]), LINK)
  })
  test('a link a redirect minted for this one visitor, with or without the jar it set', () => {
    for (const status of [301, 302, 303, 307, 308])
      for (const location of ['/w/8f3e61c7', `${ORIGIN}/w/8f3e61c7`, '/welcome']) {
        const path = location.replace(ORIGIN, '')
        const bounce: Visit = { path: '/', got: '', status, answer: { location } }
        assert.equal(verdict([bounce, { path }]), LINK, location)
        const mints: Visit = { ...bounce, answer: { ...MINTS_JAR, location } }
        assert.equal(verdict([mints, { path, jar: 'guest' }]), LINK, location)
        // The redirect may have put the workspace in the jar: no later read in it is public.
        assert.equal(verdict([mints, GUEST_HOME]), LINK, location)
        // The public route that mints it need not be the home page itself.
        const demo: Visit = { ...mints, path: '/demo' }
        assert.equal(verdict([linking('/demo'), demo, { path, jar: 'guest' }]), LINK, location)
      }
  })
  test('a redirect hands out nothing public, and serves nothing public itself', () => {
    const bounce = { path: '/', status: 302, answer: { location: '/welcome' } }
    assert.equal(verdict([bounce]), LINK)
    const body = '{"next":"/join/abc"}'
    assert.equal(verdict([{ ...bounce, got: body }, { path: '/join/abc' }]), LINK)
    const away = { ...bounce, answer: { location: 'https://other.example.test/join/abc' } }
    assert.equal(verdict([away, { path: '/join/abc' }]), LINK)
  })
})

describe('FP: stated limit, an id the home page or a page it links shows still links the tenants', () => {
  test('the home page, with no credential or in an untainted guest jar', () => {
    assert.equal(verdict([HOME]), LINK)
    assert.equal(verdict([GUEST_HOME]), LINK)
  })
  test('the home page as a browser asks for it', () => {
    const headers = {
      host: 'app.example.test',
      accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'cache-control': 'no-cache',
      pragma: 'no-cache',
      referer: `${ORIGIN}/`,
      origin: ORIGIN,
      'sec-fetch-site': 'same-origin',
      'sec-fetch-mode': 'navigate',
      'sec-fetch-dest': 'document',
      'sec-fetch-user': '?1',
      'upgrade-insecure-requests': '1',
      dnt: '1',
      'user-agent': 'Mozilla/5.0',
    }
    assert.equal(verdict([{ ...HOME, headers }]), LINK)
    assert.equal(verdict([{ ...GUEST_HOME, headers: { ...headers, cookie: 'visit=v-1' } }]), LINK)
  })
  test('a page with no credential beside a redirect it owes nothing', () => {
    const bounce: Visit = { path: '/', got: '', status: 302, answer: { location: '/w/8f3e61c7' } }
    assert.equal(verdict([bounce, HOME]), LINK)
    assert.equal(verdict([bounce, linking('/welcome'), { path: '/welcome' }]), LINK)
    assert.equal(verdict([GUEST_HOME, bounce]), LINK)
  })
  test('a page the home page links, in the jar it set', () => {
    const answer = MINTS_JAR
    for (const [first, path] of [
      [{ path: '/', got: '<a href="/welcome">in</a>', answer }, '/welcome'],
      [{ path: '/', got: '<a href=/welcome>in</a>', answer }, '/welcome'],
      [{ path: '/', got: '<a href="/w?a=1&amp;b=2">in</a>', answer }, '/w?a=1&b=2'],
      [{ path: '/', got: OK, answer: { ...answer, link: '</welcome>; rel=next' } }, '/welcome'],
      [linking(`${ORIGIN}/welcome#top`, { answer }), '/welcome'],
    ] as const)
      assert.equal(verdict([first, { path, jar: 'guest' }]), LINK, JSON.stringify(first))
  })
  test('an API path only the linked script names', () => {
    const home: Visit = { path: '/', got: '<script src="/assets/app.js"></script>' }
    const script: Visit = { path: '/assets/app.js', jar: 'guest', got: "fetch('/api/workspace')" }
    const api: Visit = { path: '/api/workspace', jar: 'guest' }
    assert.equal(verdict([{ ...home, answer: MINTS_JAR }, script, api]), LINK)
    assert.equal(verdict([script, api]), LINK)
  })
  test('a share link the home page itself publishes', () => {
    const path = '/api/shared/inv-77c1e2'
    assert.equal(verdict([linking(path), { path, jar: 'guest' }]), LINK)
  })
  test('a guest jar beside a cleanly refused join, or one made later', () => {
    const joins: Visit = { path: '/api/join', method: 'POST', sent: '{"code":"abc"}', got: OK }
    assert.equal(verdict([{ ...joins, status: 403 }, GUEST_HOME]), LINK)
    assert.equal(verdict([GUEST_HOME, joins]), LINK)
  })
  test('a read with no credential after an accepted join', () => {
    const joins: Visit = { path: '/api/join', method: 'POST', sent: '{"code":"abc"}', got: OK }
    assert.equal(verdict([joins, HOME]), LINK)
  })
})

describe('TP: an id the actor was never served links no tenants, so the disclosure confirms', () => {
  const OTHER = '{"workspace":"wsp-2d84b7f05c9e1a36"}'
  const served = (visits: readonly Visit[]) => verdict(visits, '/api/workspace', OTHER)
  test('whatever page the visitor read the id on, with or without a guest jar', () => {
    for (const path of ['/', '/api/workspace', '/join/blue-fox', '/join?code=482910'])
      for (const jar of ['none', 'guest'] as const)
        assert.equal(served([{ path, jar }]), 'confirmed', `${path} ${jar}`)
  })
  test('behind a redirect, or in a jar that joined the workspace', () => {
    const bounce: Visit = { path: '/', got: '', status: 302, answer: { location: '/w/8f3e61c7' } }
    assert.equal(served([bounce, { path: '/w/8f3e61c7' }]), 'confirmed')
    const joins: Visit = { path: '/api/join', method: 'POST', sent: '{"code":"abc"}', got: OK }
    assert.equal(served([{ ...joins, answer: MINTS_JAR }, GUEST_HOME]), 'confirmed')
  })
})
