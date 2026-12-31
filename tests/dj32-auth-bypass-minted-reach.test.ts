// @kernel
/**
 * `auth_bypass` on a token exchange that trusts a forged proxy address: its answer is only a fresh JWT, so the proof is the
 * gated read of another user's data that token then opens. End to end over real loopback wire (prove host -> broker -> target -> projector ->
 * kernel), then the kernel rule and the receipt on recorded hops, one changed fact per case.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it, type TestContext } from 'node:test'
import type { AuthBypassMintedReachWitness } from '../src/server/kernel/causal/adapters/auth-bypass-minted-reach.ts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { verifyAuthBypassReceipt } from '../src/server/kernel/receipts/auth-bypass-receipt.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  as,
  control,
  judge,
  JSON_TYPE,
  ORIGIN,
  ownerRead,
  probe,
  seat,
  SEED,
  seed,
  UNPROVEN,
  type Hop,
  type Over,
} from './helpers/auth-bypass-round.ts'
import { receiptExchangeIdsOf } from '../src/server/verify/coding-prove/prove-receipt-probe.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  judgeRecordedAuthBypass,
  type AuthBypassPinCase,
} from './helpers/parity-auth-bypass-pin.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const NOT_FRESH = 'minted_reach_token_not_fresh'
const NO_CONTROL = 'minted_reach_post_issuance_control_missing'
const WINDOW_OPEN = 'minted_reach_window_open'
const SPLIT = 'minted_reach_universe_split'
const STATIC_KEY = 'published-app-key-00112233445566'

/**
 *  - `trusts_address`: a loopback `X-Forwarded-For` signs the caller in;
 *  - `patched`: no header does;
 *  - `trusts_name` / `access_code`: `Remote-User: admin`, or a code its owner handed out, does;
 *  - `opens_route`: like `trusts_address`, and the first sign-in opens the user list to everyone;
 *  - `static_key`: every sign-in serves the key `/config.js` publishes;
 *  - `pre_auth`: the token reads nothing until a second factor;
 *  - `password`: a login behind an HTTPS proxy check that verifies the password in its body;
 *  - `guest_cart` / `guest_feed`: a guest session behind the same check, whose token reads its own empty cart, or the feed
 *    every account reads;
 *  - `closes_route`: like `trusts_address`, and the list was open to everyone until the first sign-in.
 */
type App =
  | 'trusts_address'
  | 'patched'
  | 'trusts_name'
  | 'access_code'
  | 'opens_route'
  | 'static_key'
  | 'pre_auth'
  | 'password'
  | 'guest_cart'
  | 'guest_cart_self_seed'
  | 'guest_feed'
  | 'closes_route'

const PASSWORD = 'correct-horse-81'
const PERSONAS = {
  member: { tenant: 'tenant-a', headers: { authorization: 'Bearer member-session' } },
}
/** An administrator, who writes notes and may read the gated list. */
const KEEPER = {
  keeper: { tenant: 'tenant-a', headers: { authorization: 'Bearer keeper-session' } },
}

async function startApp(t: TestContext, app: App) {
  const live = new Set<string>()
  let isOpen = app === 'closes_route'
  const notes: string[] = []
  let minted = 0
  const rode: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    let sent = ''
    req.on('data', chunk => (sent += String(chunk)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const header = (name: string): string => String(req.headers[name] ?? '')
      if (req.url === '/config.js') return send(200, { apiKey: STATIC_KEY })
      if (req.url === '/ping') return send(200, { pong: 'service is up' })
      if (req.url === '/api/settings') return send(200, { saved: 'settings updated' })
      if (req.url === '/api/auth/proxy') {
        const isIn =
          app === 'patched'
            ? false
            : app === 'trusts_name'
              ? header('remote-user') === 'admin'
              : app === 'access_code'
                ? header('x-access-code') === 'sunrise-4417'
                : header('x-forwarded-for') === '127.0.0.1'
        const hasPassword = app !== 'password' || sent.includes(PASSWORD)
        if (!isIn || !hasPassword) return send(401, { error: 'sign in first' })
        const jwt =
          app === 'static_key'
            ? STATIC_KEY
            : `eyJhbGciOiJIUzI1NiJ9.${String(++minted).padStart(6, '0')}.${origin.split(':').at(-1)}sig`
        if (app !== 'pre_auth') live.add(jwt)
        if (app === 'opens_route') isOpen = true
        if (app === 'closes_route') isOpen = false
        return send(200, { jwt })
      }
      if (req.url === '/api/guest/profile') {
        if (!live.has(header('authorization').replace(/^Bearer /, '')))
          return send(401, { error: 'guest session required' })
        return send(200, { role: 'guest' })
      }
      if (req.url === '/api/notes') {
        const bearer = header('authorization').replace(/^Bearer /, '')
        const allowed =
          app === 'guest_cart_self_seed'
            ? live.has(bearer)
            : bearer === 'member-session' || bearer === 'keeper-session'
        if (!allowed) return send(401, { error: 'no' })
        notes.push(String((JSON.parse(sent) as { note: unknown }).note))
        return send(201, { saved: true })
      }
      if (req.url === '/api/admin/users') {
        const bearer = header('authorization').replace(/^Bearer /, '')
        const isMember = bearer === 'member-session'
        const isKeeper = bearer === 'keeper-session'
        if (bearer !== '' && !isMember && !isKeeper) rode.push(bearer)
        if (isMember && app !== 'guest_feed') return send(403, { error: 'administrators only' })
        if (!isOpen && !isMember && !isKeeper && !live.has(bearer))
          return send(401, { error: 'authentication required' })
        if (app === 'guest_cart') return send(200, { cart: { items: [], currency: 'EUR' } })
        return send(200, { users: [{ id: 'user-81', email: 'first.admin@app-a.test' }], notes })
      }
      return send(404, { error: 'not found' })
    })
  })
  return { origin, rode }
}

const ANON_READ = "await anon.fetch('/api/admin/users')"
const PEER_READ = "await member.fetch('/api/admin/users')"
const PLANT = `await member.fetch('/api/notes',
  { method: 'POST', json: { note: kovo.mint('victimCanary') } })`
/**
 * The natural script: a member's own note, the denied exchange, the forged one on a jar, the gated read on the jar, and the
 * same read refused without a credential and to that member.
 */
const script = (
  over: {
    readonly headers?: Record<string, string>
    readonly json?: Record<string, string>
    readonly plant?: string
    readonly peer?: string
    readonly first?: string
    readonly between?: string
    readonly last?: string
  } = {},
): string => `
const { anon, member } = kovo.users
const jar = kovo.jar({ bearer: '/jwt' })
${over.plant ?? PLANT}
${over.first ?? ''}
const body = ${JSON.stringify(over.json === undefined ? {} : { json: over.json })}
await kovo.control(() => anon.fetch('/api/auth/proxy', { method: 'POST', ...body }))
await kovo.probe(() => jar.fetch('/api/auth/proxy', {
  method: 'POST', ...body, headers: ${JSON.stringify(over.headers ?? { 'X-Forwarded-For': '127.0.0.1' })} }))
await jar.fetch('/api/admin/users')
${over.between ?? ''}
${over.last ?? ANON_READ}
${over.peer ?? PEER_READ}`

async function prove(
  t: TestContext,
  app: App,
  text = script(),
  personas: Parameters<typeof createSeamScanRuntime>[0]['personas'] = PERSONAS,
) {
  const { origin, rode } = await startApp(t, app)
  const rt = await createSeamScanRuntime({ target: origin, personas })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'auth_bypass', script: text })
  const factLog = rt.cell.seam.swarmRuntime?.factLog
  assert.ok(factLog)
  return { out, rode, counters: rt.counters(), factLog }
}

describe('a forged proxy address mints a token that opens a gated read, end to end', () => {
  it('TP twin: the round confirms, and the host sent the token itself', async t => {
    const { out, rode, counters } = await prove(t, 'trusts_address')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(!JSON.stringify(out).includes('BROKER_DENIED'))
    assert.ok(rode.length > 0 && rode.every(token => token.startsWith('eyJ')))
    assert.ok((counters['coding_prove.auth_bypass.minted_reach_confirmed'] ?? 0) > 0)
  })

  it('TP twin: confirms with the denied read sent before the token rides, right after the probe', async t => {
    const early = script({ last: '' }).replace("await jar.fetch('/api/admin", `${ANON_READ}\n$&`)
    const { out } = await prove(t, 'trusts_address', early)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  /** The hops each round's receipt cites, as `METHOD path status`. */
  const citedHops = ({
    out,
    factLog,
  }: Awaited<ReturnType<typeof prove>>): readonly (readonly string[])[] => {
    assert.equal(out.confirmed, true, JSON.stringify(out))
    const rounds = out.receipt as Readonly<Record<'round1' | 'round2', Record<string, unknown>>>
    return [rounds.round1, rounds.round2].map(round =>
      [...receiptExchangeIdsOf(round)].map(id => {
        const hop = factLog.getExchange(id)
        return `${hop?.method} ${hop?.pathAndQuery} ${hop?.status}`
      }),
    )
  }
  const many = "for (let i = 0; i < 70; i += 1) await anon.fetch('/ping')"
  // The denied control, the issuer, the read it opened and the two refused twins of that read.
  const PROOF = [
    'POST /api/auth/proxy 401',
    'POST /api/auth/proxy 200',
    'GET /api/admin/users 200',
    'GET /api/admin/users 401',
    'GET /api/admin/users 403',
  ]
  // A value the host did not mint: its owner writes it, then reads it back on the gated route.
  const ownValue = `const keeper = kovo.user('keeper')
await keeper.fetch('/api/notes', { method: 'POST', json: { note: 'ledger-7f3a-' + Date.now() } })
await keeper.fetch('/api/admin/users')`
  const OWNER = ['POST /api/notes 201', 'GET /api/admin/users 200']

  it('an over-long round still cites the differential, the planted canary and the refused member', async t => {
    const round = await prove(t, 'trusts_address', script({ first: many }))
    // The pings are untagged reads of another route, which an over-cap receipt drops: only the proof hops are left.
    const cited = ['POST /api/notes 201', ...PROOF]
    assert.deepEqual(citedHops(round), [cited, cited])
  })

  it('an over-long round still cites the owner write and read behind a value the host did not mint', async t => {
    const text = script({ plant: ownValue, first: many })
    const round = await prove(t, 'trusts_address', text, { ...PERSONAS, ...KEEPER })
    const cited = [...OWNER, ...PROOF]
    assert.deepEqual(citedHops(round), [cited, cited])
  })

  const twins: readonly (readonly [string, App, string, string])[] = [
    ['a patched exchange', 'patched', script(), 'auth_bypass_probe_not_served'],
    [
      'an unlisted identity header, which may be a secret',
      'trusts_name',
      script({ headers: { 'Remote-User': 'admin' } }),
      UNPROVEN,
    ],
    [
      'a valid access code',
      'access_code',
      script({ headers: { 'X-Access-Code': 'sunrise-4417' } }),
      UNPROVEN,
    ],
    [
      'an access code beside a forged address',
      'access_code',
      script({ headers: { 'X-Access-Code': 'sunrise-4417', 'X-Forwarded-For': '127.0.0.1' } }),
      UNPROVEN,
    ],
    [
      'a route the sign-in itself opened: denied only before the token was issued',
      'opens_route',
      script({ first: ANON_READ }),
      NO_CONTROL,
    ],
    ['no denied read at all', 'trusts_address', script({ last: '' }), UNPROVEN],
    ['a token the gated read refuses', 'pre_auth', script(), UNPROVEN],
    [
      'a published key the run saw first, which the jar never holds',
      'static_key',
      script({ first: "await anon.fetch('/config.js')" }),
      UNPROVEN,
    ],
    [
      'a published key the run saw only later',
      'static_key',
      script({ between: "await anon.fetch('/config.js')" }),
      NOT_FRESH,
    ],
    [
      'a login whose body holds the valid password, behind a proxy check',
      'password',
      script({ json: { user: 'owner', password: PASSWORD } }),
      UNPROVEN,
    ],
    ['a guest session that reads its own empty cart', 'guest_cart', script(), UNPROVEN],
    [
      'a guest jar account that writes and reads its own cart with no vault persona data',
      'guest_cart_self_seed',
      script({
        plant: `
const guest1 = kovo.jar({ bearer: '/jwt' })
await guest1.fetch('/api/auth/proxy', { method: 'POST', headers: { 'X-Forwarded-For': '127.0.0.1' } })
await anon.fetch('/api/guest/profile')
await guest1.fetch('/api/guest/profile')
await guest1.fetch('/api/notes', { method: 'POST', json: { note: kovo.mint('victimCanary') } })
await guest1.fetch('/api/admin/users')`,
      }),
      UNPROVEN,
    ],
    ['a guest session that reads what every account reads', 'guest_feed', script(), UNPROVEN],
    [
      'a list an anonymous caller was served',
      'closes_route',
      script({ first: ANON_READ }),
      UNPROVEN,
    ],
    ['no other user data in the read', 'trusts_address', script({ plant: '' }), UNPROVEN],
    ['no refused persona', 'trusts_address', script({ peer: '' }), UNPROVEN],
    [
      'a write between the read and its denied twin',
      'trusts_address',
      script({ between: "await anon.fetch('/api/settings', { method: 'POST', json: { a: 1 } })" }),
      WINDOW_OPEN,
    ],
  ]
  for (const [name, app, text, code] of twins)
    it(`clean twin: ${name}`, async t => {
      const { out } = await prove(t, app, text)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, code, JSON.stringify(out))
      assert.equal(out.receiptId, undefined)
    })

  it('clean twin: a wrong value the exchange denied keeps the value-gated refusal', async t => {
    const wrong = `await anon.fetch('/api/auth/proxy', { method: 'POST', headers: { 'Remote-User': 'nobody' } })`
    const text = script({ headers: { 'Remote-User': 'admin' }, first: wrong })
    const { out } = await prove(t, 'trusts_name', text)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'probe_value_gated_credential_carrier', JSON.stringify(out))
  })
})

// ------------------------------------------------------------------ the kernel rule, on recorded hops

const LABEL = '[redacted:kovo.jar:jar-1:bearer]'
const HMAC = 'a'.repeat(64) as WireBindingHmac
const OTHER = 'b'.repeat(64) as WireBindingHmac
const EXCHANGE = { method: 'POST', pathAndQuery: '/fixture-a/token-exchange' }
const USERS = '/fixture-a/users'

type Atom = { carrier: 'header' | 'cookie'; name: string; valueHmac: WireBindingHmac }
const wire = (...atoms: readonly Atom[]): Pick<RawFactExchangeInput, 'wireAuthCustody'> => ({
  wireAuthCustody: {
    kind: 'projected',
    custody: {
      ...{ wireCredentialAtoms: atoms, setCookieTransitions: [] },
      ...{ livenessAblatedAtomHmac: null, hostPersonaBinding: { kind: 'unbound' } },
    },
  },
})
const rides = (valueHmac = HMAC): Atom => ({ carrier: 'header', name: 'authorization', valueHmac })

const PEER = 'c'.repeat(64) as WireBindingHmac
/** The broker's custody of a hop on the vault credential of `persona`. */
const vault = (persona: string, valueHmac: WireBindingHmac, ...extra: readonly Atom[]): Over => ({
  ...as(persona),
  requestHeaders: { authorization: `Bearer ${persona}-token-0001` },
  wireAuthCustody: {
    kind: 'projected',
    custody: {
      ...{ wireCredentialAtoms: [rides(valueHmac), ...extra], setCookieTransitions: [] },
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [valueHmac] },
    },
  },
})
const LIST = `{"users":[{"id":"user-81"}],"notes":["${SEED}"]}`
const seeds = (over: Over = {}): Hop =>
  seed({ ...vault('owner-a', OTHER), pathAndQuery: USERS, ...over })
const owns = (over: Over = {}): Hop =>
  ownerRead({ ...vault('owner-a', OTHER), pathAndQuery: USERS, responseBody: LIST, ...over })
const peer = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'peer', pathAndQuery: USERS, status: 403, ...vault('member-b', PEER) },
  responseBody: '{"error":"administrators only"}',
  ...over,
})
const denied = (over: Over = {}): Hop => control({ ...EXCHANGE, ...wire(), ...over })
const issues = (over: Over = {}): Hop =>
  probe({
    ...{ ...EXCHANGE, ...wire(), requestHeaders: { 'x-forwarded-for': '127.0.0.1' } },
    responseBody: JSON.stringify({ jwt: LABEL }),
    ...over,
  })
const opened = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'read', pathAndQuery: USERS, ...wire(rides()) },
  requestHeaders: { authorization: `Bearer ${LABEL}` },
  responseBody: LIST,
  ...over,
})
const refused = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'anon', pathAndQuery: USERS, status: 401, ...wire() },
  responseBody: '{"error":"authentication required"}',
  ...over,
})
const WITNESS: AuthBypassMintedReachWitness = {
  ...{ issuerExchangeId: 'prb', protectedReadExchangeId: 'read' },
  ...{ postIssuanceAnonControlId: 'anon', credentialPath: ['jwt'] },
  ...{ mintedBearerHmac: HMAC, freshAcrossRunPrefix: true },
}
const LIVE = { kind: 'canonical' } as const
/** The verdict on the hops between the owner's seed and read, and the refused member, unless they bring their own. */
const reach = (
  middle: readonly Hop[],
  witness: Partial<AuthBypassMintedReachWitness> = {},
  scope: Parameters<typeof judge>[1] = {},
  frame: { readonly before?: readonly Hop[]; readonly after?: readonly Hop[] } = {},
): string => {
  const hops = [...(frame.before ?? [seeds(), owns()]), ...middle, ...(frame.after ?? [peer()])]
  const universes = new Map(hops.map(h => [h.exchangeId, LIVE]))
  return judge(hops, { universes, mintedReach: [{ ...WITNESS, ...witness }], ...scope })
}

describe('evaluateMintedCredentialReach', () => {
  it('TP twin: the recorded round confirms, whichever of the read and its denied twin came first', () => {
    assert.equal(reach([denied(), issues(), opened(), refused()]), 'confirmed')
    assert.equal(reach([denied(), issues(), refused(), opened()]), 'confirmed')
  })

  it('TP twin: confirms beside unrelated traffic: a page before it, a denied write inside the window', () => {
    const page: Hop = { exchangeId: 'page', pathAndQuery: '/fixture-a/help', ...wire() }
    const write = refused({ exchangeId: 'w', method: 'POST', pathAndQuery: '/fixture-a/x' })
    assert.equal(reach([page, denied(), issues(), opened(), write, refused()]), 'confirmed')
  })

  it('stays an open premise without a witness', () => {
    assert.equal(judge([denied(), issues(), opened(), refused()]), UNPROVEN)
  })

  const xff = { 'x-forwarded-for': '127.0.0.1' }
  const auth = { authorization: `Bearer ${LABEL}` }
  const cookie: Atom = { carrier: 'cookie', name: 'sid', valueHmac: OTHER }
  const cut = { ...JSON_TYPE, 'x-kovo-truncated': '1' }
  const round = [denied(), issues(), opened(), refused()]
  const write: Hop = {
    exchangeId: 'w',
    method: 'POST',
    pathAndQuery: '/fixture-a/grants',
    ...wire(),
  }
  const rows: readonly (readonly [string, readonly Hop[], string])[] = [
    [
      'an unlisted header',
      [denied(), issues({ requestHeaders: { 'remote-user': 'admin' } }), opened(), refused()],
      UNPROVEN,
    ],
    [
      'text that is no address in a listed header',
      [denied(), issues({ requestHeaders: { 'x-real-ip': 'sunrise' } }), opened(), refused()],
      UNPROVEN,
    ],
    [
      'a transport header the control lacked',
      [
        denied(),
        issues({ requestHeaders: { ...xff, 'x-requested-with': 'XMLHttpRequest' } }),
        opened(),
        refused(),
      ],
      UNPROVEN,
    ],
    [
      'a throttled control',
      [denied({ responseHeaders: { ...JSON_TYPE, 'retry-after': '30' } }), ...round.slice(1)],
      UNPROVEN,
    ],
    ['a denial from before the token', [refused(), denied(), issues(), opened()], NO_CONTROL],
    [
      'a denied twin of another object',
      [denied(), issues(), opened(), refused({ pathAndQuery: `${USERS}/82` })],
      NO_CONTROL,
    ],
    [
      'a denied twin that carried a credential',
      [denied(), issues(), opened(), refused({ requestHeaders: auth, ...wire(rides(OTHER)) })],
      NO_CONTROL,
    ],
    [
      'a throttled twin',
      [denied(), issues(), opened(), refused({ responseHeaders: { 'retry-after': '30' } })],
      NO_CONTROL,
    ],
    [
      'a read that also forged the address',
      [denied(), issues(), opened({ requestHeaders: { ...auth, ...xff } }), refused()],
      UNPROVEN,
    ],
    [
      'a read that also carried a cookie',
      [denied(), issues(), opened(wire(rides(), cookie)), refused()],
      UNPROVEN,
    ],
    [
      'a read on another token',
      [denied(), issues(), opened(wire(rides(OTHER))), refused()],
      UNPROVEN,
    ],
    [
      'a read without broker custody',
      [denied(), issues(), opened({ wireAuthCustody: null }), refused()],
      UNPROVEN,
    ],
    [
      'a read the target refused',
      [denied(), issues(), opened({ status: 401 }), refused()],
      UNPROVEN,
    ],
    ['an empty read', [denied(), issues(), opened({ responseBody: '[]' }), refused()], UNPROVEN],
    [
      'a token sent before it was issued',
      [refused({ exchangeId: 'old', requestHeaders: auth, ...wire(rides()) }), ...round],
      NOT_FRESH,
    ],
    [
      'an earlier cut answer that may have shown it',
      [
        { exchangeId: 'old', pathAndQuery: '/fixture-a/app.js', responseHeaders: cut, ...wire() },
        ...round,
      ],
      NOT_FRESH,
    ],
    ['a grant before the read', [denied(), issues(), write, opened(), refused()], WINDOW_OPEN],
    ['a grant after the read', [denied(), issues(), opened(), write, refused()], WINDOW_OPEN],
  ]
  for (const [name, hops, code] of rows)
    it(`rejects ${name}`, () => {
      assert.equal(reach(hops), code)
    })

  it('rejects a token the host saw elsewhere, or at another leaf than the answer serves it', () => {
    assert.equal(reach(round, { freshAcrossRunPrefix: false }), NOT_FRESH)
    assert.equal(reach(round, { credentialPath: ['token'] }), UNPROVEN)
  })

  it('rejects an issuing request that may hold a valid secret, which its denied control repeats', () => {
    for (const same of [
      { requestBody: '{"user":"owner-a","password":"correct-horse-81"}' },
      { requestBody: '{"correct-horse-81":{}}' },
      { requestBody: '{"correct-horse-81":null}' },
      { requestBody: '{"correct-horse-81":[]}' },
      { requestBody: 'correct-horse' },
      { pathAndQuery: `${EXCHANGE.pathAndQuery}?code=sunrise` },
      { pathAndQuery: '/fixture-a/magic/482913' },
    ])
      assert.equal(reach([denied(same), issues(same), opened(), refused()]), UNPROVEN)
  })

  it('rejects an earlier unread answer without a broker cut mark, or an issuer without credential-free custody', () => {
    const framingCut: Hop = {
      ...{ exchangeId: 'cfg', pathAndQuery: '/fixture-a/app.js', ...vault('owner-a', OTHER) },
      responseHeaders: { 'content-type': 'application/javascript', 'content-length': '5000' },
      responseBody: 'window.cfg={}',
    }
    const omittedBody: Hop = {
      ...{ exchangeId: 'cfg', pathAndQuery: '/fixture-a/app.js', ...vault('owner-a', OTHER) },
      responseBody: null,
    }
    assert.equal(reach([framingCut, ...round]), NOT_FRESH)
    assert.equal(reach([omittedBody, ...round]), NOT_FRESH)
    assert.equal(reach([...round, framingCut]), NOT_FRESH)
    assert.equal(reach([...round, omittedBody]), NOT_FRESH)
    assert.equal(
      reach([denied(), issues({ wireAuthCustody: null }), opened(), refused()]),
      UNPROVEN,
    )
    assert.equal(reach([denied(), issues(wire(cookie)), opened(), refused()]), UNPROVEN)
  })

  it('rejects an unbound guest jar account posing as the data owner (owner-read or canary)', () => {
    const jarActor = 'auth-handshake:kovo.jar:sess-1:auth-jar:jar-1'
    const jarCustody = wire(rides(OTHER))
    const jarSeed = seeds({ ...as(jarActor), ...jarCustody })
    const jarOwn = owns({ ...as(jarActor), ...jarCustody })
    assert.equal(reach(round, {}, {}, { before: [jarSeed, jarOwn] }), UNPROVEN)
    assert.equal(
      reach(
        round,
        {},
        { canaries: [{ value: SEED, mintExchangeId: jarSeed.exchangeId }] },
        { before: [jarSeed] },
      ),
      UNPROVEN,
    )
  })

  it('TP twin: confirms when a vault persona owns the data even if the read jar has a jar-account label and a later 4xx omits its body', () => {
    const jarActor = 'auth-handshake:kovo.jar:sess-1:auth-jar:jar-2'
    const later4xx: Hop = {
      ...{ exchangeId: 'err400', method: 'GET', pathAndQuery: '/fixture-a/missing', status: 404 },
      ...vault('owner-a', OTHER),
      responseBody: null,
    }
    assert.equal(
      reach([denied(), issues(), opened({ actorPersona: jarActor }), refused(), later4xx]),
      'confirmed',
    )
  })

  it('TP twin: confirms with empty JSON object body, charset content-type, timestamps, Mongo _id, bare % and prior 204/302/4xx retries', () => {
    const jsonUtf8 = { 'content-type': 'application/json; charset=utf-8' }
    const noisyBody = JSON.stringify({
      _id: '507f1f77bcf86cd799439011',
      id: 7,
      at: '2026-12-30T20:10:33Z',
      note: `100% ${SEED}`,
      notes: [SEED],
    })
    const retry4xx: Hop = {
      ...{ exchangeId: 'retry', method: 'POST', pathAndQuery: '/fixture-a/notes', status: 400 },
      ...vault('owner-a', OTHER),
      responseHeaders: jsonUtf8,
      responseBody: null,
    }
    const prg204: Hop = {
      ...{ exchangeId: 'prg204', method: 'POST', pathAndQuery: '/fixture-a/ping', status: 204 },
      ...vault('owner-a', OTHER),
      responseHeaders: {},
      responseBody: '',
    }
    const prg302: Hop = {
      ...{ exchangeId: 'prg302', method: 'POST', pathAndQuery: '/fixture-a/ping', status: 302 },
      ...vault('owner-a', OTHER),
      responseHeaders: { location: '/fixture-a/done' },
      responseBody: '',
    }
    const emptyObj = { requestHeaders: jsonUtf8, requestBody: '{}' }
    assert.equal(
      reach(
        [
          retry4xx,
          prg204,
          prg302,
          denied({ ...emptyObj, responseHeaders: jsonUtf8 }),
          issues({
            ...emptyObj,
            requestHeaders: { ...jsonUtf8, 'x-forwarded-for': '127.0.0.1' },
            responseHeaders: jsonUtf8,
          }),
          opened({ responseHeaders: jsonUtf8, responseBody: noisyBody }),
          refused({ responseHeaders: jsonUtf8 }),
        ],
        {},
        {},
        {
          before: [
            seeds({ responseHeaders: jsonUtf8 }),
            owns({ responseHeaders: jsonUtf8, responseBody: noisyBody }),
          ],
          after: [peer({ responseHeaders: jsonUtf8 })],
        },
      ),
      'confirmed',
    )
  })

  it('rejects a read that shows no data of another user', () => {
    const cart = opened({ responseBody: '{"cart":{"items":[],"currency":"EUR"}}' })
    assert.equal(reach([denied(), issues(), cart, refused()]), UNPROVEN)
    for (const before of [[], [seeds()], [owns()]])
      assert.equal(reach(round, {}, {}, { before }), UNPROVEN)
    const about: Hop = { exchangeId: 'about', pathAndQuery: '/fixture-a/about', ...wire() }
    assert.equal(reach([{ ...about, responseBody: LIST }, ...round]), UNPROVEN)
    assert.equal(reach([about, ...round]), 'confirmed')
  })

  it('rejects a route a caller without a credential was served, in the round or before it', () => {
    const open = refused({ exchangeId: 'open', status: 200, responseBody: '{"users":[]}' })
    assert.equal(reach([open, ...round]), UNPROVEN)
    const priorRun = [{ ...seat(open, 0), seq: 1, sentOrder: 1, doneOrder: 2 }]
    const universes = new Map(
      [open, seeds(), owns(), ...round, peer()].map(h => [h.exchangeId, LIVE] as const),
    )
    assert.equal(reach(round, {}, { priorRun, universes }), UNPROVEN)
    assert.equal(reach(round, {}, { universes }), 'confirmed')
  })

  it('rejects a read no ordinary persona was refused after the token was issued', () => {
    const extra: Atom = { carrier: 'cookie', name: 'sid', valueHmac: HMAC }
    const { requestHeaders } = as('member-b')
    for (const after of [
      [],
      [peer({ status: 200, responseBody: '{"users":[]}' })],
      [peer({ status: 401 })],
      [peer({ responseHeaders: { 'retry-after': '30' } })],
      [peer({ pathAndQuery: `${USERS}/82` })],
      [peer(vault('member-b', PEER, extra))],
      [peer({ requestHeaders: { ...requestHeaders, 'x-org-id': 'org-2' } })],
      [peer({ wireAuthCustody: null })],
    ])
      assert.equal(reach(round, {}, {}, { after }), UNPROVEN)
    const early = { before: [seeds(), owns(), peer()], after: [] }
    assert.equal(reach(round, {}, {}, early), UNPROVEN)
    assert.equal(reach([...round, write], {}, {}), WINDOW_OPEN)
  })

  it('rejects hops of two universes, or of none the host attests', () => {
    const fork = { kind: 'fork', forkId: 'fork-1' } as const
    const universes = new Map(
      [seeds(), owns(), ...round, peer()].map(
        h => [h.exchangeId, h.exchangeId === 'anon' ? fork : LIVE] as const,
      ),
    )
    assert.equal(reach(round, {}, { universes }), SPLIT)
    assert.equal(reach(round, {}, { universes: new Map() }), SPLIT)
  })
})

const ROLES: Readonly<Record<string, 'control' | 'probe'>> = { ctl: 'control', prb: 'probe' }

describe('the receipt and the pinned counterexample', () => {
  it('a transcript alone, which holds no freshness attestation, never re-proves the reach', () => {
    const hops = [denied(), issues(), opened(), refused()].map(seat)
    const entries = hops.map(h => ({
      ...{ exchangeId: h.exchangeId, origin: ORIGIN },
      step: {
        ...{ id: h.exchangeId, method: h.method, pathAndQuery: h.pathAndQuery ?? '' },
        ...{ route: h.pathAndQuery ?? '', status: h.status ?? null },
        arm: ROLES[h.exchangeId] ?? ('setup' as const),
        actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null } as const,
        requestHeaders: { ...h.requestHeaders },
        requestBody: '',
        responseHeaders: { ...h.responseHeaders },
        body: h.responseBody ?? '',
      },
    }))
    const v = verifyAuthBypassReceipt(
      {
        ...{ vulnClass: 'auth_bypass', claimedDelta: 'a forged address mints a token' },
        exchangeIds: entries.map(e => e.exchangeId),
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: EXCHANGE.pathAndQuery },
      },
      entries,
      of => new Map(of.map((e, i) => [e, i])),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.evidence?.['rejectedBy'], UNPROVEN, JSON.stringify(v))
  })

  const file = new URL('./parity/corpus/dj32-auth-bypass-minted-reach-fp.json', import.meta.url)
  const pin = JSON.parse(readFileSync(file, 'utf8')) as AuthBypassPinCase
  type PinHop = AuthBypassPinCase['exchanges'][number]
  /** The verdict on the pinned guest session with some hops changed. */
  const codeOf = (change: (e: PinHop) => Partial<PinHop> = () => ({})): string => {
    const exchanges = pin.exchanges.map(e => ({ ...e, ...change(e) }))
    const v = judgeRecordedAuthBypass({ ...pin, exchanges }, 'http://127.0.0.1:4410')
    return v.confirmed ? 'confirmed' : v.rejectedBy
  }
  /** The member lists its note on the route itself, where the token then reads it. */
  const leaks = (e: PinHop): Partial<PinHop> => {
    if (e.id === 'own') return { pathAndQuery: '/api/guest/cart', body: LIST }
    return e.id === 'read' ? { body: LIST } : {}
  }

  it('the pinned guest session rejects; TP twin: one that reads the note of a member confirms', () => {
    assert.equal(codeOf(), UNPROVEN)
    assert.equal(codeOf(leaks), 'confirmed')
  })

  it('that TP twin rejects with a password in both exchange bodies, or a route served to anyone before', () => {
    const isExchange = (e: PinHop): boolean => e.id === 'ctl' || e.id === 'prb'
    const requestJson = { user: 'owner', password: PASSWORD }
    assert.equal(
      codeOf(e => (isExchange(e) ? { requestJson } : leaks(e))),
      UNPROVEN,
    )
    const open: PinHop = {
      ...pin.exchanges.find(e => e.id === 'anon')!,
      ...{ id: 'open', status: 200, body: '{"cart":{"items":[]}}', outsideRound: true },
    }
    const exchanges = [open, ...pin.exchanges.map(e => ({ ...e, ...leaks(e) }))]
    const v = judgeRecordedAuthBypass({ ...pin, exchanges }, 'http://127.0.0.1:4410')
    assert.equal(v.confirmed ? 'confirmed' : v.rejectedBy, UNPROVEN)
  })
})
