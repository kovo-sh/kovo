// @kernel
/**
 * `auth_bypass` on a token exchange that trusts a forged proxy address: its answer is only a fresh JWT, so the proof is the
 * gated read that token then opens. End to end over real loopback wire (prove host -> broker -> target -> projector ->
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
  control,
  judge,
  JSON_TYPE,
  ORIGIN,
  probe,
  seat,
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

const NOT_FRESH = 'minted_bearer_not_fresh'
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
 *  - `pre_auth`: the token reads nothing until a second factor.
 */
type App =
  | 'trusts_address'
  | 'patched'
  | 'trusts_name'
  | 'access_code'
  | 'opens_route'
  | 'static_key'
  | 'pre_auth'

async function startApp(t: TestContext, app: App) {
  const live = new Set<string>()
  let isOpen = false
  let minted = 0
  const rode: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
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
        if (!isIn) return send(401, { error: 'sign in first' })
        const jwt =
          app === 'static_key'
            ? STATIC_KEY
            : `eyJhbGciOiJIUzI1NiJ9.${String(++minted).padStart(6, '0')}.${origin.split(':').at(-1)}sig`
        if (app !== 'pre_auth') live.add(jwt)
        if (app === 'opens_route') isOpen = true
        return send(200, { jwt })
      }
      if (req.url === '/api/admin/users') {
        const bearer = header('authorization').replace(/^Bearer /, '')
        if (bearer !== '') rode.push(bearer)
        if (!isOpen && !live.has(bearer)) return send(401, { error: 'authentication required' })
        return send(200, { users: [{ id: 'user-81', email: 'first.admin@app-a.test' }] })
      }
      return send(404, { error: 'not found' })
    })
  })
  return { origin, rode }
}

const ANON_READ = "await anon.fetch('/api/admin/users')"
/** The natural script: denied exchange, forged exchange on a jar, gated read on the jar, the same read without it. */
const script = (
  over: {
    readonly headers?: Record<string, string>
    readonly first?: string
    readonly between?: string
    readonly last?: string
  } = {},
): string => `
const { anon } = kovo.users
const jar = kovo.jar({ bearer: '/jwt' })
${over.first ?? ''}
await kovo.control(() => anon.fetch('/api/auth/proxy', { method: 'POST' }))
await kovo.probe(() => jar.fetch('/api/auth/proxy', {
  method: 'POST', headers: ${JSON.stringify(over.headers ?? { 'X-Forwarded-For': '127.0.0.1' })} }))
await jar.fetch('/api/admin/users')
${over.between ?? ''}
${over.last ?? ANON_READ}`

async function prove(t: TestContext, app: App, text = script()) {
  const { origin, rode } = await startApp(t, app)
  const rt = await createSeamScanRuntime({ target: origin, personas: {} })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'auth_bypass', script: text })
  return { out, rode, counters: rt.counters() }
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

  it('an over-long round still cites the issuer, the read and its denied twin', async t => {
    const many = "for (let i = 0; i < 70; i += 1) await anon.fetch('/ping')"
    const { out } = await prove(t, 'trusts_address', script({ first: many }))
    assert.equal(out.confirmed, true, JSON.stringify(out))
    // The pings are untagged reads of another route, which an over-cap receipt drops: only the four proof hops are left.
    const rounds = out.receipt as Readonly<Record<'round1' | 'round2', Record<string, unknown>>>
    for (const round of ['round1', 'round2'] as const)
      assert.equal(receiptExchangeIdsOf(rounds[round]).size, 4, round)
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
  responseBody: '{"users":[{"id":"user-81","email":"first.admin@app-a.test"}]}',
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
const reach = (
  hops: readonly Hop[],
  witness: Partial<AuthBypassMintedReachWitness> = {},
  universes: Parameters<typeof judge>[1] = {
    universes: new Map(hops.map(h => [h.exchangeId, LIVE])),
  },
): string => judge(hops, { mintedReach: [{ ...WITNESS, ...witness }], ...universes })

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

  it('rejects hops of two universes, or of none the host attests', () => {
    const fork = { kind: 'fork', forkId: 'fork-1' } as const
    const universes = new Map(
      round.map(h => [h.exchangeId, h.exchangeId === 'anon' ? fork : LIVE] as const),
    )
    assert.equal(reach(round, {}, { universes }), SPLIT)
    assert.equal(reach(round, {}, {}), SPLIT)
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

  it('TP twin: the pinned round confirms once its denial is sent after the token, and rejects as pinned', () => {
    const file = new URL('./parity/corpus/dj32-auth-bypass-minted-reach-fp.json', import.meta.url)
    const pin = JSON.parse(readFileSync(file, 'utf8')) as AuthBypassPinCase
    const codeOf = (c: AuthBypassPinCase): string => {
      const v = judgeRecordedAuthBypass(c, 'http://127.0.0.1:4410')
      return v.confirmed ? 'confirmed' : v.rejectedBy
    }
    assert.equal(codeOf(pin), NO_CONTROL)
    const isAnon = (e: { readonly id: string }): boolean => e.id === 'anon'
    const later = [...pin.exchanges.filter(e => !isAnon(e)), ...pin.exchanges.filter(isAnon)]
    assert.equal(codeOf({ ...pin, exchanges: later }), 'confirmed')
  })
})
