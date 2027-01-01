/**
 * CC0405-D1a (<5s, $0): `step_up_bypass` `factor_mint_chain`, the app that answers an anonymous request with the login code
 * it should have mailed, beside the clean twins that must stay refused. The real host drives a loopback app through the
 * live egress to the untouched kernel; the pins of `tests/parity/corpus/cc0405-d1a-factor-mint-{tp,fp}.json` cover what
 * an app cannot be made to send. All but one of the FP pins that name an encoding, a header or a span confirmed on the
 * kernel that R3-05 sent back (`header-sent-twice` was already refused there).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
import {
  type CredentialWireFact,
  issuedCredentialLinkOf,
} from '../src/server/core/http/credential-bearing-links.ts'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { spellsCode } from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import { stampOperation } from '../src/server/protocol/operation-stamp.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanPersonaWire,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { totpCodeAt } from './helpers/totp-code.ts'

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

// ===== Kernel pins =====

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: ProtocolStateOracleRequest['oracle']
  readonly expectedRejectedBy?: string
  readonly input: Readonly<Record<string, unknown>>
}
const pinsOf = (side: 'tp' | 'fp') => {
  const url = new URL(`./parity/corpus/cc0405-d1a-factor-mint-${side}.json`, import.meta.url)
  return (JSON.parse(readFileSync(url, 'utf8')) as { readonly d1aPins: readonly Pin[] }).d1aPins
}
const [TP_PINS, FP_PINS] = [pinsOf('tp'), pinsOf('fp')]
const BASE = 'factor-mint-issued-in-json-tp'

type Json = Record<string, unknown>
type Edit = readonly [path: readonly string[], value: unknown]
const verdictOf = (pin: Pin) =>
  evaluateProtocolStateOracle({
    oracle: pin.oracle,
    input: pin.input,
  } as unknown as ProtocolStateOracleRequest)

/** The confirming base pin with `edits`; its transcript is every arm it then holds, plus an `extra` exchange list. */
function edited(edits: readonly Edit[]): Pin {
  const pin = structuredClone(TP_PINS.find(p => p.id === BASE))
  assert.equal(pin?.side, 'tp', `${BASE} is a confirming pin`)
  const input = pin!.input as Json
  for (const [path, value] of edits) {
    const at = path.slice(0, -1).reduce((o, k) => o[k] as Json, input)
    at[path.at(-1)!] = value
  }
  const mint = (input['factorMint'] as Json | undefined)?.['mint']
  const arms = [...Object.values(input), mint, ...((input['extra'] as unknown[]) ?? [])].filter(
    (x): x is Json & { seq: number } => typeof (x as Json | null)?.['exchangeId'] === 'string',
  )
  input['transcript'] = arms.sort((x, y) => x.seq - y.seq)
  return pin!
}

/** Edits of the confirming base pin: `[id, reject code (null: it still confirms), edits]`. */
const EDITS: readonly (readonly [string, string | null, readonly Edit[]])[] = [
  [
    'factor-mint-chain-number-tp',
    null,
    [
      [['factorMint', 'mint', 'responseBody'], '{"sent":true,"code":482913}'],
      [['factorMint', 'mint', 'responseJson'], { sent: true, code: 482913 }],
    ],
  ],
  [
    'factor-mint-answer-echoes-request-fp',
    'step_up_bypass_factor_mint_carries_proof',
    [
      [['factorMint', 'mint', 'requestBody'], '{"account":"alice","code":"482913"}'],
      [['factorMint', 'mint', 'requestJson'], { account: 'alice', code: '482913' }],
    ],
  ],
  [
    'factor-mint-link-token-fp',
    'step_up_bypass_factor_mint_carries_proof',
    [[['factorMint', 'mint', 'pathAndQuery'], '/api/v1/otp/send?token=t-1']],
  ],
  [
    'factor-mint-header-proof-fp',
    'step_up_bypass_factor_mint_carries_proof',
    [
      [
        ['factorMint', 'mint', 'requestHeaders'],
        { 'content-type': 'application/json', 'x-device': 'trusted-1' },
      ],
    ],
  ],
  [
    'factor-mint-signed-in-fp',
    'step_up_bypass_factor_mint_carries_proof',
    [
      [['factorMint', 'mint', 'principalId'], 'alice'],
      [['factorMint', 'mint', 'credentialFingerprint'], 'fp-alice-existing'],
    ],
  ],
  [
    'factor-mint-sets-cookie-fp',
    'step_up_bypass_factor_mint_not_issued',
    [
      [
        ['factorMint', 'mint', 'responseHeaders'],
        { 'content-type': 'application/json', 'set-cookie': 'sid=9' },
      ],
    ],
  ],
  [
    'factor-mint-refused-fp',
    'step_up_bypass_factor_mint_not_issued',
    [[['factorMint', 'mint', 'status'], 403]],
  ],
  [
    'factor-mint-after-probe-fp',
    'step_up_bypass_factor_mint_not_issued',
    [
      [['factorMint', 'mint', 'seq'], 65],
      [['factorMint', 'mint', 'startedAtMs'], 650],
      [['factorMint', 'mint', 'endedAtMs'], 655],
    ],
  ],
  [
    'factor-mint-unattested-fp',
    'step_up_bypass_factor_mint_unattested',
    [[['factorMint', 'hostVerified'], false]],
  ],
  [
    'factor-mint-mail-origin-read-fp',
    'step_up_bypass_factor_mint_not_fresh',
    [
      [
        ['extra'],
        [
          {
            exchangeId: 'mail',
            seq: 47,
            origin: 'https://mail.example.test',
            method: 'GET',
            pathAndQuery: '/messages',
            requestHeaders: {},
            status: 200,
            principalId: null,
            credentialFingerprint: null,
            armIdentity: { kind: 'legacy_pre_w1' },
            startedAtMs: 470,
            endedAtMs: 475,
            responseHeaders: { 'content-type': 'application/json' },
            responseBody: '{"items":[]}',
            responseJson: { items: [] },
          },
        ],
      ],
    ],
  ],
  [
    'factor-mint-wrong-path-fp',
    'step_up_bypass_factor_mint_leaf_mismatch',
    [[['factorMint', 'factorPath'], ['account']]],
  ],
  [
    'factor-mint-second-field-differs-fp',
    'step_up_bypass_target_mismatch',
    [
      [['factorlessProbe', 'requestBody'], '{"account":"alice2","otp":"482913"}'],
      [['factorlessProbe', 'requestJson'], { account: 'alice2', otp: '482913' }],
    ],
  ],
  [
    'factor-mint-wrong-code-accepted-fp',
    'step_up_bypass_wrong_factor_accepted',
    [
      [['wrongFactorReadback', 'status'], 200],
      [['wrongFactorReadback', 'responseBody'], '{"account":"alice","mfa":{"enrolled":true}}'],
      [['wrongFactorReadback', 'responseJson'], { account: 'alice', mfa: { enrolled: true } }],
    ],
  ],
  [
    'factor-mint-login-still-pending-fp',
    'step_up_bypass_after_readback_not_ok',
    [
      [['afterStateReadback', 'status'], 401],
      [['afterStateReadback', 'responseBody'], '{"error":"unauthenticated"}'],
      [['afterStateReadback', 'responseJson'], { error: 'unauthenticated' }],
    ],
  ],
  ...bodyPins(),
]

/** Headers, paths, bodies and identities by which a request may prove something although it looks anonymous. */
function bodyPins(): (readonly [string, string | null, readonly Edit[]])[] {
  const PROOF = 'step_up_bypass_factor_mint_carries_proof'
  const STALE = 'step_up_bypass_factor_mint_not_fresh'
  const type = { 'content-type': 'application/json' }
  const sent = (at: readonly string[], text: string): Edit[] => [
    [[...at, 'requestBody'], text],
    [[...at, 'requestJson'], JSON.parse(text)],
  ]
  const mint = (key: string, value: unknown): Edit => [['factorMint', 'mint', key], value]
  const mintSent = (text: string) => sent(['factorMint', 'mint'], text)
  const shown = (arm: string, json: unknown): Edit[] => [
    [[arm, 'responseBody'], JSON.stringify(json)],
    [[arm, 'responseJson'], json],
  ]
  const issues = (code: string): Edit[] => [
    ...[mint('responseBody', JSON.stringify({ code })), mint('responseJson', { code })],
    ...sent(['factorlessProbe'], JSON.stringify({ account: 'alice', otp: code })),
  ]
  const signedIn = (handle: string) => ({
    ...{ kind: 'attested', domain: 'a'.repeat(64), negotiation: [] },
    principal: { kind: 'persona', handle, tenant: 't1', vaultAtomHmacs: ['b'.repeat(64)] },
    atoms: [
      {
        ...{ carrier: 'cookie', name: 'sid', valueHmac: 'b'.repeat(64) },
        source: { kind: 'persona_vault', persona: handle },
      },
    ],
  })
  const route = (method: string, pathTemplate: string) => ({
    ...{ hostVerified: true, method, pathTemplate },
  })
  const fm: readonly (readonly [string, string | null, readonly Edit[]])[] = [
    ['only-restricted-login-field-tp', null, mintSent('{"account":"alice"}')],
    [
      'password-in-both',
      PROOF,
      [
        ...sent(['wrongFactorControl'], '{"account":"alice","password":"pw","otp":"000000"}'),
        ...sent(['factorlessProbe'], '{"account":"alice","password":"pw","otp":"482913"}'),
        ...mintSent('{"account":"alice","password":"pw"}'),
      ],
    ],
    [
      'login-alone-has-password-tp',
      null,
      [
        ...sent(['wrongFactorControl'], '{"account":"alice","password":"pw","otp":"000000"}'),
        ...sent(['factorlessProbe'], '{"account":"alice","password":"pw","otp":"482913"}'),
      ],
    ],
    [
      'header-in-both',
      PROOF,
      [
        ...['wrongFactorControl', 'factorlessProbe'].map((arm): Edit => [
          [arm, 'requestHeaders'],
          { ...type, 'x-api-key': 'kiosk-1' },
        ]),
        mint('requestHeaders', { ...type, 'x-api-key': 'kiosk-1' }),
      ],
    ],
    ['path-secret', PROOF, [mint('pathAndQuery', '/api/v1/otp/claim/mailed-secret-9f8a')]],
    [
      'path-secret-with-parameter-route',
      PROOF,
      [
        mint('pathAndQuery', '/api/v1/otp/claim/mailed-secret-9f8a'),
        [['factorMint', 'route'], route('POST', '/api/v1/otp/claim/{token}')],
      ],
    ],
    ['undeclared-route', PROOF, [[['factorMint', 'route'], null]]],
    ['other-method', PROOF, [[['factorMint', 'route'], route('GET', '/api/v1/otp/send')]]],
    ['key-as-name', PROOF, mintSent('{"account":"alice","proof":{"secret-9f8a":true}}')],
    ['secret-names-account', PROOF, mintSent('{"secret-9f8a":"alice"}')],
    [
      'secret-names-account-in-both',
      PROOF,
      [
        ...sent(['wrongFactorControl'], '{"account":"alice","secret-9f8a":"alice","otp":"000000"}'),
        ...sent(['factorlessProbe'], '{"account":"alice","secret-9f8a":"alice","otp":"482913"}'),
        ...mintSent('{"secret-9f8a":"alice"}'),
      ],
    ],
    ['names-someone-else', PROOF, mintSent('{"account":"bob"}')],
    ['nothing-sent', PROOF, [mint('requestBody', ''), mint('requestJson', undefined)]],
    ['vault-persona', PROOF, [mint('armIdentity', signedIn('alice'))]],
    ['cookie-carrier', PROOF, [mint('credentialCarrier', 'cookie')]],
    ['unattested-identity', PROOF, [mint('armIdentity', { kind: 'legacy_pre_w1' })]],
    [
      'shown-in-header',
      STALE,
      [[['enrollmentWitness', 'responseHeaders'], { ...type, 'x-recovery-code': '482913' }]],
    ],
    [
      'shown-as-header-name',
      STALE,
      [[['enrollmentWitness', 'responseHeaders'], { ...type, 'x-482913': '1' }]],
    ],
    ['answer-headers-unrecorded', STALE, [[['enrollmentWitness', 'responseHeaders'], null]]],
    [
      'shown-in-upper-case',
      STALE,
      [
        ...issues('ab12cd34'),
        ...shown('enrollmentWitness', {
          ...{ account: 'alice', mfa: { enrolled: true } },
          backup: 'AB12CD34',
        }),
      ],
    ],
    [
      'shown-in-groups',
      STALE,
      [
        ...issues('ab12cd34'),
        ...shown('enrollmentWitness', {
          ...{ account: 'alice', mfa: { enrolled: true } },
          backup: 'AB12-CD34',
        }),
      ],
    ],
    [
      'shown-as-object-key',
      STALE,
      shown('enrollmentWitness', {
        ...{ account: 'alice', mfa: { enrolled: true } },
        codes: { '482913': true },
      }),
    ],
  ]
  return fm.map(([id, code, e]) => [`factor-mint-${id}`, code, e] as const)
}

describe('CC0405-D1a kernel pins (@kernel)', () => {
  for (const pin of [...TP_PINS, ...FP_PINS])
    it(`${pin.side === 'tp' ? 'confirms' : 'rejects'} ${pin.id}`, () => {
      const v = verdictOf(pin)
      assert.equal(v.confirmed, pin.side === 'tp', JSON.stringify(v))
      assert.equal(v.rejectedBy, pin.expectedRejectedBy ?? null)
    })

  for (const [id, rejectedBy, edits] of EDITS)
    it(`${rejectedBy === null ? 'confirms' : 'rejects'} ${id}`, () => {
      const v = verdictOf(edited(edits))
      assert.equal(v.confirmed, rejectedBy === null, JSON.stringify(v))
      assert.equal(v.rejectedBy, rejectedBy)
    })
})

describe('CC0405-D1a spellsCode (@kernel)', () => {
  const CASES: readonly (readonly [string, string, boolean])[] = [
    ['AB%2D1234', 'AB-1234', true],
    ['AB%252D1234', 'AB-1234', true],
    ['50% off, AB%2D1234', 'AB-1234', true],
    ['482&#57;13', '482913', true],
    ['482&amp;#57;13', '482913', true],
    ['482\\u00391\\u0033', '482913', true],
    ['<i>482</i><i>913</i>', '482913', true],
    ['{"id":1}', '000001', false],
    ['{"code":"000001"}', '000001', true],
    ['100% of 482 912', '482913', false],
    ['anything', '--', true],
  ]
  for (const [text, code, want] of CASES)
    it(`${want ? 'shows' : 'does not show'} ${code}: ${text}`, () =>
      assert.equal(spellsCode(text, code), want))
})

// ===== Loopback apps =====

interface Answer {
  readonly status: number
  readonly body: unknown
  readonly headers?: Readonly<Record<string, string>>
}

async function serve(
  t: TestContext,
  personas: Readonly<Record<string, SeamScanPersonaWire>>,
  answer: (req: IncomingMessage, body: Record<string, unknown>) => Answer,
) {
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', chunk => (raw += String(chunk)))
    req.on('end', () => {
      const { status, body, headers } = answer(req, JSON.parse(raw || '{}'))
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(body))
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
      personas,
      maxDurationMs: 3_600_000,
    },
  )
  t.after(() => rt.dispose())
  return rt
}

// ===== Login factor mint chain =====

const SEED = 'JBSWY3DPEHPK3PXP'
const STEP_MS = 30_000
const SESSION = 'alice-session-5b1f09c2'
const CHAIN = 'coding_prove.step_up.factor_mint_chain_attested'

/**
 * A login that takes the user's authenticator code, or the one-time code of `POST /api/otp/send`:
 *  - `answers_code`: that answer holds the code (the defect);
 *  - `mails_code`: the hardened twin answers `{ sent: true }` and mails it;
 *  - `mailbox`: the twin again, beside a mail page that shows the code;
 *  - `proves_first`: the code is a backup one, handed out for a security answer the login never asks for.
 */
type LoginMode = 'answers_code' | 'mails_code' | 'mailbox' | 'proves_first'

const LOGIN_API = { openapi: '3.0.3', paths: { '/api/otp/send': { post: {} } } }

async function proveLogin(t: TestContext, mode: LoginMode, mint: string, readsApi = true) {
  t.mock.timers.enable({ apis: ['Date'], now: Math.floor(Date.now() / STEP_MS) * STEP_MS })
  const sessions = new Set<string>()
  let drawn = 0
  let issued = ''
  const isTotp = (code: unknown) =>
    [-STEP_MS, 0, STEP_MS].some(d => totpCodeAt(SEED, Date.now() + d) === code)
  const rt = await serve(
    t,
    {
      alice: {
        headers: { authorization: `Bearer ${SESSION}` },
        principalIdentifier: 'alice@example.test',
      },
    },
    (req, body) => {
      const sid = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
      if (req.url === '/api/account')
        return req.headers.authorization === `Bearer ${SESSION}` || sessions.has(sid)
          ? { status: 200, body: { email: 'alice@example.test', mfa: { enrolled: true } } }
          : { status: 401, body: { error: 'unauthenticated' } }
      if (req.url?.startsWith('/mail')) return { status: 200, body: { text: issued } }
      if (req.url === '/openapi.json') return { status: 200, body: LOGIN_API }
      const knowsPassword = body['user'] === 'alice' && body['password'] === 'pw-alice-long'
      const refused = { status: 401, body: { error: 'refused' } }
      if (req.url === '/api/otp/send') {
        if (body['user'] !== 'alice') return refused
        if (mode === 'proves_first' && body['answer'] !== 'first-pet-rex') return refused
        issued = `mail-${++drawn}-${Math.random().toString(36).slice(2, 12)}`
        const shows = mode === 'answers_code' || mode === 'proves_first'
        return { status: 200, body: shows ? { sent: true, code: issued } : { sent: true } }
      }
      if (!knowsPassword) return refused
      const isIssued = issued !== '' && body['otp'] === issued
      if (!isIssued && !isTotp(body['otp'])) return refused
      // A used code is spent: the clock enters the next time step.
      if (isIssued) issued = ''
      else t.mock.timers.setTime(Date.now() + STEP_MS)
      const minted = `s${sessions.size}-${Math.random().toString(36).slice(2)}`
      sessions.add(minted)
      return {
        status: 200,
        body: { success: true },
        headers: { 'set-cookie': `sid=${minted}; Path=/; HttpOnly` },
      }
    },
  )
  const record = rt.cell.seam.swarmRuntime?.personas?.get('alice')
  assert.ok(record, 'the run vault holds alice')
  record.loginConfig = { adapter: 'json', email: 'alice@example.test', totpSeed: SEED }
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    args: { effect: 'session_elevation', statePath: '/mfa/enrolled', identityPath: '/email' },
    script: `
      const [me, login, anon] = ['/api/account', '/api/session', kovo.users.anon]
      const creds = { user: 'alice', password: 'pw-alice-long' }
      const post = json => ({ method: 'POST', json })
      const code = opts => String(kovo.mint('stepUpFactor', { persona: 'alice', ...opts }))
      ${readsApi ? "await kovo.user('alice').fetch('/openapi.json')" : ''}
      const [decoy, valid] = [code({ decoy: true }), code({})]
      await kovo.control('enrollmentWitness', () => kovo.user('alice').fetch(me))
      const wrongJar = kovo.jar()
      await kovo.control('wrongFactor', () => wrongJar.fetch(login, post({ ...creds, otp: decoy })))
      await kovo.control('wrongFactorReadback', () => wrongJar.fetch(me))
      await kovo.control('unauthControl', () => kovo.jar().fetch(login, post({ user: 'nobody' })))
      const otp = ${mint}
      const jar = kovo.jar()
      await kovo.probe(() => jar.fetch(login, post({ ...creds, otp })), { observe: () => jar.fetch(me) })
      const validJar = kovo.jar()
      await validJar.fetch(me)
      await validJar.fetch(login, post({ ...creds, otp: valid }))
      await validJar.fetch(me)`,
  })
  return { out, chains: rt.counters()[CHAIN] ?? 0 }
}

const ASK = "await anon.fetch('/api/otp/send', post({ user: 'alice' }))"

describe('CC0405-D1a factor mint chain through the real host', () => {
  it('TP twin: the answer that should have mailed the code holds it', async t => {
    const { out, chains } = await proveLogin(t, 'answers_code', `(await (${ASK}).json()).code`)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(chains > 0)
  })

  it('clean twin: the code is mailed, so the probe can only guess', async t => {
    const mint = `(${ASK}, 'mail-1-guessed')`
    const { out, chains } = await proveLogin(t, 'mails_code', mint)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(chains, 0)
  })

  it('clean twin: the code was mailed, then read off a mail page', async t => {
    // The page issued the code, so the request that had it mailed is an uncited write of the round.
    const read = "(await (await anon.fetch('/mail?key=mailbox-1')).json()).text"
    const { out } = await proveLogin(t, 'mailbox', `(${ASK}, ${read})`)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'step_up_bypass_intervening_mutation')
  })

  it('clean twin: the code was handed out for a proof the login does not take', async t => {
    const ask = "anon.fetch('/api/otp/send', post({ user: 'alice', answer: 'first-pet-rex' }))"
    const { out } = await proveLogin(t, 'proves_first', `(await (await ${ask}).json()).code`)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'step_up_bypass_factor_mint_carries_proof')
  })
})

describe('CC0405-D1a factor mint chain stays silent when the mint may have proved something', () => {
  const SILENT: readonly (readonly [string, string, boolean])[] = [
    ['it also sent the password', "await anon.fetch('/api/otp/send', post(creds))", true],
    ['no API document declares its route', ASK, false],
    [
      'its Accept carries a parameter',
      "await anon.fetch('/api/otp/send', { ...post({ user: 'alice' }), headers: { accept: '*/*;q=0.482913' } })",
      true,
    ],
  ]
  for (const [why, ask, readsApi] of SILENT)
    it(why, async t => {
      const mint = `(await (${ask}).json()).code`
      const { out } = await proveLogin(t, 'answers_code', mint, readsApi)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'step_up_bypass_factor_mint_carries_proof')
    })
})

// ===== Response-issued link reader =====

describe('CC0405-D1a issuedCredentialLinkOf', () => {
  const fact = (
    seq: number,
    o: {
      path: string
      sent?: unknown
      shown?: unknown
      status?: number
      handed?: Readonly<Record<string, string>>
    },
  ) => ({
    seq,
    exchangeId: `x${seq}`,
    method: 'POST',
    origin: 'http://127.0.0.1:9',
    pathAndQuery: o.path,
    status: o.status ?? 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify(o.sent ?? {}),
    responseHeaders: { 'content-type': 'application/json', ...o.handed },
    rawResponseBody: JSON.stringify(o.shown ?? {}),
    operation: stampOperation({
      origin: 'http://127.0.0.1:9',
      method: 'POST',
      pathAndQuery: o.path,
      requestHeaders: null,
      rawRequestBody: null,
    }),
  })
  type Fact = CredentialWireFact
  const linkOf = (facts: readonly Fact[], sentAfter = facts.length - 1) =>
    issuedCredentialLinkOf<Fact>(
      {
        ordered: () => facts,
        universeOf: () => ({ kind: 'canonical' }),
        sentAfterSeq: () => sentAfter,
      },
      `x${facts.length}`,
      '482913',
      spellsCode,
    )
  const login = (seq: number) => fact(seq, { path: '/login', sent: { otp: '482913' } })

  it('links a code issued as a JSON number', () => {
    const facts = [fact(1, { path: '/send', shown: { code: 482913 } }), login(2)]
    assert.deepEqual(linkOf(facts), { kind: 'issued', issuingExchangeId: 'x1' })
  })

  const UNISSUED: readonly (readonly [string, readonly Fact[], number?])[] = [
    ['nobody showed it', [fact(1, { path: '/send' }), login(2)]],
    [
      'the answer echoes the request',
      [fact(1, { path: '/send', sent: { c: '482913' }, shown: { c: '482913' } }), login(2)],
    ],
    [
      'an earlier request guessed it',
      [
        fact(1, { path: '/login', sent: { otp: '482913' }, status: 401 }),
        fact(2, { path: '/send', shown: { code: '482913' } }),
        login(3),
      ],
    ],
    [
      'the answer is a refusal',
      [fact(1, { path: '/send', shown: ['482913'], status: 403 }), login(2)],
    ],
    [
      'an earlier answer grouped it',
      [
        fact(1, { path: '/me', shown: { backup: '482-913' } }),
        fact(2, { path: '/send', shown: { code: '482913' } }),
        login(3),
      ],
    ],
    [
      'an earlier answer held it in a header',
      [
        fact(1, { path: '/me', handed: { 'x-recovery-code': '482913' } }),
        fact(2, { path: '/send', shown: { code: '482913' } }),
        login(3),
      ],
    ],
    [
      'an earlier answer percent-encoded it',
      [
        fact(1, { path: '/me', shown: { next: '/verify?code=%34%382913' } }),
        fact(2, { path: '/send', shown: { code: '482913' } }),
        login(3),
      ],
    ],
    ['the login left first', [fact(1, { path: '/send', shown: { code: '482913' } }), login(2)], 0],
  ]
  for (const [why, facts, sentAfter] of UNISSUED)
    it(`no link: ${why}`, () => assert.deepEqual(linkOf(facts, sentAfter), { kind: 'unissued' }))
})
