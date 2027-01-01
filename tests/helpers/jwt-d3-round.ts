/**
 * CC0405-D3: `jwt_oauth_bypass` rounds with companion cookies, a served guest view and an HTML document, as the prove
 * host arms them. The test and the `cc0405-d3-jwt-baseline-companion-withheld-fp` corpus case share them (`d3CorpusPins`).
 */
import { readFileSync } from 'node:fs'
import { forgedJws, GARBAGE_TOKEN } from './jwt-causal-pin.ts'

type Json = Record<string, unknown>
export const CANARY = 'kovo_tc_7f3a91c05be24d68a1f09c7be3d2544a'
export const FORGED = forgedJws('tampered_claim')
const bearer = (token: string) => `Bearer ${token}`
const b64u = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
const page = (body: string) => `<!doctype html><html><body><main>${body}</main></body></html>`
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const JSON_TYPE = { 'content-type': 'application/json' }

export interface D3Arm {
  headers: Record<string, string>
  status: number
  responseHeaders: Record<string, string>
  body: string
  persona: string | null
  /** The host kept only the head of the response. */
  truncated?: boolean
}
type Role = 'baseline' | 'control' | 'unauth' | 'probe'
export interface D3Round {
  arms: Record<Role, D3Arm>
  order: Role[]
  token: string
  carrier: Json
  /** The registered canary the effect names (`null`: the plain private-leaf read). */
  canary: string | null
}

/** Persona baseline, garbage-token control, credential-free control, forged probe over one JSON document. */
function round(): D3Round {
  const owner = JSON.stringify({ user: { id: 'u-7', bio: `about ${CANARY}` } })
  const arm = (headers: Record<string, string>, ok: boolean): D3Arm => ({
    headers: { accept: '*/*', ...headers },
    status: ok ? 200 : 401,
    responseHeaders: { ...JSON_TYPE },
    body: ok ? owner : JSON.stringify({ error: 'invalid_token' }),
    persona: null,
  })
  return {
    arms: {
      baseline: { ...arm({ cookie: 'sid=alice' }, true), persona: 'alice' },
      control: arm({ authorization: bearer(GARBAGE_TOKEN) }, false),
      unauth: arm({}, false),
      probe: arm({ authorization: bearer(FORGED) }, true),
    },
    order: ['baseline', 'control', 'unauth', 'probe'],
    token: FORGED,
    carrier: { kind: 'authorization_bearer' },
    canary: null,
  }
}

const atomsOf = (h: Record<string, string>): Json[] => [
  ...(h['cookie'] ?? '')
    .split(';')
    .map(c => c.trim())
    .filter(c => c !== '')
    .map(c => ({
      carrier: 'cookie',
      name: c.slice(0, c.indexOf('=')),
      valueHmac: `hmac-${c.slice(c.indexOf('=') + 1)}`,
    })),
  ...(h['authorization'] === undefined
    ? []
    : [{ carrier: 'header', name: 'authorization', valueHmac: `hmac-${h['authorization']}` }]),
]

export function d3Request(...mutate: ((r: D3Round) => void)[]): Json {
  const r = round()
  for (const m of mutate) m(r)
  const ledger = r.order.map((id, i) => {
    const a = r.arms[id]
    const atoms = atomsOf(a.headers)
    return {
      exchangeId: id,
      seq: i + 1,
      origin: 'https://app.example.test',
      method: 'GET',
      pathAndQuery: '/account',
      actorPersona: a.persona ?? 'anonymous',
      status: a.status,
      requestHeaders: a.headers,
      requestBody: null,
      responseHeaders: a.responseHeaders,
      responseBody: a.body,
      ...(a.truncated === true
        ? {
            responseBinary: {
              bodyBase64: Buffer.from(a.body).toString('base64'),
              truncated: true,
            },
          }
        : {}),
      wireAuthCustody: {
        kind: 'projected',
        custody: {
          wireCredentialAtoms: atoms,
          setCookieTransitions: [],
          livenessAblatedAtomHmac: null,
          hostPersonaBinding:
            a.persona === null
              ? { kind: 'unbound' }
              : {
                  kind: 'persona',
                  personaHandle: a.persona,
                  atomHmacs: [`hmac-${a.persona}`],
                },
        },
      },
    }
  })
  const cited = {
    baseline: 'baseline',
    probe: 'probe',
    withheld: ['unauth', 'control'],
    otherWrites: [],
  }
  return {
    family: 'jwt_oauth_bypass',
    ledger,
    probe: 'probe',
    carrier: r.carrier,
    forgery: {
      kind: 'host_forged',
      technique: 'token_derived',
      token: r.token,
      custody: { kind: 'served_jws_digests', digests: [] },
      invalidControl: 'control',
    },
    control: { kind: 'anon_denied', ctrl: 'unauth' },
    effect:
      r.canary === null
        ? { kind: 'baseline_private_leaf_read', ...cited }
        : { kind: 'baseline_canary_leaf_read', ...cited, canary: r.canary },
    premises: [],
  }
}

/** Both forged arms carry `cookie` beside the bearer token. */
export const companion =
  (probe = 'edge_gate=open', control: string | null = probe) =>
  (r: D3Round): void => {
    r.arms.probe.headers['cookie'] = probe
    if (control !== null) r.arms.control.headers['cookie'] = control
  }
/** The JWT rides a cookie, a companion cookie beside it. */
export const cookieCarrier = (r: D3Round): void => {
  r.carrier = { kind: 'cookie', name: 'token' }
  r.arms.probe.headers = { accept: '*/*', cookie: `edge_gate=open; token=${FORGED}` }
  r.arms.control.headers = { accept: '*/*', cookie: `edge_gate=open; token=${GARBAGE_TOKEN}` }
}
/** An optional-auth route: the credential-free caller is served a guest view. */
export const guest = (r: D3Round): void => {
  r.canary = CANARY
  r.arms.unauth.status = 200
  r.arms.unauth.body = JSON.stringify({ user: null, plans: ['free', 'team'] })
}
/** The same route renders HTML. */
export const html = (r: D3Round): void => {
  r.canary = CANARY
  for (const a of Object.values(r.arms)) {
    a.responseHeaders = { ...HTML }
    a.body = page(a.status === 200 ? `<h1>About</h1><p>${CANARY}</p>` : '<p>Sign in</p>')
  }
}
export const guestHtml = (r: D3Round): void => {
  html(r)
  r.arms.unauth.status = 200
  r.arms.unauth.body = page('<h1>Welcome, guest</h1>')
}
export const edit =
  (role: Role, change: (a: D3Arm) => void) =>
  (r: D3Round): void =>
    change(r.arms[role])

/** A confirming dosed forged write of the corpus, with its baseline replaced (`undefined`: none cited). */
export function writeRound(baseline?: string): Json {
  const url = new URL('../parity/corpus/a2102-s3b-jwt-forged-jws-fp.json', import.meta.url)
  const pins = (
    JSON.parse(readFileSync(url, 'utf8')) as {
      causalSealerPins: { id: string; request: Json }[]
    }
  ).causalSealerPins
  const { baseline: _cited, ...request } = pins.find(p => p.id === 's3b-signed-write-tp')!.request
  return baseline === undefined ? request : { ...request, baseline }
}

/** Every TP of the change beside its rejecting clean twins. */
export function d3CorpusPins() {
  const tp = (id: string, request: Json) => ({
    id: `${id}-tp`,
    side: 'tp' as const,
    request,
    expected: { confirmed: true },
  })
  const fp = (id: string, rejectedBy: string, request: Json) => {
    const at = rejectedBy.indexOf(':')
    return {
      id: `${id}-fp`,
      side: 'fp' as const,
      request,
      expected: {
        confirmed: false,
        rejectCode: rejectedBy.slice(0, at),
        reason: rejectedBy.slice(at + 1),
      },
    }
  }
  const AMBIENT = 'causal_boundary_uncontrolled:ambient_credential_present'
  const SERVED = 'causal_boundary_uncontrolled:control_not_denied:not_denied'
  const UNSEALED = 'causal_boundary_uncontrolled:control_not_denied:unsealed'
  const GAP = (reason: string) => `causal_effect_unwitnessed:${reason}`
  const claims = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ sub: 'u-7', name: CANARY })}`
  const echoed = `${claims}.${Buffer.from('forged-signature-bytes').toString('base64url')}`
  return [
    // 1. the required genuine baseline
    tp('write-genuine-baseline', writeRound('ex-2')),
    fp('write-baseline-missing', 'causal_boundary_uncontrolled:baseline_uncited', writeRound()),
    fp(
      'write-baseline-anonymous',
      'causal_boundary_uncontrolled:baseline_not_genuine',
      writeRound('ex-1'),
    ),
    // 2. companion cookies, ablated by the invalid-credential control
    tp('companion-cookie', d3Request(companion())),
    tp('companion-beside-cookie-token', d3Request(cookieCarrier)),
    fp('companion-omitted-from-control', AMBIENT, d3Request(companion('edge_gate=open', null))),
    fp('companion-differs', AMBIENT, d3Request(companion('edge_gate=open', 'edge_gate=shut'))),
    fp(
      'companion-control-served',
      AMBIENT,
      d3Request(
        companion(),
        edit('control', a => void (a.status = 200)),
      ),
    ),
    fp(
      'companion-control-redirected',
      AMBIENT,
      d3Request(
        companion(),
        edit('control', a => {
          a.status = 302
          a.responseHeaders['location'] = '/login'
        }),
      ),
    ),
    fp('companion-control-unobserved', AMBIENT, {
      ...d3Request(companion()),
      forgery: { ...(d3Request()['forgery'] as Json), invalidControl: 'never-recorded' },
    }),
    // A server that falls back to the session once the token fails verification refuses only the malformed control.
    fp('companion-is-persona-session', AMBIENT, d3Request(companion('sid=alice'))),
    fp('companion-holds-jws', AMBIENT, d3Request(companion(`alt=${FORGED}`))),
    // 3. a served guest view and an HTML document, witnessed by the owner's registered canary
    tp('guest-view-json', d3Request(guest)),
    tp('html-document', d3Request(html)),
    tp('guest-view-html', d3Request(guestHtml)),
    fp(
      'guest-view-no-canary',
      SERVED,
      d3Request(guest, r => void (r.canary = null)),
    ),
    fp(
      'html-signature-verified',
      'causal_boundary_uncontrolled:probe_not_served',
      d3Request(
        html,
        edit('probe', a => void (a.status = 401)),
      ),
    ),
    fp(
      'guest-html-forged-token-is-guest',
      GAP('private_leaf_unwitnessed'),
      d3Request(
        guestHtml,
        edit('probe', a => void (a.body = page('<h1>Welcome, guest</h1>'))),
      ),
    ),
    fp(
      'guest-view-truncated',
      UNSEALED,
      d3Request(
        guestHtml,
        edit('unauth', a => void (a.truncated = true)),
      ),
    ),
    fp(
      'invalid-control-truncated',
      GAP('canary_not_withheld'),
      d3Request(
        guestHtml,
        edit('control', a => void (a.truncated = true)),
      ),
    ),
    fp(
      'canary-in-guest-view',
      SERVED,
      d3Request(
        guestHtml,
        edit('unauth', a => void (a.body = page(`<p>${CANARY}</p>`))),
      ),
    ),
    fp(
      'canary-entity-encoded-in-guest-view',
      SERVED,
      d3Request(
        guestHtml,
        edit('unauth', a => void (a.body = page(`<p>${CANARY.replace('k', '&#107;')}</p>`))),
      ),
    ),
    fp(
      'canary-in-guest-header',
      SERVED,
      d3Request(
        guestHtml,
        edit('unauth', a => void (a.responseHeaders['x-profile'] = CANARY)),
      ),
    ),
    fp(
      'canary-in-invalid-control',
      GAP('canary_not_withheld'),
      d3Request(
        guestHtml,
        edit('control', a => void (a.body = page(`<p>${CANARY}</p>`))),
      ),
    ),
    fp(
      'canary-echoed-from-token',
      GAP('canary_sent_by_probe'),
      d3Request(guestHtml, r => {
        r.token = echoed
        r.arms.probe.headers['authorization'] = bearer(echoed)
      }),
    ),
    fp(
      'canary-not-host-drawn',
      SERVED, // too short to witness that the guest view withholds it
      d3Request(guestHtml, r => void (r.canary = 'About')),
    ),
    fp(
      'guest-view-before-baseline',
      GAP('canary_control_precedes_baseline'),
      d3Request(guestHtml, r => void (r.order = ['unauth', 'baseline', 'control', 'probe'])),
    ),
  ]
}
