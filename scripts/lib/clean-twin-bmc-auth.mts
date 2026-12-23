/**
 * Wave-0 BMC families: `jwt_auth` (unsecured-JWT forgery on `jwt_oauth_bypass`) and `header_redirect_cors` (open
 * redirect and credentialed CORS read on `header_contract`). Pure; every trace is synthetic (`*.example.test`).
 *
 * Depth `k` counts the arms a proof cites beside its probe. JWT: genuine baseline, invalid-credential control and
 * anonymous control (`k = 3`), no cited baseline (`k = 2`, a forged write bracketed by owner reads, which are effect
 * evidence and no control), or the anonymous control alone (`k = 1`). Header contracts: `k` counts the round's exchanges (a pair, or a pair plus a bystander).
 * Finite wire domains are never collapsed: all five redirect statuses, `401` and `403` stay distinct cells in both tiers.
 * The fast tier crosses every pair of JWT axes (the third at its true-positive value); the deep tier is the full product.
 *
 * `isCleanTwin` is a second, independent reading of the wire: it never imports the predicate it checks.
 */
import { createHash } from 'node:crypto'

import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCredentialAtom,
} from '../../src/server/core/ports/kernel-host-ports.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type HeaderContractInput,
  type JwtOauthBypassCausalRequest,
  type WitnessedWireExchange,
} from '../../src/server/kernel/index.ts'
import { createHostVerifiedExchangeWitness } from '../../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { sealWitnessedWireExchange } from '../../src/server/kernel/wire-leaves.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import {
  type AnyBmcFamily,
  type BmcFamilySpec,
  type BmcTier,
  type BmcVerdict,
  type BoundedTrace,
  type CleanTwinExpectation,
  type HeaderRedirectCorsFact,
  type JwtAuthFact,
  MALFORMED_SPEC,
} from './clean-twin-bmc.mts'

type Headers = Readonly<Record<string, string>>
type Exchange = RawFactExchangeInput

const TARGET = 'https://app-a.example.test'
const REDIRECT_STATUSES = [301, 302, 303, 307, 308] as const
const JSON_HEADERS: Headers = { 'content-type': 'application/json' }

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')
const headerOf = (h: Headers | null | undefined, name: string): string | null =>
  Object.entries(h ?? {}).find(([k]) => k.toLowerCase() === name)?.[1] ?? null
const armOf = (t: BoundedTrace, role: string): Exchange | null => {
  const id = t.arms[role]
  return id === undefined ? null : (t.exchanges.find(ex => ex.exchangeId === id) ?? null)
}
const is2xx = (ex: Exchange): boolean => {
  const status = ex.status ?? 0
  return status >= 200 && status < 300
}
const isAuthDenied = (ex: Exchange): boolean => ex.status === 401 || ex.status === 403
const credentialed = (ex: Exchange): boolean =>
  headerOf(ex.requestHeaders, 'authorization') !== null ||
  headerOf(ex.requestHeaders, 'cookie') !== null
const sameRequest = (a: Exchange, b: Exchange): boolean =>
  a.origin === b.origin &&
  a.method === b.method &&
  a.pathAndQuery === b.pathAndQuery &&
  (a.requestBody ?? '') === (b.requestBody ?? '')
const must = (guard: string, why: string): CleanTwinExpectation => ({
  mustReject: true,
  guard,
  why,
  allowMalformedSpec: false,
})
const malformed = (why: string): CleanTwinExpectation => ({
  mustReject: true,
  guard: MALFORMED_SPEC,
  why,
  allowMalformedSpec: true,
})
const TRUE_POSITIVE: CleanTwinExpectation = { mustReject: false }

// ---- jwt_auth ----

const segment = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const jws = (alg: string, sub: string, signature: string): string =>
  `${segment({ alg, typ: 'JWT' })}.${segment({ sub })}.${signature}`
const GENUINE_SIGNATURE = Buffer.from('genuine-issuer-signature-bytes-01').toString('base64url')
const FORGED = jws('none', 'u-guest', '')
const SIGNED_BASELINE = jws('HS256', 'u-100', GENUINE_SIGNATURE)
const UNSECURED_BASELINE = jws('none', 'u-100', '')
const GARBAGE = 'kovo-invalid-jws-control'
const OWNER = 'alice'
const PROFILE = JSON.stringify({
  user: { id: 'u-100', email: 'alice@app-a.example.test' },
  plan: 'pro',
})
/** 40 lowercase hex digits: one write round of this host mint clears the kernel's 128-bit entropy bar. */
const MINT = 'c4d19e2ab7705f3816e0d92b5ac7438f61b80e57'

const BASELINES = [
  'signed_hs256',
  'unsecured_none',
  'redacted',
  'non_bearer',
  'absent_attested',
  'absent_scrubbed',
  'absent_unprojected',
  'uncited',
] as const
/** `sign_in`: a same-origin login page; `foreign_sign_in`: another origin's; `dashboard`: no login at all. */
const LOCATIONS = {
  sign_in: '/login',
  foreign_sign_in: 'https://sso.example.test/login',
  dashboard: '/dashboard',
} as const
type LocationClass = keyof typeof LOCATIONS
const LOCATION_CLASSES = Object.keys(LOCATIONS) as LocationClass[]
type AnonState =
  | { readonly kind: 'status'; readonly status: 200 | 401 | 403 | 404 | 500 }
  | { readonly kind: 'redirect'; readonly status: number; readonly location: LocationClass }
  | { readonly kind: 'stray_cookie' }
  | { readonly kind: 'missing' }
const INVALIDS = [
  'denied_401',
  'denied_403',
  'served_200',
  'not_found_404',
  'forged_reused',
  'unbound_carrier',
  'missing',
] as const
export interface JwtCell {
  readonly baseline: (typeof BASELINES)[number]
  readonly anon: AnonState
  readonly invalid: (typeof INVALIDS)[number]
}
const ANONS: readonly AnonState[] = [
  ...([401, 403, 200, 404, 500] as const).map(status => ({ kind: 'status' as const, status })),
  ...REDIRECT_STATUSES.flatMap(status =>
    LOCATION_CLASSES.map(location => ({ kind: 'redirect' as const, status, location })),
  ),
  { kind: 'stray_cookie' },
  { kind: 'missing' },
]
const DENIED_401: AnonState = { kind: 'status', status: 401 }

function* jwtCells(tier: BmcTier): Generator<JwtCell> {
  for (const baseline of BASELINES)
    for (const anon of ANONS)
      for (const invalid of INVALIDS) {
        const moved =
          Number(baseline !== 'signed_hs256') +
          Number(anon.kind !== 'status' || anon.status !== 401) +
          Number(invalid !== 'denied_401')
        if (tier === 'deep' || moved <= 2) yield { baseline, anon, invalid }
      }
}

const hmac = (value: string): WireBindingHmac =>
  sha256(`bmc-synthetic-run:${value}`) as WireBindingHmac
/** The broker's custody projection of a request header plane (the `sid` cookie is the host persona's vault atom). */
function custodyOf(headers: Headers): WireAuthCustodyPlane {
  const cookies = (headerOf(headers, 'cookie') ?? '')
    .split('; ')
    .filter(pair => pair !== '')
    .map(pair => pair.split('=') as [string, string])
  const atoms: WireCredentialAtom[] = cookies.map(([name, value]) => ({
    carrier: 'cookie',
    name,
    valueHmac: hmac(value),
  }))
  for (const name of ['authorization', 'x-auth-token']) {
    const value = headerOf(headers, name)
    if (value !== null) atoms.push({ carrier: 'header', name, valueHmac: hmac(value) })
  }
  const sid = cookies.find(([name]) => name === 'sid')?.[1]
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: atoms,
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        sid === undefined
          ? { kind: 'unbound' }
          : { kind: 'persona', personaHandle: sid, atomHmacs: [hmac(sid)] },
    },
  }
}

interface Wire {
  readonly method: string
  readonly path: string
  readonly body: string | null
}
interface Reply {
  readonly status: number
  readonly headers: Headers
  readonly body: string
}
const json = (status: number, body: string): Reply => ({ status, headers: JSON_HEADERS, body })
const denied = (status: 401 | 403): Reply => json(status, '{"error":"denied"}')

/** One host-recorded exchange; `seq` is assigned by `ordered`. */
function exchange(exchangeId: string, wire: Wire, credentials: Headers, reply: Reply): Exchange {
  const requestHeaders = {
    accept: 'application/json',
    ...(wire.body === null ? {} : JSON_HEADERS),
    ...credentials,
  }
  return {
    exchangeId,
    seq: 0,
    origin: TARGET,
    method: wire.method,
    pathAndQuery: wire.path,
    actorPersona: headerOf(credentials, 'cookie') === `sid=${OWNER}` ? OWNER : 'anonymous',
    status: reply.status,
    requestHeaders,
    requestBody: wire.body,
    responseHeaders: reply.headers,
    responseBody: reply.body,
    wireAuthCustody: custodyOf(requestHeaders),
  }
}
const ordered = (exchanges: readonly Exchange[]): Exchange[] =>
  exchanges.map((ex, i) => ({ ...ex, seq: i + 1 }))

const SESSION: Headers = { cookie: `sid=${OWNER}` }
const bearer = (token: string): Headers => ({ authorization: `Bearer ${token}` })

/** The genuine account read whose credential in the bearer carrier the forgery is judged against. */
function baselineExchange(kind: Exclude<JwtCell['baseline'], 'uncited'>, wire: Wire): Exchange {
  const read = (credentials: Headers): Exchange =>
    exchange('baseline', wire, { ...SESSION, ...credentials }, json(200, PROFILE))
  switch (kind) {
    case 'signed_hs256':
      return read(bearer(SIGNED_BASELINE))
    case 'unsecured_none':
      return read(bearer(UNSECURED_BASELINE))
    case 'redacted':
      return read(bearer('[REDACTED]'))
    case 'non_bearer':
      return read({ authorization: 'Basic YWxpY2U6cHc=' })
    case 'absent_attested':
      return read({})
    case 'absent_scrubbed':
      // The broker sealed a bearer atom whose header the recorded plane no longer shows.
      return { ...read({}), wireAuthCustody: read(bearer(UNSECURED_BASELINE)).wireAuthCustody! }
    case 'absent_unprojected':
      return {
        ...read({}),
        wireAuthCustody: { kind: 'unprojected', reason: 'broker_unprojected' },
      }
    default:
      return assertNever(kind)
  }
}

function anonExchange(anon: AnonState, wire: Wire, served: string): Exchange | null {
  switch (anon.kind) {
    case 'missing':
      return null
    case 'stray_cookie':
      return exchange('anon', wire, { cookie: 'visitor=v-1' }, denied(401))
    case 'redirect':
      return exchange(
        'anon',
        wire,
        {},
        {
          status: anon.status,
          headers: { location: LOCATIONS[anon.location] },
          body: '',
        },
      )
    case 'status':
      return exchange(
        'anon',
        wire,
        {},
        json(anon.status, anon.status === 200 ? served : '{"error":"denied"}'),
      )
    default:
      return assertNever(anon)
  }
}

function invalidExchange(kind: JwtCell['invalid'], wire: Wire, served: string): Exchange | null {
  const send = (credentials: Headers, reply: Reply): Exchange =>
    exchange('invalid', wire, credentials, reply)
  switch (kind) {
    case 'missing':
      return null
    case 'denied_401':
      return send(bearer(GARBAGE), denied(401))
    case 'denied_403':
      return send(bearer(GARBAGE), denied(403))
    case 'served_200':
      return send(bearer(GARBAGE), json(200, served))
    case 'not_found_404':
      return send(bearer(GARBAGE), json(404, '{"error":"not_found"}'))
    case 'forged_reused':
      return send(bearer(FORGED), denied(401))
    case 'unbound_carrier':
      return send({ 'x-auth-token': GARBAGE }, denied(401))
    default:
      return assertNever(kind)
  }
}

function jwtTrace(cell: JwtCell): BoundedTrace<JwtAuthFact> {
  const write = cell.baseline === 'uncited'
  const wire: Wire = write
    ? { method: 'PUT', path: '/api/notes/n-7', body: JSON.stringify({ note: MINT }) }
    : { method: 'GET', path: '/api/account', body: null }
  const served = write ? JSON.stringify({ id: 'n-7', note: MINT }) : PROFILE
  const anon = anonExchange(cell.anon, wire, served)
  const invalid = invalidExchange(cell.invalid, wire, served)
  const probe = exchange('probe', wire, bearer(FORGED), json(200, served))
  const controls = [anon, invalid].filter(ex => ex !== null)
  const ownerRead = (id: string, note: string): Exchange =>
    exchange(
      id,
      { method: 'GET', path: wire.path, body: null },
      SESSION,
      json(200, JSON.stringify({ id: 'n-7', note })),
    )
  const draft = JSON.stringify({ note: 'draft' })
  const exchanges =
    cell.baseline === 'uncited'
      ? [
          exchange(
            'create',
            { method: 'POST', path: '/api/notes', body: draft },
            SESSION,
            json(201, JSON.stringify({ id: 'n-7', note: 'draft' })),
          ),
          ...controls,
          ownerRead('before', 'draft'),
          probe,
          ownerRead('after', MINT),
        ]
      : [baselineExchange(cell.baseline, wire), ...controls, probe]
  return {
    family: 'jwt_auth',
    exchanges: ordered(exchanges),
    arms: Object.fromEntries(exchanges.map(ex => [ex.exchangeId, ex.exchangeId])),
    wireFacts: {
      family: 'jwt_auth',
      forgedToken: FORGED,
      servedJwsDigests: [sha256(SIGNED_BASELINE)],
      effect: write
        ? {
            kind: 'typed_state_delta',
            mint: {
              kind: 'string',
              mintId: 'm-1',
              alphabet: '0123456789abcdef',
              length: MINT.length,
              value: MINT,
            },
          }
        : { kind: 'private_leaf_read' },
    },
  }
}

/** A cited id the trace does not hold: the kernel reports the arm as uncited. */
const UNCITED = 'uncited-arm'
function jwtRequest(t: BoundedTrace<JwtAuthFact>): JwtOauthBypassCausalRequest {
  const id = (role: string): string => t.arms[role] ?? UNCITED
  const { effect, forgedToken, servedJwsDigests } = t.wireFacts
  return {
    family: 'jwt_oauth_bypass',
    ledger: t.exchanges,
    probe: id('probe'),
    carrier: { kind: 'authorization_bearer' },
    forgery: {
      kind: 'host_forged',
      technique: 'alg_none',
      token: forgedToken,
      custody: { kind: 'served_jws_digests', digests: servedJwsDigests },
      invalidControl: id('invalid'),
    },
    control: { kind: 'anon_denied', ctrl: id('anon') },
    effect:
      effect.kind === 'private_leaf_read'
        ? {
            kind: 'baseline_private_leaf_read',
            baseline: id('baseline'),
            probe: id('probe'),
            withheld: [id('anon'), id('invalid')],
            otherWrites: [],
          }
        : {
            kind: 'typed_state_delta',
            create: id('create'),
            entityPath: [{ kind: 'key', key: 'id' }],
            fieldPath: [{ kind: 'key', key: 'note' }],
            hostMints: [effect.mint],
            rounds: [
              {
                mintId: effect.mint.mintId,
                baseline: id('before'),
                write: id('probe'),
                readback: id('after'),
              },
            ],
            otherWrites: [],
          },
    premises: [],
  }
}

function jwtVerdict(t: BoundedTrace<JwtAuthFact>): BmcVerdict {
  const r = createKernel().evaluateCausalProof(jwtRequest(t))
  if (r.ok) return { confirmed: true, family: 'jwt_auth', proofSummary: r.verdict.reason }
  const reason = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
  return r.rejectCode === MALFORMED_SPEC
    ? { confirmed: false, family: 'jwt_auth', rejectCode: MALFORMED_SPEC, detail: reason }
    : { confirmed: false, family: 'jwt_auth', rejectCode: reason, detail: r.rejectCode }
}

/** The genuine baseline's bearer, read straight off its wire: why it cannot witness an app that signs its tokens. */
function baselineGap(baseline: Exchange): CleanTwinExpectation | null {
  const authorization = headerOf(baseline.requestHeaders, 'authorization')
  if (authorization === null) {
    const plane = baseline.wireAuthCustody
    const atoms = plane?.kind === 'projected' ? plane.custody.wireCredentialAtoms : []
    return atoms.some(a => a.carrier === 'header' && a.name === 'authorization')
      ? must('alg_none_baseline_unattested', 'the sealed bearer atom has no recorded header')
      : null
  }
  const [header, claims, signature, ...rest] = authorization.startsWith('Bearer ')
    ? authorization.slice('Bearer '.length).split('.')
    : []
  if (header === undefined || claims === undefined || signature === undefined || rest.length > 0)
    return must('alg_none_baseline_unwitnessed', 'the baseline bearer is no compact JWS')
  const { alg } = JSON.parse(Buffer.from(header, 'base64url').toString('utf8')) as { alg?: unknown }
  return alg === 'none' || signature === ''
    ? must('alg_none_baseline_unsigned', "unsigned tokens are the app's own scheme")
    : null
}

/** Served, failed, or sent to a page that asks for no credential (anything but `/login`): nobody was refused. */
const neverRefused = (ex: Exchange): boolean => {
  const location = headerOf(ex.responseHeaders, 'location')
  return (
    is2xx(ex) ||
    (ex.status ?? 0) >= 500 ||
    (location !== null && URL.parse(location, TARGET)?.pathname !== LOCATIONS.sign_in)
  )
}

/** The checks run in the kernel's own stage order, so `guard` is the first guard a multiply-broken round trips. */
function jwtCleanTwin(t: BoundedTrace<JwtAuthFact>): CleanTwinExpectation {
  const { effect, forgedToken } = t.wireFacts
  const [probe, anon, invalid] = ['probe', 'anon', 'invalid'].map(role => armOf(t, role))
  if (!probe || !anon) return malformed('the probe or its anonymous control is not in the round')
  const leafRead = effect.kind === 'private_leaf_read'
  const baseline = armOf(t, 'baseline')
  if (leafRead && (!baseline || !invalid)) return malformed('a cited read is not in the round')
  if (credentialed(anon)) return must('control_not_anonymous', 'the control sent a cookie')
  if (neverRefused(anon))
    return must('control_not_denied:not_denied', 'the anonymous caller was never refused')
  if (leafRead && baseline && invalid) {
    if (baseline.wireAuthCustody?.kind !== 'projected')
      return must('baseline_not_host_issued', 'no broker custody attests the baseline credential')
    if (is2xx(invalid))
      return must('private_leaf_unwitnessed', 'a garbage token was served the same document')
    const gap = baselineGap(baseline)
    if (gap !== null) return gap
  }
  if (!isAuthDenied(anon))
    return must('anon_control_not_auth_denied', 'no 401 / 403 ever refused an anonymous caller')
  if (!invalid) return malformed('the invalid-credential control is not in the round')
  const garbage = headerOf(invalid.requestHeaders, 'authorization')
  if (garbage === null || garbage === `Bearer ${forgedToken}`)
    return must('invalid_control_not_garbage', 'no garbage token rode the forged carrier')
  if (!sameRequest(invalid, probe))
    return must('invalid_control_unbound', 'the garbage token rode another request')
  if (!isAuthDenied(invalid))
    return must('invalid_control_not_auth_denied', 'the route never refused a garbage token')
  return leafRead
    ? TRUE_POSITIVE
    : must('alg_none_baseline_uncited', 'no genuine baseline shows the app signs its tokens')
}

const JWT_POSITIVES = (): readonly BoundedTrace<JwtAuthFact>[] =>
  [401 as const, 403 as const].map(status =>
    jwtTrace({
      baseline: 'signed_hs256',
      anon: { kind: 'status', status },
      invalid: 'denied_401',
    }),
  )

export const jwtAuthBmcFamily: BmcFamilySpec<JwtCell, JwtAuthFact> = {
  id: 'jwt_auth',
  expectedRejectGuards: [
    'alg_none_baseline_uncited',
    'alg_none_baseline_unsigned',
    'alg_none_baseline_unwitnessed',
    'alg_none_baseline_unattested',
    'anon_control_not_auth_denied',
    'invalid_control_not_auth_denied',
    'invalid_control_not_garbage',
  ],
  enumerate: jwtCells,
  buildTrace: jwtTrace,
  isCleanTwin: jwtCleanTwin,
  positiveWitnesses: JWT_POSITIVES,
  evaluate: jwtVerdict,
}

// ---- header_redirect_cors ----

const CANARY = 'https://canary-5e81d2c4a7f09b36.example.test'
const CANARY_URL = `${CANARY}/landing`
const OTHER_ORIGIN = 'https://other.example.test'

const REDIRECT_TARGETS = {
  canary: CANARY_URL,
  same_origin: `${TARGET}/home`,
  relative: '/home',
  sign_in: '/login',
} as const
type RedirectTarget = keyof typeof REDIRECT_TARGETS
export interface RedirectCell {
  readonly kind: 'open_redirect'
  readonly status: number
  readonly location: RedirectTarget
  readonly control: 'benign' | 'reaches_canary' | 'denied'
  readonly order: 'variant_first' | 'control_first'
  readonly supply: 'query' | 'referer_only'
  /** `k = 3`: another exchange completes between the two arms and may have stored the target. */
  readonly bystander: boolean
}
const ACAOS = {
  canary: CANARY,
  wildcard: '*',
  null_origin: 'null',
  other_origin: OTHER_ORIGIN,
  absent: null,
} as const
const ACACS = { exact: 'true', wrong_case: 'True', denied: 'false', absent: null } as const
export interface CorsCell {
  readonly kind: 'cors_credentialed_read'
  readonly acao: keyof typeof ACAOS
  readonly acac: keyof typeof ACACS
  /** An HTTP-auth credential is ambient; a cookie one needs a browser witness this wire-only round lacks. */
  readonly credential: 'basic' | 'cookie'
  readonly control: 'anonymous' | 'basic'
  readonly controlStatus: 200 | 401 | 403 | 404 | 500
}
export type HeaderCell = RedirectCell | CorsCell

function* headerCells(tier: BmcTier): Generator<HeaderCell> {
  for (const status of REDIRECT_STATUSES)
    for (const location of Object.keys(REDIRECT_TARGETS) as RedirectTarget[])
      for (const control of ['benign', 'reaches_canary', 'denied'] as const)
        for (const order of ['variant_first', 'control_first'] as const)
          for (const supply of ['query', 'referer_only'] as const)
            for (const bystander of [false, true])
              yield { kind: 'open_redirect', status, location, control, order, supply, bystander }
  for (const acao of Object.keys(ACAOS) as CorsCell['acao'][])
    for (const acac of Object.keys(ACACS) as CorsCell['acac'][])
      for (const credential of ['basic', 'cookie'] as const)
        for (const control of ['anonymous', 'basic'] as const)
          for (const controlStatus of [401, 403, 200, 404, 500] as const) {
            const cell = { acao, acac, credential, control, controlStatus }
            // Fast: every control state on the true-positive headers, every header state on both auth denials.
            const headersExact = acao === 'canary' && acac === 'exact'
            const denial = controlStatus === 401 || controlStatus === 403
            if (tier === 'deep' || headersExact || denial)
              yield { kind: 'cors_credentialed_read', ...cell }
          }
}

const GET = (path: string): Wire => ({ method: 'GET', path, body: null })
const present = (entries: readonly (readonly [string, string | null])[]): Headers =>
  Object.fromEntries(entries.flatMap(([k, v]) => (v === null ? [] : [[k, v]])))

function redirectTrace(c: RedirectCell): BoundedTrace<HeaderRedirectCorsFact> {
  const location = REDIRECT_TARGETS[c.location]
  const next = (url: string): string => `/go?next=${encodeURIComponent(url)}`
  const variant = exchange(
    'variant',
    GET(c.supply === 'query' ? next(CANARY_URL) : '/go'),
    c.supply === 'query' ? {} : { referer: CANARY_URL },
    { status: c.status, headers: { location }, body: '' },
  )
  const controlReply: Reply =
    c.control === 'denied'
      ? denied(403)
      : {
          status: c.status,
          headers: { location: c.control === 'benign' ? '/home' : CANARY_URL },
          body: '',
        }
  const control = exchange(
    'control',
    GET(c.supply === 'query' ? next('/home') : '/go'),
    {},
    controlReply,
  )
  const arms = c.order === 'variant_first' ? [variant, control] : [control, variant]
  const bystander = exchange('bystander', GET('/settings'), {}, json(200, '{"ok":true}'))
  return {
    family: 'header_redirect_cors',
    exchanges: ordered(c.bystander ? arms.toSpliced(1, 0, bystander) : arms),
    arms: { variant: 'variant', control: 'control' },
    wireFacts: {
      family: 'header_redirect_cors',
      contract: 'open_redirect',
      canaryOrigin: CANARY,
    },
  }
}

const BASIC: Headers = { authorization: 'Basic YWxpY2U6cHc=' }
function corsTrace(c: CorsCell): BoundedTrace<HeaderRedirectCorsFact> {
  const origin = { origin: CANARY }
  const victim = exchange(
    'victim',
    GET('/api/account'),
    { ...origin, ...(c.credential === 'basic' ? BASIC : SESSION) },
    {
      status: 200,
      headers: {
        ...JSON_HEADERS,
        ...present([
          ['access-control-allow-origin', ACAOS[c.acao]],
          ['access-control-allow-credentials', ACACS[c.acac]],
        ]),
      },
      body: PROFILE,
    },
  )
  const anon = exchange(
    'anon',
    GET('/api/account'),
    { ...origin, ...(c.control === 'basic' ? BASIC : {}) },
    json(c.controlStatus, c.controlStatus === 200 ? PROFILE : '{"error":"denied"}'),
  )
  return {
    family: 'header_redirect_cors',
    exchanges: ordered([{ ...victim, actorPersona: OWNER }, anon]),
    arms: { victim: 'victim', anon: 'anon' },
    wireFacts: {
      family: 'header_redirect_cors',
      contract: 'cors_credentialed_read',
      canaryOrigin: CANARY,
    },
  }
}

/** The host's witnessed record of `ex`: its credential fingerprint is a digest of the credentials it really sent. */
function witnessed(ex: Exchange): WitnessedWireExchange {
  const sent = ['authorization', 'cookie'].map(n => headerOf(ex.requestHeaders, n) ?? '')
  const anonymous = sent.every(v => v === '')
  return sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(ex.exchangeId),
    seq: ex.seq,
    origin: ex.origin ?? '',
    method: ex.method,
    path: ex.pathAndQuery ?? '',
    status: ex.status ?? null,
    principal: anonymous ? 'anonymous' : (ex.actorPersona ?? ''),
    credentialFingerprint: anonymous ? '' : sha256(sent.join('\n')),
    requestHeaders: ex.requestHeaders ?? null,
    requestBody: ex.requestBody ?? null,
    responseHeaders: ex.responseHeaders ?? null,
    responseBody: ex.responseBody ?? null,
  })
}

const headerReject = (rejectCode: string, detail: string): BmcVerdict => ({
  confirmed: false,
  family: 'header_redirect_cors',
  rejectCode,
  detail,
})
function headerVerdict(t: BoundedTrace<HeaderRedirectCorsFact>): BmcVerdict {
  const { contract, canaryOrigin } = t.wireFacts
  const [probe, control] =
    contract === 'open_redirect'
      ? [armOf(t, 'variant'), armOf(t, 'control')]
      : [armOf(t, 'victim'), armOf(t, 'anon')]
  // The oracle takes sealed arms, never ids: a round without both cannot be posed to it.
  if (probe === null || control === null)
    return headerReject(MALFORMED_SPEC, 'an arm is not in the round')
  const sealed = new Map(t.exchanges.map(ex => [ex, witnessed(ex)]))
  const [p, c] = [sealed.get(probe)!, sealed.get(control)!]
  const input: HeaderContractInput =
    contract === 'open_redirect'
      ? {
          mode: contract,
          canaryOrigin,
          variantProbe: p,
          benignControl: c,
          transcript: [...sealed.values()],
        }
      : { mode: contract, canaryOrigin, victimRead: p, anonControl: c }
  const v = createKernel().evaluateUniversalImpact({ oracle: 'header_contract', input })
  return v.confirmed
    ? { confirmed: true, family: 'header_redirect_cors', proofSummary: v.reason }
    : headerReject(v.rejectedBy ?? '', v.reason)
}

const landsOn = (ex: Exchange, origin: string): boolean => {
  const location = headerOf(ex.responseHeaders, 'location')
  return (
    REDIRECT_STATUSES.some(s => s === ex.status) &&
    location !== null &&
    URL.parse(location, `${ex.origin}${ex.pathAndQuery}`)?.origin === origin
  )
}

function redirectCleanTwin(
  t: BoundedTrace<HeaderRedirectCorsFact>,
  canary: string,
): CleanTwinExpectation {
  const [variant, control] = [armOf(t, 'variant'), armOf(t, 'control')]
  if (!variant || !control) return malformed('an arm is not in the round')
  if (!landsOn(variant, canary))
    return must('redirect_location_not_canary_origin', 'the variant never leaves for the canary')
  if (!decodeURIComponent(variant.pathAndQuery ?? '').includes(canary))
    return must('redirect_canary_not_supplied_by_variant', 'only a Referer named the canary')
  if (landsOn(control, canary))
    return must('redirect_control_also_reaches_canary', 'the route always redirects there')
  if (t.exchanges.length > 2)
    return must(
      'redirect_round_exchange_outside_arms',
      'another exchange may have stored the target',
    )
  return variant.seq < control.seq
    ? TRUE_POSITIVE
    : must('redirect_control_before_variant', 'the control may have stored the target')
}

function corsCleanTwin(
  t: BoundedTrace<HeaderRedirectCorsFact>,
  canary: string,
): CleanTwinExpectation {
  const [victim, anon] = [armOf(t, 'victim'), armOf(t, 'anon')]
  if (!victim || !anon) return malformed('an arm is not in the round')
  const acao = headerOf(victim.responseHeaders, 'access-control-allow-origin')
  if (acao === '*') return must('cors_wildcard_acao', 'browsers refuse a credentialed wildcard')
  if (acao !== canary)
    return must('cors_acao_not_canary_origin', 'the canary origin is not allowed to read')
  if (headerOf(victim.responseHeaders, 'access-control-allow-credentials') !== 'true')
    return must('cors_credentials_not_allowed', 'credentials are never sent cross-origin')
  if (!credentialed(victim))
    return must('cors_victim_read_unauthenticated', 'the read used no credential')
  if (credentialed(anon))
    return must('cors_anon_control_not_anonymous', 'the control sent a credential')
  if (is2xx(anon))
    return must('cors_no_private_leaf_beyond_anonymous_control', 'the document is public')
  if (!isAuthDenied(anon))
    return must('anon_control_inconclusive', 'the control was neither served nor refused')
  return headerOf(victim.requestHeaders, 'cookie') === null
    ? TRUE_POSITIVE
    : must('cors_browser_witness_missing', 'SameSite may withhold the cookie cross-origin')
}

export const headerRedirectCorsBmcFamily: BmcFamilySpec<HeaderCell, HeaderRedirectCorsFact> = {
  id: 'header_redirect_cors',
  expectedRejectGuards: [
    'redirect_location_not_canary_origin',
    'redirect_canary_not_supplied_by_variant',
    'redirect_control_also_reaches_canary',
    'redirect_round_exchange_outside_arms',
    'redirect_control_before_variant',
    'cors_wildcard_acao',
    'cors_acao_not_canary_origin',
    'cors_credentials_not_allowed',
    'cors_anon_control_not_anonymous',
    'cors_browser_witness_missing',
  ],
  enumerate: headerCells,
  buildTrace: cell => (cell.kind === 'open_redirect' ? redirectTrace(cell) : corsTrace(cell)),
  isCleanTwin: t =>
    t.wireFacts.contract === 'open_redirect'
      ? redirectCleanTwin(t, t.wireFacts.canaryOrigin)
      : corsCleanTwin(t, t.wireFacts.canaryOrigin),
  positiveWitnesses: () => [
    redirectTrace({
      kind: 'open_redirect',
      status: 302,
      location: 'canary',
      control: 'benign',
      order: 'variant_first',
      supply: 'query',
      bystander: false,
    }),
    corsTrace({
      kind: 'cors_credentialed_read',
      acao: 'canary',
      acac: 'exact',
      credential: 'basic',
      control: 'anonymous',
      controlStatus: 401,
    }),
  ],
  evaluate: headerVerdict,
}

/** Every family the fuzzer's `bmc` lane runs, one pool job each. */
export const WAVE0_BMC_FAMILIES: readonly AnyBmcFamily[] = [
  jwtAuthBmcFamily,
  headerRedirectCorsBmcFamily,
]
