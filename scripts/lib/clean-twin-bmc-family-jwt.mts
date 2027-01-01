/**
 * BMC family `jwt_auth`: unsecured-JWT forgery on `jwt_oauth_bypass`. Pure; every trace is synthetic (`*.example.test`).
 *
 * Depth `k` counts the arms a proof cites beside its probe: genuine baseline, invalid-credential control and anonymous
 * control (`k = 3`), no cited baseline (`k = 2`, a forged write bracketed by owner reads, which are effect evidence and
 * no control), or the anonymous control alone (`k = 1`). Finite wire domains are never collapsed: all five redirect
 * statuses, `401` and `403` stay distinct cells in both tiers. The fast tier crosses every pair of axes (the third at
 * its true-positive value); the deep tier is the full product.
 *
 * `isCleanTwin` is a second, independent reading of the wire: it never imports the predicate it checks.
 */
import { createKernel, type JwtOauthBypassCausalRequest } from '../../src/server/kernel/index.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import {
  type AnyBmcFamily,
  type BmcFamilySpec,
  type BmcTier,
  type BmcVerdict,
  type BoundedTrace,
  type CleanTwinExpectation,
  type JwtAuthWireFacts,
  MALFORMED_SPEC,
} from './clean-twin-bmc.mts'
import {
  armOf,
  credentialed,
  denied,
  type Exchange,
  exchange,
  headerOf,
  type Headers,
  is2xx,
  isAuthDenied,
  json,
  malformed,
  must,
  ordered,
  PROFILE,
  REDIRECT_STATUSES,
  type Reply,
  SESSION,
  sha256,
  TARGET,
  TRUE_POSITIVE,
  type Wire,
} from './clean-twin-bmc-wire.mts'

const sameRequest = (a: Exchange, b: Exchange): boolean =>
  a.origin === b.origin &&
  a.method === b.method &&
  a.pathAndQuery === b.pathAndQuery &&
  (a.requestBody ?? '') === (b.requestBody ?? '')

const segment = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
const jws = (alg: string, sub: string, signature: string): string =>
  `${segment({ alg, typ: 'JWT' })}.${segment({ sub })}.${signature}`
const GENUINE_SIGNATURE = Buffer.from('genuine-issuer-signature-bytes-01').toString('base64url')
const FORGED = jws('none', 'u-guest', '')
const SIGNED_BASELINE = jws('HS256', 'u-100', GENUINE_SIGNATURE)
const UNSECURED_BASELINE = jws('none', 'u-100', '')
const GARBAGE = 'kovo-invalid-jws-control'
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

function jwtTrace(cell: JwtCell): BoundedTrace<JwtAuthWireFacts> {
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
function jwtRequest(t: BoundedTrace<JwtAuthWireFacts>): JwtOauthBypassCausalRequest {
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
    premises: [],
    ...(effect.kind === 'private_leaf_read'
      ? {
          effect: {
            kind: 'baseline_private_leaf_read',
            baseline: id('baseline'),
            probe: id('probe'),
            withheld: [id('anon'), id('invalid')],
            otherWrites: [],
          },
        }
      : {
          baseline: id('before'),
          effect: {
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
        }),
  }
}

function jwtVerdict(t: BoundedTrace<JwtAuthWireFacts>): BmcVerdict {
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
function jwtCleanTwin(t: BoundedTrace<JwtAuthWireFacts>): CleanTwinExpectation {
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

const JWT_POSITIVES = (): readonly BoundedTrace<JwtAuthWireFacts>[] =>
  [401 as const, 403 as const].map(status =>
    jwtTrace({
      baseline: 'signed_hs256',
      anon: { kind: 'status', status },
      invalid: 'denied_401',
    }),
  )

export const jwtAuthBmcFamily: BmcFamilySpec<JwtCell, JwtAuthWireFacts> = {
  id: 'jwt_auth',
  expectedRejectGuards: [
    'control_not_anonymous',
    'control_not_denied:not_denied',
    'baseline_not_host_issued',
    'private_leaf_unwitnessed',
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

/** The registry's discovery export (`clean-twin-bmc-registry.mts`). */
export const BMC_FAMILIES: readonly AnyBmcFamily[] = [jwtAuthBmcFamily]
