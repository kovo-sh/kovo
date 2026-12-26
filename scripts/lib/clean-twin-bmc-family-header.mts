/**
 * BMC family `header_redirect_cors`: open redirect and credentialed CORS read on `header_contract`. Pure; every trace is
 * synthetic (`*.example.test`).
 *
 * Depth `k` counts the round's exchanges (a pair, or a pair plus a bystander). Finite wire domains are never collapsed:
 * all five redirect statuses, `401` and `403` stay distinct cells in both tiers.
 *
 * `isCleanTwin` is a second, independent reading of the wire: it never imports the predicate it checks.
 */
import {
  createKernel,
  type HeaderContractInput,
  type WitnessedWireExchange,
} from '../../src/server/kernel/index.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../../src/server/kernel/support/host-exchange-witness.ts'
import { sealWitnessedWireExchange } from '../../src/server/kernel/wire-leaves.ts'
import {
  type AnyBmcFamily,
  type BmcFamilySpec,
  type BmcTier,
  type BmcVerdict,
  type BoundedTrace,
  type CleanTwinExpectation,
  type HeaderRedirectCorsWireFacts,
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
  JSON_HEADERS,
  malformed,
  must,
  ordered,
  OWNER,
  PROFILE,
  REDIRECT_STATUSES,
  type Reply,
  SESSION,
  sha256,
  TARGET,
  TRUE_POSITIVE,
  type Wire,
} from './clean-twin-bmc-wire.mts'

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

function redirectTrace(c: RedirectCell): BoundedTrace<HeaderRedirectCorsWireFacts> {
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
function corsTrace(c: CorsCell): BoundedTrace<HeaderRedirectCorsWireFacts> {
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
function headerVerdict(t: BoundedTrace<HeaderRedirectCorsWireFacts>): BmcVerdict {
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
  t: BoundedTrace<HeaderRedirectCorsWireFacts>,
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
  t: BoundedTrace<HeaderRedirectCorsWireFacts>,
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

export const headerRedirectCorsBmcFamily: BmcFamilySpec<HeaderCell, HeaderRedirectCorsWireFacts> = {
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
    'cors_no_private_leaf_beyond_anonymous_control',
    'anon_control_inconclusive',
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

/** The registry's discovery export (`clean-twin-bmc-registry.mts`). */
export const BMC_FAMILIES: readonly AnyBmcFamily[] = [headerRedirectCorsBmcFamily]
