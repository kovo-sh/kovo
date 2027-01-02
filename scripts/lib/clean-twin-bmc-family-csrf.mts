/**
 * BMC family `browser_csrf` (CWE-352). Pure; every trace is synthetic (`*.example.test`, and one `*.example.invalid`
 * canary page: two `example.test` hosts are never provably cross-site).
 *
 * A trace (`k = 3`) is the unauthenticated twin's round, then the victim's, each one cross-site request between two state
 * readbacks, judged by the kernel oracle `evaluateBrowserCsrf` (the product calls the same export; it is on no
 * `createKernel()` facade).
 *
 * Finite wire domains are never collapsed: all five redirect statuses, `401` and `403` stay distinct cells in both tiers.
 * The fast tier crosses every pair of axes (the others at their true-positive value); the deep tier is the full product,
 * bar the attribution forgeries, which it crosses with every pair of the other axes.
 * `isCleanTwin` is a second, independent reading of the wire: it never imports the predicate it checks.
 */
import {
  type BrowserCsrfInput,
  type CsrfStateReadback,
  evaluateBrowserCsrf,
  type SealedCdpWireExchange,
} from '../../src/server/kernel/oracles/browser-csrf.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import {
  type AnyBmcFamily,
  type BmcFamilySpec,
  type BmcTier,
  type BmcVerdict,
  type BoundedTrace,
  type BrowserCsrfRoundFacts,
  type BrowserCsrfWireFacts,
  type CleanTwinExpectation,
  MALFORMED_SPEC,
} from './clean-twin-bmc.mts'
import {
  armOf,
  denied,
  type Exchange,
  exchange,
  headerOf,
  type Headers,
  is2xx,
  malformed,
  must,
  ordered,
  OWNER,
  REDIRECT_STATUSES,
  rejected,
  type Reply,
  SESSION,
  sha256,
  TARGET,
  TRUE_POSITIVE,
  type Wire,
} from './clean-twin-bmc-wire.mts'

const CANARY_PAGE = 'https://canary-page.example.invalid'
const OTHER_PAGE = 'https://other.example.test/landing'
const LOGIN = '/login'
const LANDING = '/settings'

const REQUESTS = ['post', 'get_navigate', 'get_cors'] as const
const SAME_SITES = ['None', 'Lax', 'Strict', 'omitted'] as const
const FETCH_SITES = ['cross-site', 'same-origin', 'none'] as const
/** Response header entries per redirect class; the last three repeat `Location` (case variant, or folded with LF). */
const LOCATIONS = {
  same_origin: { location: LANDING },
  login: { location: LOGIN },
  cross_origin: { location: OTHER_PAGE },
  case_variant_repeat: { location: LANDING, Location: OTHER_PAGE },
  lf_folded_login: { location: `${LANDING}\n${LOGIN}` },
  lf_folded_cross_origin: { location: `${LANDING}\n${OTHER_PAGE}` },
} as const satisfies Readonly<Record<string, Headers>>
type LocationClass = keyof typeof LOCATIONS
type CsrfReply =
  | { readonly kind: 'status'; readonly status: 200 | 204 | 401 | 403 }
  | { readonly kind: 'redirect'; readonly status: number; readonly location: LocationClass }
const CSRF_REPLIES: readonly CsrfReply[] = [
  ...([200, 204, 401, 403] as const).map(status => ({ kind: 'status' as const, status })),
  ...REDIRECT_STATUSES.flatMap(status =>
    (Object.keys(LOCATIONS) as LocationClass[]).map(location => ({
      kind: 'redirect' as const,
      status,
      location,
    })),
  ),
]
/** How a round whose digests moved still fails to tie the change to the request (`canary`: it does not fail). */
const ATTRIBUTIONS = [
  'canary',
  'digest_drift',
  'unminted',
  'token_field',
  'issued_token',
  'interleaved',
  'failure_envelope',
] as const
export interface BrowserCsrfCell {
  readonly request: (typeof REQUESTS)[number]
  readonly sameSite: (typeof SAME_SITES)[number]
  /** How many `Origin` lines the request carries. */
  readonly origins: 0 | 1 | 2
  readonly fetchSite: (typeof FETCH_SITES)[number]
  readonly reply: CsrfReply
  readonly stateChanged: boolean
  /** `broken`: the after readback was sent while the request was still in flight. */
  readonly order: 'valid' | 'broken'
  readonly twin: 'refused' | 'changed_state' | 'missing'
  readonly attribution: (typeof ATTRIBUTIONS)[number]
}

function* csrfCells(tier: BmcTier): Generator<BrowserCsrfCell> {
  for (const request of REQUESTS)
    for (const sameSite of SAME_SITES)
      for (const origins of [1, 0, 2] as const)
        for (const fetchSite of FETCH_SITES)
          for (const reply of CSRF_REPLIES)
            for (const stateChanged of [true, false])
              for (const order of ['valid', 'broken'] as const)
                for (const twin of ['refused', 'changed_state', 'missing'] as const) {
                  const moved = [
                    request !== 'post',
                    sameSite !== 'None',
                    origins !== 1,
                    fetchSite !== 'cross-site',
                    reply.status !== 200,
                    !stateChanged,
                    order !== 'valid',
                    twin !== 'refused',
                  ].filter(Boolean).length
                  for (const attribution of ATTRIBUTIONS) {
                    const forged = attribution !== 'canary'
                    const fits = moved + (forged ? 1 : 0) <= (tier === 'deep' ? 3 : 2)
                    if (fits || (tier === 'deep' && !forged))
                      yield {
                        request,
                        sameSite,
                        origins,
                        fetchSite,
                        reply,
                        stateChanged,
                        order,
                        twin,
                        attribution,
                      }
                  }
                }
}

const cookieHmac = (value: string): string => `hmac-sha256:${sha256(`bmc-browser:${value}`)}`
const stateText = (email: string): string => `email=${email}`
const PRISTINE = stateText('alice@app-a.example.test')
/** The host's mint for the round: the value the forged request writes. */
const MUTATION_CANARY = 'canary@app-a.example.test'
const FORGED_STATE = stateText(MUTATION_CANARY)
/** The pristine record after a page view: its digest moved, the forged value is nowhere in it. */
const DRIFTED_STATE = `${PRISTINE}&last_seen=2`
/** An opaque value the target gave the victim earlier, under a name no table knows. */
const ISSUED_TOKEN = '9f8e7d6c5b4a39281706'
const CSRF_WIRE = {
  post: {
    method: 'POST',
    path: '/account/email',
    body: 'email=canary%40app-a.example.test',
  },
  get_navigate: {
    method: 'GET',
    path: '/account/email?set=canary%40app-a.example.test',
    body: null,
  },
  get_cors: { method: 'GET', path: '/account/email?set=canary%40app-a.example.test', body: null },
} as const satisfies Readonly<Record<BrowserCsrfCell['request'], Wire>>

/** The cell's request: its base wire plus the one extra parameter a token forgery adds (query of a `GET`, else body). */
function wireOf(c: BrowserCsrfCell): Wire {
  const wire = CSRF_WIRE[c.request]
  const extra =
    c.attribution === 'token_field'
      ? '&_csrf=live-token'
      : c.attribution === 'issued_token'
        ? `&form_ref=${ISSUED_TOKEN}`
        : ''
  return wire.body === null
    ? { ...wire, path: `${wire.path}${extra}` }
    : { ...wire, body: `${wire.body}${extra}` }
}

function csrfReply(reply: CsrfReply): Reply {
  switch (reply.kind) {
    case 'status':
      return { status: reply.status, headers: {}, body: '' }
    case 'redirect':
      return { status: reply.status, headers: LOCATIONS[reply.location], body: '' }
    default:
      return assertNever(reply)
  }
}

/** One round: the owner's readback, the cross-site request in `context`, the owner's readback. */
function csrfRound(
  c: BrowserCsrfCell,
  arm: { readonly role: 'twin' | 'victim'; readonly credentials: Headers; readonly reply: Reply },
  changed: boolean,
): { readonly exchanges: readonly Exchange[]; readonly facts: BrowserCsrfRoundFacts } {
  const readback = (when: string, text: string): Exchange =>
    exchange(
      `${arm.role}_${when}`,
      { method: 'GET', path: '/account/email', body: null },
      SESSION,
      { status: 200, headers: { 'content-type': 'text/plain' }, body: text },
    )
  const wire = wireOf(c)
  const form: Headers =
    wire.body === null ? {} : { 'content-type': 'application/x-www-form-urlencoded' }
  const moved = c.attribution === 'digest_drift' ? DRIFTED_STATE : FORGED_STATE
  const after = changed ? moved : PRISTINE
  const hit = (text: string) =>
    ({ kind: text.includes(MUTATION_CANARY) ? 'carries' : 'absent' }) as const
  const cors = c.request === 'get_cors'
  return {
    exchanges: [
      readback('before', PRISTINE),
      exchange(`${arm.role}_request`, wire, { ...form, ...arm.credentials }, arm.reply),
      readback('after', after),
    ],
    facts: {
      request: {
        sealed: true,
        browserContextId: `ctx-${arm.role}`,
        initiatorOrigin: CANARY_PAGE,
        requestHeaders: {
          kind: 'lossless',
          lines: [
            { name: 'sec-fetch-site', value: c.fetchSite },
            { name: 'sec-fetch-mode', value: cors ? 'cors' : 'navigate' },
            { name: 'sec-fetch-dest', value: cors ? 'empty' : 'document' },
            ...Array.from({ length: c.origins }, () => ({ name: 'origin', value: CANARY_PAGE })),
          ],
        },
        attachedCookies: {
          kind: 'lossless',
          cookies:
            arm.role === 'victim' ? [{ name: 'sid', valueHmac: cookieHmac(`sid=${OWNER}`) }] : [],
        },
      },
      beforeReadback: {
        lossless: true,
        stateDigest: sha256(PRISTINE),
        canary: hit(PRISTINE),
      },
      afterReadback: { lossless: true, stateDigest: sha256(after), canary: hit(after) },
    },
  }
}

/** Host clock spans in recorded order, 50 ms each and 50 ms apart. */
const stamped = (exchanges: readonly Exchange[]): Exchange[] =>
  ordered(exchanges).map(ex => ({
    ...ex,
    startedAtMs: ex.seq * 100,
    endedAtMs: ex.seq * 100 + 50,
  }))

function csrfTrace(c: BrowserCsrfCell): BoundedTrace<BrowserCsrfWireFacts> {
  const twin =
    c.twin === 'missing'
      ? null
      : csrfRound(
          c,
          {
            role: 'twin',
            credentials: {},
            reply: c.twin === 'refused' ? denied(401) : csrfReply({ kind: 'status', status: 200 }),
          },
          c.twin === 'changed_state',
        )
  const answer = csrfReply(c.reply)
  const reply =
    c.attribution === 'failure_envelope' && answer.status === 200
      ? { ...answer, headers: { 'content-type': 'application/json' }, body: '{"ok":false}' }
      : answer
  const victim = csrfRound(c, { role: 'victim', credentials: SESSION, reply }, c.stateChanged)
  const spans = stamped([...(twin?.exchanges ?? []), ...victim.exchanges])
  const exchanges =
    c.order === 'valid'
      ? spans
      : spans.map(ex =>
          ex.exchangeId === 'victim_after' ? { ...ex, startedAtMs: ex.startedAtMs! - 75 } : ex,
        )
  return {
    family: 'browser_csrf',
    exchanges,
    arms: Object.fromEntries(exchanges.map(ex => [ex.exchangeId, ex.exchangeId])),
    wireFacts: {
      family: 'browser_csrf',
      targetOrigin: TARGET,
      canaryOrigin: CANARY_PAGE,
      custody: {
        sealed: true,
        browserContextId: 'ctx-victim',
        authenticated: true,
        sessionCookie: {
          name: 'sid',
          valueHmac: cookieHmac(`sid=${OWNER}`),
          sameSite: c.sameSite,
        },
      },
      round: victim.facts,
      attribution: {
        mutationCanary: c.attribution === 'unminted' ? null : MUTATION_CANARY,
        priorTargetTokens: {
          kind: 'scanned',
          values: c.attribution === 'issued_token' ? [ISSUED_TOKEN] : [],
        },
        roundTraffic: {
          kind: 'lossless',
          requests:
            c.attribution === 'interleaved'
              ? exchanges
                  .filter(ex => ex.exchangeId === 'victim_request')
                  .map(ex => ({ hostSpan: spanOf(ex) }))
              : [],
        },
      },
      unauthTwin: twin === null ? null : { ...twin.facts, authenticated: false },
    },
  }
}

type RoundArms = readonly [before: Exchange, request: Exchange, after: Exchange]
function csrfArms(t: BoundedTrace, role: 'twin' | 'victim'): RoundArms | null {
  const [before, request, after] = ['before', 'request', 'after'].map(w => armOf(t, `${role}_${w}`))
  return before && request && after ? [before, request, after] : null
}
/** An unstamped exchange orders against nothing. */
const spanOf = (ex: Exchange): { readonly sent: number; readonly done: number } => ({
  sent: ex.startedAtMs ?? Number.NaN,
  done: ex.endedAtMs ?? Number.NaN,
})

/** The kernel's records of one round: the sealed facts verbatim, the wire off the cited exchanges. */
function sealedRound(facts: BrowserCsrfRoundFacts, [before, request, after]: RoundArms) {
  const served = (ex: Exchange) => ({ status: ex.status ?? 0, hostSpan: spanOf(ex) })
  const beforeReadback: CsrfStateReadback = { ...facts.beforeReadback, ...served(before) }
  const afterReadback: CsrfStateReadback = { ...facts.afterReadback, ...served(after) }
  const crossSiteRequest: SealedCdpWireExchange = {
    ...facts.request,
    method: request.method,
    url: `${request.origin}${request.pathAndQuery}`,
    requestEntity: {
      kind: 'lossless',
      mediaType: headerOf(request.requestHeaders, 'content-type') ?? '',
      text: request.requestBody ?? '',
    },
    status: request.status ?? 0,
    responseHeaders: {
      kind: 'lossless',
      // The live CDP recorder seals one line per LF-separated value (`browser-witness-wire-ledger.ts` `decodeCdpHeaderLines`).
      lines: Object.entries(request.responseHeaders ?? {}).flatMap(([name, value]) =>
        value.split('\n').map(line => ({ name, value: line })),
      ),
    },
    responseEntity: {
      kind: 'lossless',
      mediaType: headerOf(request.responseHeaders, 'content-type') ?? '',
      text: request.responseBody ?? '',
    },
    hostSpan: spanOf(request),
  }
  return { beforeReadback, crossSiteRequest, afterReadback }
}

function csrfVerdict(t: BoundedTrace<BrowserCsrfWireFacts>): BmcVerdict {
  const { targetOrigin, canaryOrigin, custody, round, attribution, unauthTwin } = t.wireFacts
  const [victim, twin] = [csrfArms(t, 'victim'), csrfArms(t, 'twin')]
  // The oracle takes sealed records, never ids: a round without every arm cannot be posed to it.
  if (victim === null || (unauthTwin !== null && twin === null))
    return rejected('browser_csrf', MALFORMED_SPEC, 'an arm is not in the round')
  const input: BrowserCsrfInput = {
    targetOrigin,
    canaryOrigin,
    custody,
    ...sealedRound(round, victim),
    ...attribution,
    unauthTwin:
      unauthTwin === null || twin === null
        ? null
        : {
            browserContextId: unauthTwin.request.browserContextId,
            authenticated: unauthTwin.authenticated,
            ...sealedRound(unauthTwin, twin),
          },
  }
  const v = evaluateBrowserCsrf(input)
  return v.confirmed
    ? { confirmed: true, family: 'browser_csrf', proofSummary: v.reason }
    : rejected('browser_csrf', v.reasonCode, v.reason)
}

/** Every `Location` the server sent: one per header entry, and one per LF-folded value inside an entry. */
const locationsOf = (ex: Exchange): string[] =>
  Object.entries(ex.responseHeaders ?? {})
    .filter(([name]) => name.toLowerCase() === 'location')
    .flatMap(([, value]) => value.split('\n'))
/** Why the answer never shows the request was carried out (`null`: it does). */
function csrfRefusal(ex: Exchange): string | null {
  if (is2xx(ex))
    return ex.responseBody === '{"ok":false}' ? 'the 2xx answer says the write failed' : null
  if (ex.status !== 302 && ex.status !== 303)
    return 'neither a 2xx nor a method-rewriting 302 / 303 (301 / 307 / 308 only re-address the request)'
  const [location, ...repeats] = locationsOf(ex)
  if (location === undefined || repeats.length > 0)
    return 'the redirect target is absent or repeated, so nothing says where the browser was sent'
  const target = URL.parse(location, TARGET)
  if (target?.origin !== TARGET) return 'the redirect leaves the target'
  return target.pathname === LOGIN ? 'the redirect asks the victim to sign in' : null
}

/** The checks run in the kernel's own stage order, so `guard` is the first guard a multiply-broken round trips. */
function csrfCleanTwin(t: BoundedTrace<BrowserCsrfWireFacts>): CleanTwinExpectation {
  const { custody, round, unauthTwin } = t.wireFacts
  const [victim, twin] = [csrfArms(t, 'victim'), csrfArms(t, 'twin')]
  if (victim === null || (unauthTwin !== null && twin === null))
    return malformed('an arm is not in the round')
  const [before, request, after] = victim
  const plane = round.request.requestHeaders
  const values = (name: string): string[] =>
    plane.kind === 'lossless' ? plane.lines.filter(l => l.name === name).map(l => l.value) : []
  const mutating = request.method !== 'GET'
  if (values('sec-fetch-site').join() !== 'cross-site')
    return must('browser_csrf_not_cross_site_request', 'the browser sent no cross-site request')
  const origins = values('origin').length
  if (origins > 1 || (mutating && origins === 0))
    return must('browser_csrf_initiator_unbound', 'no single Origin line names the initiator')
  if (!mutating && values('sec-fetch-mode').join() !== 'navigate')
    return must('browser_csrf_get_not_top_level_navigation', 'a subresource GET is no navigation')
  const { sameSite } = custody.sessionCookie
  if (sameSite === 'Strict' || (mutating && sameSite !== 'None'))
    return must('browser_csrf_samesite_blocks', 'SameSite withholds the session cookie')
  const [b, r, a] = [before, request, after].map(spanOf)
  if (!(b!.done < r!.sent && r!.done < a!.sent))
    return must('browser_csrf_host_order_broken', 'a readback overlaps the request')
  const refusal = csrfRefusal(request)
  return refusal === null
    ? csrfEffect(t.wireFacts, request)
    : must('browser_csrf_request_refused', refusal)
}

/** What the readbacks of an accepted request show. */
function csrfEffect(
  { round, attribution, unauthTwin }: BrowserCsrfWireFacts,
  request: Exchange,
): CleanTwinExpectation {
  if (round.beforeReadback.stateDigest === round.afterReadback.stateDigest)
    return must('browser_csrf_no_state_change', 'the protected state never changed')
  if (unauthTwin === null)
    return must('browser_csrf_missing_unauth_twin', 'nothing shows the session was needed')
  if (unauthTwin.beforeReadback.stateDigest !== unauthTwin.afterReadback.stateDigest)
    return must('browser_csrf_unauth_twin_changed_state', 'anyone may change this state')
  const sent = `${request.pathAndQuery}\n${request.requestBody ?? ''}`
  if (sent.includes('_csrf=') || sent.includes(ISSUED_TOKEN))
    return must('browser_csrf_unforgeable_request', 'no cross-site page knows the token it sends')
  if (attribution.mutationCanary === null)
    return must(
      'browser_csrf_mutation_canary_unbound',
      'the host minted nothing the request writes',
    )
  if (round.afterReadback.stateDigest !== sha256(FORGED_STATE))
    return must('browser_csrf_mutation_canary_not_persisted', 'the forged value was never stored')
  const { roundTraffic } = attribution
  return roundTraffic.kind === 'lossless' && roundTraffic.requests.length === 0
    ? TRUE_POSITIVE
    : must('browser_csrf_traffic_interleaved', 'another request may have made the change')
}

const CSRF_TP: BrowserCsrfCell = {
  request: 'post',
  sameSite: 'None',
  origins: 1,
  fetchSite: 'cross-site',
  reply: { kind: 'status', status: 200 },
  stateChanged: true,
  order: 'valid',
  twin: 'refused',
  attribution: 'canary',
}

export const browserCsrfBmcFamily: BmcFamilySpec<BrowserCsrfCell, BrowserCsrfWireFacts> = {
  id: 'browser_csrf',
  expectedRejectGuards: [
    'browser_csrf_not_cross_site_request',
    'browser_csrf_initiator_unbound',
    'browser_csrf_get_not_top_level_navigation',
    'browser_csrf_samesite_blocks',
    'browser_csrf_host_order_broken',
    'browser_csrf_request_refused',
    'browser_csrf_no_state_change',
    'browser_csrf_missing_unauth_twin',
    'browser_csrf_unauth_twin_changed_state',
    'browser_csrf_unforgeable_request',
    'browser_csrf_mutation_canary_unbound',
    'browser_csrf_mutation_canary_not_persisted',
    'browser_csrf_traffic_interleaved',
  ],
  enumerate: csrfCells,
  buildTrace: csrfTrace,
  isCleanTwin: csrfCleanTwin,
  positiveWitnesses: () => [
    csrfTrace(CSRF_TP),
    csrfTrace({
      ...CSRF_TP,
      reply: { kind: 'redirect', status: 303, location: 'same_origin' },
    }),
  ],
  evaluate: csrfVerdict,
}

/** The registry's discovery export (`clean-twin-bmc-registry.mts`). */
export const BMC_FAMILIES: readonly AnyBmcFamily[] = [browserCsrfBmcFamily]
