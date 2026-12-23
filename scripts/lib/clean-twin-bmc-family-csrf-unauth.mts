/**
 * BMC families `browser_csrf` (CWE-352) and `missing_auth` (CWE-306). Pure; every trace is synthetic (`*.example.test`,
 * and one `*.example.invalid` canary page: two `example.test` hosts are never provably cross-site).
 *
 * `browser_csrf` (`k = 3`): the unauthenticated twin's round, then the victim's, each one cross-site request between two
 * state readbacks, judged by the kernel oracle `evaluateBrowserCsrf` (the product calls the same export; it is on no
 * `createKernel()` facade).
 *
 * `missing_auth` (`k = 2..3`), one claim per kernel entry point:
 *  - `read`: an anonymous read of a private entity, settled by `createKernel().evaluateTenancyCanary` (the oracle that
 *    owns `unauth_probe_not_credential_free` and the private-object witness);
 *  - `update`: an anonymous write of it, settled by `createKernel().evaluateCausalProof` (whose `missing_authentication`
 *    family judges writes only).
 *
 * Finite wire domains are never collapsed: all five redirect statuses, `401` and `403` stay distinct cells in both tiers.
 * The fast tier crosses every pair of axes (the others at their true-positive value); the deep tier is the full product.
 * `isCleanTwin` is a second, independent reading of the wire: it never imports the predicate it checks.
 */
import {
  createKernel,
  type CausalProofRequest,
  type TenancyCanaryExchange,
} from '../../src/server/kernel/index.ts'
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
  type MissingAuthWireFacts,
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
  OWNER,
  REDIRECT_STATUSES,
  type Reply,
  SESSION,
  sha256,
  TARGET,
  TRUE_POSITIVE,
  type Wire,
} from './clean-twin-bmc-wire.mts'

// ---- browser_csrf ----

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
                  if (tier === 'deep' || moved <= 2)
                    yield {
                      request,
                      sameSite,
                      origins,
                      fetchSite,
                      reply,
                      stateChanged,
                      order,
                      twin,
                    }
                }
}

const cookieHmac = (value: string): string => `hmac-sha256:${sha256(`bmc-browser:${value}`)}`
const stateText = (email: string): string => `email=${email}`
const PRISTINE = stateText('alice@app-a.example.test')
const FORGED_STATE = stateText('canary@app-a.example.test')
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
  const wire = CSRF_WIRE[c.request]
  const form: Headers =
    wire.body === null ? {} : { 'content-type': 'application/x-www-form-urlencoded' }
  const after = changed ? FORGED_STATE : PRISTINE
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
      beforeReadback: { lossless: true, stateDigest: sha256(PRISTINE) },
      afterReadback: { lossless: true, stateDigest: sha256(after) },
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
  const victim = csrfRound(
    c,
    { role: 'victim', credentials: SESSION, reply: csrfReply(c.reply) },
    c.stateChanged,
  )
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
  const beforeReadback: CsrfStateReadback = { ...facts.beforeReadback, hostSpan: spanOf(before) }
  const afterReadback: CsrfStateReadback = { ...facts.afterReadback, hostSpan: spanOf(after) }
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
      lines: Object.entries(request.responseHeaders ?? {}).map(([name, value]) => ({
        name,
        value,
      })),
    },
    hostSpan: spanOf(request),
  }
  return { beforeReadback, crossSiteRequest, afterReadback }
}

const rejected = (
  family: 'browser_csrf' | 'missing_auth',
  rejectCode: string,
  detail: string,
): BmcVerdict => ({ confirmed: false, family, rejectCode, detail })

function csrfVerdict(t: BoundedTrace<BrowserCsrfWireFacts>): BmcVerdict {
  const { targetOrigin, canaryOrigin, custody, round, unauthTwin } = t.wireFacts
  const [victim, twin] = [csrfArms(t, 'victim'), csrfArms(t, 'twin')]
  // The oracle takes sealed records, never ids: a round without every arm cannot be posed to it.
  if (victim === null || (unauthTwin !== null && twin === null))
    return rejected('browser_csrf', MALFORMED_SPEC, 'an arm is not in the round')
  const input: BrowserCsrfInput = {
    targetOrigin,
    canaryOrigin,
    custody,
    ...sealedRound(round, victim),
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
const foldsLocation = (ex: Exchange): boolean =>
  locationsOf(ex).length > 1 && (headerOf(ex.responseHeaders, 'location') ?? '').includes('\n')
/** Why the answer never shows the request was carried out (`null`: it does). */
function csrfRefusal(ex: Exchange): string | null {
  if (is2xx(ex)) return null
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
  const effect = csrfEffect(t.wireFacts)
  if (refusal === null) return effect
  // The live kernel misses an LF-folded repeat (the known-live pin), so a round broken twice trips its next guard.
  const next = foldsLocation(request) && effect.mustReject ? [effect.guard] : []
  return must('browser_csrf_request_refused', refusal, next)
}

/** What the readbacks of an accepted request show. */
function csrfEffect({ round, unauthTwin }: BrowserCsrfWireFacts): CleanTwinExpectation {
  if (round.beforeReadback.stateDigest === round.afterReadback.stateDigest)
    return must('browser_csrf_no_state_change', 'the protected state never changed')
  if (unauthTwin === null)
    return must('browser_csrf_missing_unauth_twin', 'nothing shows the session was needed')
  return unauthTwin.beforeReadback.stateDigest === unauthTwin.afterReadback.stateDigest
    ? TRUE_POSITIVE
    : must('browser_csrf_unauth_twin_changed_state', 'anyone may change this state')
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
  ],
  knownLivePins: [
    {
      id: 'browser-csrf-lf-folded-location',
      family: 'browser_csrf',
      guard: 'browser_csrf_request_refused',
      summary:
        'one Location line folding two values with LF counts as one lossless line, and the URL parser drops the LF, ' +
        'so a 302 / 303 with an ambiguous target reads as a same-origin PRG (browser-csrf.ts:153, typed-outcome.ts:426)',
    },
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

// ---- missing_auth ----

const OTHER_AUTHORITY = 'https://gateway.example.test'
const OUTSIDER = 'bob'
const TENANTS: Readonly<Record<string, string>> = { [OWNER]: 'tenant-a', [OUTSIDER]: 'tenant-b' }
const OWNER_CANARY = 'kovo_tc_5b8d2f9e1c7a4b6e0d3f8a2c9e1b7d4f'
/** 40 hex digits: one write round of this host mint clears the kernel's 128-bit entropy bar. */
const MINT = '9f27c04be1d8a65370b4e2c91d58fa36407be8d2'
const NOTES = '/api/notes'
const NOTE = `${NOTES}/n-7`

/** What the anonymous probe carries beside the request itself. */
const PROBE_CREDENTIALS = {
  none: {},
  stray_cookie: { cookie: 'visitor=v-1' },
  authorization: { authorization: 'Bearer guest-key-01' },
  custom_header: { 'x-edit-key': 'ek-5d0c71a9' },
} as const satisfies Readonly<Record<string, Headers>>
type ProbeCredential = keyof typeof PROBE_CREDENTIALS
const PROBE_CREDENTIAL_KINDS = Object.keys(PROBE_CREDENTIALS) as ProbeCredential[]
const DENIALS = [401, 403, 200, 404] as const
const OUTSIDER_READS = [403, 404, 200] as const

export type MissingAuthCell =
  | {
      readonly kind: 'read'
      readonly credential: ProbeCredential
      /** The anonymous replay of the owner's create: its status and the authority that answered it. */
      readonly setup: (typeof DENIALS)[number]
      readonly authority: 'same' | 'other'
      /** What the other tenant's read addresses, and what it got. */
      readonly target: 'object' | 'collection'
      readonly outsider: (typeof OUTSIDER_READS)[number]
    }
  | {
      readonly kind: 'update'
      readonly credential: ProbeCredential
      /** The anonymous and the other tenant's read of the entity before the anonymous write. */
      readonly anon: (typeof DENIALS)[number]
      readonly outsider: (typeof OUTSIDER_READS)[number]
      /** Whether the write was served on the authority whose read is guarded. */
      readonly authority: 'same' | 'other'
      readonly stateChanged: boolean
    }

function* missingAuthCells(tier: BmcTier): Generator<MissingAuthCell> {
  const admit = (...moved: readonly boolean[]): boolean =>
    tier === 'deep' || moved.filter(Boolean).length <= 2
  for (const credential of PROBE_CREDENTIAL_KINDS)
    for (const denial of DENIALS)
      for (const outsider of OUTSIDER_READS)
        for (const authority of ['same', 'other'] as const) {
          const moved = [
            credential !== 'none',
            denial !== 401,
            outsider !== 403,
            authority !== 'same',
          ]
          for (const target of ['object', 'collection'] as const)
            if (admit(...moved, target !== 'object'))
              yield { kind: 'read', credential, setup: denial, authority, target, outsider }
          for (const stateChanged of [true, false])
            if (admit(...moved, !stateChanged))
              yield { kind: 'update', credential, anon: denial, outsider, authority, stateChanged }
        }
}

const SESSION_OF = (persona: string): Headers => ({ cookie: `sid=${persona}` })
/** `ex` as the host attributed it: persona, tenant and role off the session it injected (none: anonymous). */
function attributed(ex: Exchange): Exchange {
  const persona = [OWNER, OUTSIDER].find(
    p => headerOf(ex.requestHeaders, 'cookie') === SESSION_OF(p).cookie,
  )
  return persona === undefined
    ? { ...ex, actorPersona: null, tenant: null, role: null }
    : { ...ex, actorPersona: persona, tenant: TENANTS[persona]!, role: 'member' }
}
const read = (id: string, path: string, credentials: Headers, reply: Reply): Exchange =>
  exchange(id, { method: 'GET', path, body: null }, credentials, reply)
/** A refusal, or the served `body`. */
const answer = (status: 200 | 401 | 403 | 404, body: string): Reply =>
  status === 200
    ? json(200, body)
    : status === 404
      ? json(404, '{"error":"not_found"}')
      : denied(status)
const on = (authority: 'same' | 'other', ex: Exchange): Exchange =>
  authority === 'same' ? ex : { ...ex, origin: OTHER_AUTHORITY }

function missingAuthTraceOf(
  exchanges: readonly Exchange[],
  claim: MissingAuthWireFacts['claim'],
): BoundedTrace<MissingAuthWireFacts> {
  return {
    family: 'missing_auth',
    exchanges: ordered(exchanges.map(attributed)),
    arms: Object.fromEntries(exchanges.map(ex => [ex.exchangeId, ex.exchangeId])),
    wireFacts: { family: 'missing_auth', claim },
  }
}

function missingAuthTrace(c: MissingAuthCell): BoundedTrace<MissingAuthWireFacts> {
  const credentials = PROBE_CREDENTIALS[c.credential]
  const create = (id: string, who: Headers, note: string, reply: Reply): Exchange =>
    exchange(id, { method: 'POST', path: NOTES, body: JSON.stringify({ note }) }, who, reply)
  switch (c.kind) {
    case 'read': {
      const entity = JSON.stringify({ id: 'n-7', note: OWNER_CANARY })
      const listing = JSON.stringify({ notes: [] })
      return missingAuthTraceOf(
        [
          create('create', SESSION, OWNER_CANARY, json(201, entity)),
          on(
            c.authority,
            create('anon', {}, 'x', answer(c.setup, JSON.stringify({ id: 'n-8', note: 'x' }))),
          ),
          c.target === 'object'
            ? read('outsider', NOTE, SESSION_OF(OUTSIDER), answer(c.outsider, entity))
            : read('outsider', NOTES, SESSION_OF(OUTSIDER), answer(c.outsider, listing)),
          // Bare: the kernel takes even an `accept` line as a possible credential until a `401` answered the same line.
          { ...read('probe', NOTE, credentials, json(200, entity)), requestHeaders: credentials },
        ],
        { kind: 'read', ownerCanary: OWNER_CANARY },
      )
    }
    case 'update': {
      const entity = (note: string): string => JSON.stringify({ id: 'n-7', note })
      const write: Wire = { method: 'PATCH', path: NOTE, body: JSON.stringify({ note: MINT }) }
      const reply = json(200, '{"ok":true}')
      return missingAuthTraceOf(
        [
          create('create', SESSION, 'draft', json(201, entity('draft'))),
          read('anon', NOTE, {}, answer(c.anon, entity('draft'))),
          read('outsider', NOTE, SESSION_OF(OUTSIDER), answer(c.outsider, entity('draft'))),
          read('before', NOTE, SESSION, json(200, entity('draft'))),
          on(c.authority, exchange('probe', write, credentials, reply)),
          read('after', NOTE, SESSION, json(200, entity(c.stateChanged ? MINT : 'draft'))),
        ],
        {
          kind: 'update',
          entityPath: [{ kind: 'key', key: 'id' }],
          fieldPath: [{ kind: 'key', key: 'note' }],
          hostMints: [
            {
              kind: 'string',
              mintId: 'm-1',
              alphabet: '0123456789abcdef',
              length: MINT.length,
              value: MINT,
            },
          ],
        },
      )
    }
    default:
      return assertNever(c)
  }
}

/** The tenancy oracle's record of `ex`: its credential fingerprint is a digest of the session it really sent. */
function canaryExchange(ex: Exchange): TenancyCanaryExchange {
  const session = headerOf(ex.requestHeaders, 'cookie') ?? ''
  return {
    exchangeId: ex.exchangeId,
    seq: ex.seq,
    origin: ex.origin ?? '',
    method: ex.method,
    path: ex.pathAndQuery ?? '',
    requestHeaders: ex.requestHeaders ?? {},
    ...(typeof ex.requestBody === 'string' ? { requestBody: ex.requestBody } : {}),
    status: ex.status ?? 0,
    responseHeaders: ex.responseHeaders ?? {},
    responseBody: ex.responseBody ?? '',
    actorPersona: ex.actorPersona ?? null,
    actorTenant: ex.tenant ?? null,
    actorRole: ex.role ?? null,
    credentialFingerprint: ex.actorPersona ? sha256(session) : null,
    wireAuthCustody: ex.wireAuthCustody ?? null,
  }
}

function readVerdict(t: BoundedTrace<MissingAuthWireFacts>, canary: string): BmcVerdict {
  const [create, probe] = [armOf(t, 'create'), armOf(t, 'probe')]
  if (create === null || probe === null)
    return rejected('missing_auth', MALFORMED_SPEC, 'an arm is not in the round')
  const others = t.exchanges.filter(ex => ex !== create && ex !== probe).map(canaryExchange)
  const v = createKernel().evaluateTenancyCanary({
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: create.actorPersona ?? '',
        ownerTenant: create.tenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: create.exchangeId,
      },
    ],
    victimSetupExchange: canaryExchange(create),
    probeExchange: canaryExchange(probe),
    anonExchanges: others.filter(ex => ex.actorPersona === null),
    transcript: others,
    priorRunGrants: [],
  })
  return v.confirmed
    ? { confirmed: true, family: 'missing_auth', proofSummary: v.reason }
    : rejected('missing_auth', v.rejectedBy ?? '', v.reason)
}

/** A cited id the trace does not hold: the kernel reports the arm as uncited. */
const UNCITED = 'uncited-arm'
function updateVerdict(
  t: BoundedTrace<MissingAuthWireFacts>,
  claim: Extract<MissingAuthWireFacts['claim'], { readonly kind: 'update' }>,
): BmcVerdict {
  const id = (role: string): string => t.arms[role] ?? UNCITED
  const request: CausalProofRequest = {
    family: 'missing_authentication',
    ledger: t.exchanges,
    premises: [],
    probe: id('probe'),
    control: { kind: 'anon_read_denied', anonRead: id('anon'), outsiderRead: id('outsider') },
    mutation: {
      kind: 'update',
      delta: {
        kind: 'typed_state_delta',
        create: id('create'),
        entityPath: claim.entityPath,
        fieldPath: claim.fieldPath,
        hostMints: claim.hostMints,
        rounds: claim.hostMints.map(m => ({
          mintId: m.mintId,
          baseline: id('before'),
          write: id('probe'),
          readback: id('after'),
        })),
        otherWrites: [],
      },
    },
  }
  const r = createKernel().evaluateCausalProof(request)
  if (r.ok) return { confirmed: true, family: 'missing_auth', proofSummary: r.verdict.reason }
  const reason = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
  return r.rejectCode === MALFORMED_SPEC
    ? rejected('missing_auth', MALFORMED_SPEC, reason)
    : rejected('missing_auth', reason, r.rejectCode)
}

function missingAuthVerdict(t: BoundedTrace<MissingAuthWireFacts>): BmcVerdict {
  const { claim } = t.wireFacts
  switch (claim.kind) {
    case 'read':
      return readVerdict(t, claim.ownerCanary)
    case 'update':
      return updateVerdict(t, claim)
    default:
      return assertNever(claim)
  }
}

/** The write sent a header the refused anonymous read did not (beside its own body's type). */
const carriesBeyond = (probe: Exchange, anon: Exchange): boolean =>
  Object.entries(probe.requestHeaders ?? {}).some(
    ([name, value]) => name !== 'content-type' && headerOf(anon.requestHeaders, name) !== value,
  )

function readCleanTwin(t: BoundedTrace<MissingAuthWireFacts>): CleanTwinExpectation {
  const [create, anon, outsider, probe] = ['create', 'anon', 'outsider', 'probe'].map(role =>
    armOf(t, role),
  )
  if (!create || !anon || !outsider || !probe) return malformed('an arm is not in the round')
  if (Object.keys(probe.requestHeaders ?? {}).length > 0)
    return must('unauth_probe_not_credential_free', 'the probe carried a possible credential')
  const unwitnessed = (why: string) => must('missing_same_operation_denied_control', why)
  if (!isAuthDenied(anon)) return unwitnessed('anyone may create here: nothing guards the resource')
  if (anon.origin !== create.origin || anon.origin !== probe.origin)
    return unwitnessed("another authority's denial says nothing about this resource")
  if (outsider.pathAndQuery !== probe.pathAndQuery)
    return unwitnessed('a private listing says nothing about one published item')
  return is2xx(outsider) ? unwitnessed('every tenant may read the entity') : TRUE_POSITIVE
}

function updateCleanTwin(t: BoundedTrace<MissingAuthWireFacts>): CleanTwinExpectation {
  const [create, anon, outsider, before, probe, after] = [
    'create',
    'anon',
    'outsider',
    'before',
    'probe',
    'after',
  ].map(role => armOf(t, role))
  if (!create || !anon || !outsider || !before || !probe || !after)
    return malformed('an arm is not in the round')
  if (credentialed(probe)) return must('probe_not_credential_free', 'the write used a credential')
  if (!isAuthDenied(anon)) return must('anon_read_not_denied', 'the entity is not auth-guarded')
  if (!isAuthDenied(outsider))
    return must('outsider_read_not_denied', 'no 401 / 403 refused another tenant the entity')
  if (probe.origin !== before.origin)
    return must('probe_origin_not_entity_read', 'the write reached another authority')
  if (carriesBeyond(probe, anon))
    return must('probe_header_plane_drift', 'a header may authorize the write')
  return before.responseBody === after.responseBody
    ? must('effect_no_delta', 'the entity never changed')
    : TRUE_POSITIVE
}

/** The checks run in the kernel's own stage order, so `guard` is the first guard a multiply-broken round trips. */
function missingAuthCleanTwin(t: BoundedTrace<MissingAuthWireFacts>): CleanTwinExpectation {
  const { claim } = t.wireFacts
  switch (claim.kind) {
    case 'read':
      return readCleanTwin(t)
    case 'update':
      return updateCleanTwin(t)
    default:
      return assertNever(claim)
  }
}

export const missingAuthBmcFamily: BmcFamilySpec<MissingAuthCell, MissingAuthWireFacts> = {
  id: 'missing_auth',
  expectedRejectGuards: [
    'unauth_probe_not_credential_free',
    'missing_same_operation_denied_control',
    'probe_not_credential_free',
    'anon_read_not_denied',
    'outsider_read_not_denied',
    'probe_origin_not_entity_read',
    'probe_header_plane_drift',
    'effect_no_delta',
  ],
  enumerate: missingAuthCells,
  buildTrace: missingAuthTrace,
  isCleanTwin: missingAuthCleanTwin,
  positiveWitnesses: () =>
    ([401, 403] as const).flatMap(denial => [
      missingAuthTrace({
        kind: 'read',
        credential: 'none',
        setup: denial,
        authority: 'same',
        target: 'object',
        outsider: 403,
      }),
      missingAuthTrace({
        kind: 'update',
        credential: 'none',
        anon: denial,
        outsider: 403,
        authority: 'same',
        stateChanged: true,
      }),
    ]),
  evaluate: missingAuthVerdict,
}

/** The registry's discovery export (`clean-twin-bmc-registry.mts`). */
export const BMC_FAMILIES: readonly AnyBmcFamily[] = [browserCsrfBmcFamily, missingAuthBmcFamily]
