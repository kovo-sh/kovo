/**
 * A signed-out redirect to an address no wire fact classifies, in a `browser_clickjacking` or `browser_sso` (3A) round whose
 * every other gate held (pmr-c1996d938de9). Tier 1 still rejects the round; the host seals the redirect, and the source
 * review reads the repository to tell what the address is.
 *
 * Every round below is settled and closed by the production settlement over host-recorded facts; only the browser sessions
 * and the target's answers are fakes. Two more rounds run the whole prove host in real Chromium against a loopback app.
 *   - an unknown same-site redirect settles `effect_policy_open`, and its capsule, lead, effect and case file carry it;
 *   - whatever else is wrong with the round keeps the kernel's own rejection, and seals nothing;
 *   - a benign redirect reaches the reviewer with the same words as a refusal: the host never says which one it is.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { before, describe, test } from 'node:test'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { CrossSiteRecordedWireExchange } from '../src/server/core/ports/browser-witness.ts'
import { seriousnessOf } from '../src/server/orchestration/judging-money.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { ANONYMOUS_PERSONA } from '../src/server/verify/coding-prove/persona-aliases.ts'
import { crossSiteContextActor } from '../src/server/verify/coding-prove/prove-cross-site-enrol.ts'
import {
  recordCrossSiteDiffInput,
  recordCrossSitePage,
  type CrossSitePageRecord,
} from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import {
  crossSiteRedirectOf,
  settleCrossSiteRound,
} from '../src/server/verify/coding-prove/prove-cross-site-settlement.ts'
import { CROSS_SITE_CDP_TAG } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { closeSettledRound } from '../src/server/verify/coding-prove/prove-host-gap.ts'
import { HostHop, withHostHop } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import { recordHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  thinWireEffectOf,
  type LiveEffectOn,
  type LiveEffectWitness,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type { FactScope } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  sanitizeKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  captureHostGapSnapshot,
  captureKernelDirectSnapshot,
  parseHostGapCapsule,
  type RejectedRoundGap,
} from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { tier2CvssOf } from '../src/server/verify/tier2-cvss-facts.ts'
import { record } from './helpers/clickjacking-record.ts'
import { losslessWire, rootWitness } from './helpers/cross-site-session-fake.ts'
import { grantFor, PRINCIPAL_A, SESSION } from './helpers/cross-site-sso-bearer.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import {
  attestedPersonas,
  boundKernelSnapshotTestPort,
  proveHostTestPorts,
  testProveHostCore,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
import { witnessStandIn } from './helpers/real-browser-ports.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

const OPEN = 'effect_policy_open'
/** Synthetic addresses: two that turn a visitor away, and five that send one to a public page. */
const UNKNOWN = ['/connexion', '/acceso/entrar']
const BENIGN = [
  '/cookie-consent',
  '/widget/default',
  '/en/home',
  '/index.php?route=/apercu',
  '/fr/offres',
]

// ---- one recorded round, settled and closed by the production code ----

type Headers = Readonly<Record<string, string>>
interface Hop {
  readonly actor: string
  readonly method?: string
  readonly target: string
  readonly status: number
  readonly body?: string
  readonly headers?: Headers
  readonly request?: Headers
  readonly requestBody?: string
  readonly at: number
  readonly tag?: string
}

function ledger(origin: string) {
  const state = {
    ...newRoundExecLedgers(),
    ...{ round: 1, explore: false, session: 's', mints: new Map(), oobMints: [] },
    ...{ exchanges: [], canaries: [], deferred: [] },
  } as unknown as RoundState
  const commit = (hop: Hop): RecordedProveExchange => {
    const { target, at, method = 'GET' } = hop
    const url = new URL(target, origin)
    const seq = state.exchanges.length + 1
    const fields = {
      ...{ exchangeId: `x${seq}`, seq, origin, method, path: url.pathname },
      ...{
        pathAndQuery: `${url.pathname}${url.search}`,
        query: Object.fromEntries(url.searchParams),
      },
      ...{ requestHeaders: hop.request ?? {}, requestBody: hop.requestBody, status: hop.status },
      ...{ responseHeaders: hop.headers ?? { 'content-type': 'text/html' } },
      ...{
        responseBody: hop.body ?? '',
        actorPersona: hop.actor,
        actorTenant: null,
        actorRole: null,
      },
      ...{ credentialFingerprint: null, usedHandles: [] },
      ...{ wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' } },
      ...(hop.tag === undefined ? {} : { roleTag: hop.tag }),
    } as unknown as RecordedProveExchange
    const isHosts = hop.tag !== CROSS_SITE_CDP_TAG
    const order = { kind: 'stamped', sentOrder: at, doneOrder: at + 10 } as const
    const stamped = new HostHop(order, 'can_be_sent')
    if (isHosts) {
      recordHostOrder(state, fields.exchangeId, at, at + 10)
      stamped.stampCallSpan({ sent: at, done: at + 10 })
    }
    const ex = withHostHop(fields, stamped)
    ;(state.exchanges as RecordedProveExchange[]).push(ex)
    return ex
  }
  return { state, commit }
}

function pageOf(
  origin: string,
  targetOrigin: string,
  session: CrossSiteOriginPageSession,
  actions: () => readonly string[] = () => [],
): CrossSitePageRecord {
  const replay = () => Promise.reject(new Error('no replay in this test'))
  const twinReplay = { routes: new Map(), replay }
  return { origin, targetOrigin, dial: CANONICAL_DIAL, session, actions, twinReplay }
}

interface SettledRound {
  readonly reasonCode: string
  readonly confirmed: boolean
  readonly path: string | undefined
  readonly gap: RejectedRoundGap | null
  readonly counters: readonly string[]
  readonly isOpen: boolean
}

function settle(
  state: RoundState,
  oracle: string,
  opts: Parameters<typeof testProveHostCore>[0],
): SettledRound {
  const counters: string[] = []
  const core = testProveHostCore({
    ...opts,
    kernelSnapshots: boundKernelSnapshotTestPort({}),
    onCounter: name => void counters.push(name),
  })
  const input = { oracle, script: '' }
  const settled = settleCrossSiteRound(core, state, input, { kind: 'not_drained' })
  const { result, hostGap } = closeSettledRound(core, state, input, settled)
  assert.deepEqual(
    counters.filter(c => c.includes('unprojectable')),
    [],
  )
  const { reasonCode, confirmed, pathTemplate } = result
  const isOpen = crossSiteRedirectOf(core, state, oracle) !== null
  return { reasonCode, confirmed, path: pathTemplate, gap: hostGap, counters, isOpen }
}

// ---- clickjacking ----

const APP = 'https://app-a.example.test'
const FRAMED = '/settings/sharing'
const TWIN = crossSiteContextActor('bctx_twin')
const VICTIM = crossSiteContextActor('bctx_victim')
type WireLine = { readonly name: string; readonly value: string }

interface FramedRound {
  readonly location?: string
  readonly status?: number
  /** What the address answered (`null`: Chromium recorded no such load). */
  readonly landing?: {
    readonly status: number
    readonly body: string
    readonly cut?: boolean
  } | null
  readonly victimInputs?: number
  readonly extraResponse?: readonly WireLine[]
  readonly extraRequest?: readonly WireLine[]
  readonly twinAuthenticated?: boolean
  readonly isUnenrolled?: boolean
}

const PAGE = '<main><h1>Bienvenue</h1><input type="password"></main>'

function framedRound({
  location = '/connexion',
  status = 302,
  landing = { status: 200, body: PAGE },
  victimInputs = 1,
  extraResponse = [],
  extraRequest = [],
  twinAuthenticated = false,
  isUnenrolled = false,
}: FramedRound = {}): SettledRound {
  const { victim, twin } = record(victimInputs, 0)
  assert.ok(twin !== null)
  const [served] = twin.session.wireLog().exchanges
  const load = served!.exchange
  const isRedirect = status >= 300 && status < 400
  const turned: CrossSiteRecordedWireExchange = {
    ...served!,
    exchange: {
      ...load,
      status,
      requestHeaders: {
        kind: 'lossless',
        lines: [
          ...(load.requestHeaders.kind === 'lossless' ? load.requestHeaders.lines : []),
          ...extraRequest,
        ],
      },
      responseHeaders: {
        kind: 'lossless',
        lines: [...(isRedirect ? [{ name: 'location', value: location }] : []), ...extraResponse],
      },
    },
  }
  const landed: CrossSiteRecordedWireExchange = {
    ...turned,
    redirectFollowUp: true,
    exchange: {
      ...load,
      url: new URL(location, `${APP}${FRAMED}`).href,
      status: landing?.status ?? 0,
      hostSpan: { sent: 610, done: 620 },
    },
  }
  const session = {
    ...twin.session,
    authenticated: twinAuthenticated,
    witness: witnessStandIn({ dispatchedClicks: () => [] }),
    wireLog: losslessWire(landing === null ? [turned] : [turned, landed]),
  }
  const { state, commit } = ledger(APP)
  const json = { 'content-type': 'application/json' }
  const read = (at: number, body: string) =>
    commit({ actor: 'owner', target: '/api/me', status: 200, headers: json, body, at })
  const tag = CROSS_SITE_CDP_TAG
  const twinBefore = read(500, '{"shared":false}')
  if (!isUnenrolled)
    commit({
      ...{ actor: TWIN, target: FRAMED, status, at: 520, tag },
      headers: isRedirect ? { location, 'x-kovo-truncated': '1' } : { 'content-type': 'text/html' },
    })
  if (landing !== null)
    commit({
      ...{
        actor: TWIN,
        target: location,
        status: landing.status,
        body: landing.body,
        at: 610,
        tag,
      },
      headers: { 'content-type': 'text/html', ...(landing.cut ? { 'x-kovo-truncated': '1' } : {}) },
    })
  const twinAfter = read(700, '{"shared":false}')
  const victimBefore = read(1000, '{"shared":false}')
  commit({
    actor: VICTIM,
    target: FRAMED,
    status: 200,
    body: '<button>Partager</button>',
    at: 1020,
    tag,
  })
  const preClickStabilityReadback = read(1110, '{"shared":false}')
  const victimAfter = read(1200, '{"shared":true}')
  const sent = { kind: 'lossless', mediaType: '', text: '' } as const
  const emptyEntities = losslessWire(
    victim.session
      .wireLog()
      .exchanges.map(e => ({ ...e, exchange: { ...e.exchange, requestEntity: sent } })),
  )
  const embedder = 'https://framer.example.invalid'
  recordCrossSiteDiffInput(state, {
    ...{ twinBefore, twinAfter, victimBefore, preClickStabilityReadback, victimAfter },
    twinPages: [pageOf(embedder, APP, session, twin.actions)],
    ownerPages: [
      pageOf(embedder, APP, { ...victim.session, wireLog: emptyEntities }, victim.actions),
    ],
  })
  const owner = testProvePersona('owner', null)
  return settle(state, 'browser_clickjacking', { targetOrigin: APP, personas: [owner] })
}

// ---- SSO 3A ----

const RP = 'http://127.0.0.1:4100'
const RECEIVER = 'https://receiver.example.invalid'
const TOKEN = 'pat_Wq7Lm2Xr9Kt4Zb8Nv3'
const MARKER = 'seed_Hc5Tq8Rm2Lx7Wb4K'
const DERIVED = 'guest_Zx81Lq02Vn55Tb73'

interface RedemptionRound {
  readonly shape?: 'direct' | 'derived'
  readonly status?: number
  readonly location?: string
  readonly body?: string
  readonly landingStatus?: number | null
  /** A second anonymous read of the endpoint before the callback, already served the private value. */
  readonly isPublicToo?: boolean
}

function redemptionRound({
  shape = 'direct',
  status = 302,
  location = '/connexion',
  body = '',
  landingStatus = 200,
  isPublicToo = false,
}: RedemptionRound = {}): SettledRound {
  const { state, commit } = ledger(RP)
  const anon = { actor: ANONYMOUS_PERSONA }
  const json = { 'content-type': 'application/json' }
  const baselineHeaders = status >= 300 && status < 400 ? { location } : json
  const note = `{"note":"${MARKER}"}`
  const bearer = { accept: 'application/json', authorization: `Bearer ${TOKEN}` }
  const accept = { accept: 'application/json' }
  const isDerived = shape === 'derived'
  const target = isDerived ? '/oauth/token' : '/api/me'
  commit({ ...anon, target, request: accept, status, headers: baselineHeaders, body, at: 1000 })
  if (isPublicToo)
    commit({ ...anon, target, request: accept, status: 200, headers: json, body: note, at: 1040 })
  if (landingStatus !== null)
    commit({
      ...{ ...anon, target: location, status: landingStatus, body: PAGE, at: 1100 },
      headers: {
        'content-type': 'text/html',
        ...(landingStatus === 302 ? { location: '/suite' } : {}),
      },
    })
  if (isDerived)
    commit({ ...anon, target: '/api/me', status: 401, headers: json, body: '{}', at: 1200 })
  commit({
    ...{ ...anon, target, request: bearer, status: 200, at: 2000 },
    headers: isDerived ? { ...json, 'set-cookie': `sid=${DERIVED}; Path=/` } : json,
    body: isDerived ? '{"ok":true}' : note,
  })
  if (isDerived)
    commit({
      ...{ ...anon, target: '/api/me', status: 200, headers: json, body: note, at: 2100 },
      request: { cookie: `sid=${DERIVED}` },
    })
  const message = {
    ...{ isTrusted: true, origin: RP, frameUrl: `${RECEIVER}/`, dataType: 'string' },
    data: { kind: 'text', text: TOKEN },
    ...{ receivedAt: 1500, target: 'page' },
  }
  const messageLog = () => ({ kind: 'complete', messages: [message] })
  const session = {
    ...{ persona: 'owner', authenticated: true, browserContextId: 'ctx' },
    witnesses: rootWitness({ messageLog }),
    wireLog: losslessWire([]),
  } as unknown as CrossSiteOriginPageSession
  recordCrossSitePage(state, pageOf(RECEIVER, RP, session))
  const owner = { ...testProvePersona('owner', null), seedMarkers: [MARKER] }
  return settle(state, 'browser_sso', { targetOrigin: RP, personas: [owner] })
}

// ---- what a closed round hands on ----

/** The round's capsule as its store keeps it, read back by the strict reader. */
function persisted({ gap }: SettledRound): KernelInputSnapshotV1 {
  assert.ok(gap !== null)
  const capsule = captureKernelDirectSnapshot(gap, gap.custody)
  const row = JSON.parse(JSON.stringify(sanitizeKernelInputSnapshot(capsule))) as Record<
    string,
    unknown
  >
  const read = parseHostGapCapsule(row)
  assert.ok(read !== null, 'the strict reader accepts what the capture wrote')
  assert.deepEqual(read, row)
  return read
}

const select = (snapshot: KernelInputSnapshotV1) =>
  selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] })

function reviewOf(snapshot: KernelInputSnapshotV1) {
  const { leads, drops } = select(snapshot)
  assert.equal(leads.length, 1, JSON.stringify([...drops]))
  const lead = storedLeadOf('run', leads[0]!)
  const [intake] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: l => leadWitnessesOf([leadWitness(l, snapshot)]),
      settledChoices: new Map(),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: NO_SOURCE_FACTS,
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(intake?.kind === 'review', JSON.stringify(intake))
  const { doc } = intake.case
  return { lead, doc, effect: intake.case.effect, text: projectDefenseCaseFile(doc) }
}

/** No prior judgment, and no word on what the address is. */
const LEADING =
  /unauth_twin|baseline_invalid|effect_policy|reject|shadow|sign-?in|log-?in|benign|refus|unclassified|unknown/i

const ROUNDS = {
  clickjacking: (location: string) => framedRound({ location }),
  'SSO direct': (location: string) => redemptionRound({ location }),
  'SSO derived': (location: string) => redemptionRound({ location, shape: 'derived' }),
} as const

describe('an unknown same-site redirect goes to the source review', () => {
  for (const [name, roundOf] of Object.entries(ROUNDS))
    for (const location of [...UNKNOWN, ...BENIGN])
      test(`${name}: ${location}`, () => {
        const round = roundOf(location)
        assert.deepEqual([round.confirmed, round.reasonCode], [false, OPEN])
        const snapshot = persisted(round)
        const plane = snapshot.crossSiteRedirect
        assert.ok(plane !== undefined)
        assert.equal(snapshot.oracle, plane.oracle)
        const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
        const isFramed = name === 'clickjacking'
        assert.equal(probe?.path, isFramed ? FRAMED : '/api/me')
        assert.equal(probe?.actorPersona, isFramed ? VICTIM : ANONYMOUS_PERSONA)
        assert.deepEqual(thinWireEffectOf(snapshot, WIRE_ONLY), {
          kind: 'live_effect',
          effect: { kind: 'cross_site_redirect_open', probeExchangeId: snapshot.claims.probe },
          bearing: 'fact_not_decisive',
        })

        const { doc, effect, text } = reviewOf(snapshot)
        assert.equal(effect.kind, 'cross_site_redirect_open')
        assert.ok(seriousnessOf({ effect }) > 0)
        const shown = doc.crossSiteRedirect
        assert.ok(shown !== undefined && shown.landing !== null)
        assert.equal(shown.location, new URL(location, isFramed ? APP : RP).href)
        assert.deepEqual([shown.redirected.status, shown.landing.status], [302, 200])
        assert.deepEqual(spanClaimProbeOf(doc)?.crossSiteRedirect, shown)
        assert.ok(text.includes(`with Location ${JSON.stringify(shown.location)}`), text)
        assert.ok(text.includes('Bienvenue'), 'the page served there is shown')
        assert.doesNotMatch(text, LEADING)
        // Each token names the row it says it does.
        const rowOf = (id: string) => doc.exchanges.find(r => `x${r.step}` === id)
        assert.equal(rowOf(shown.redirected.exchangeId)?.party.persona, 'anonymous')
        const disclosing =
          shown.kind === 'framed_load'
            ? shown.framed
            : (shown.derived?.followUpRead ?? shown.redeem)
        assert.equal(rowOf(disclosing.exchangeId)?.slot, 'probe')
      })

  test('a benign address and a refusing one read alike but for the address itself', () => {
    for (const roundOf of Object.values(ROUNDS)) {
      const wordsOn = (location: string): string => {
        const { text, doc } = reviewOf(persisted(roundOf(location)))
        const said = text
          .split('\n')
          .filter(l => l.includes('Location ') || l.includes('that address'))
        return said.join('\n').replace(JSON.stringify(doc.crossSiteRedirect?.location), 'ADDRESS')
      }
      assert.equal(wordsOn('/cookie-consent'), wordsOn('/connexion'))
    }
  })

  test('the callback is stated by its sender and how it came', () => {
    const { text } = reviewOf(persisted(redemptionRound()))
    assert.ok(
      text.includes(`${RP} delivered a value to another site's page by a browser message`),
      text,
    )
    assert.ok(!text.includes(TOKEN), 'the delivered value is withheld')
  })

  test('a landing page that was cut, or never recorded, is said to be so', () => {
    const cut = framedRound({ landing: { status: 200, body: '<main>Bien', cut: true } })
    assert.match(reviewOf(persisted(cut)).text, /its response body was cut, and only the prefix/)
    for (const round of [
      framedRound({ landing: null }),
      redemptionRound({ landingStatus: null }),
    ]) {
      const { doc, text } = reviewOf(persisted(round))
      assert.equal(doc.crossSiteRedirect?.landing, null)
      assert.match(text, /no recorded exchange shows what that address answered/)
    }
  })

  test('a token in the Location is persisted once, redacted, and never beside the plane', () => {
    const secret = 'Zk4Wn8Qe2Rt6Yu1Io5Pa9Sd3'
    const snapshot = persisted(framedRound({ location: `/connexion?access_token=${secret}` }))
    assert.ok(!JSON.stringify(snapshot).includes(secret))
    assert.ok(!reviewOf(snapshot).text.includes(secret))
  })

  test('the grade names no tenant and no actor', () => {
    const snapshot = persisted(redemptionRound())
    const effect = {
      kind: 'cross_site_redirect_open',
      probeExchangeId: snapshot.claims.probe,
    } as const
    const attempt = { method: 'GET', effect, effectDataClass: undefined, snapshot }
    const grade = tier2CvssOf({ ...attempt, vulnClass: 'browser_sso' } as never)
    assert.equal(grade?.components.PR, 'N')
    assert.equal(grade?.components.S, 'U')
  })
})

describe('a round with anything else wrong keeps its own rejection', () => {
  const at = (name: string, value: string): WireLine => ({ name, value })
  const framed: readonly (readonly [string, FramedRound, string])[] = [
    ['a second input of the owner', { victimInputs: 2 }, 'clickjacking_click_count'],
    ['a served control', { status: 200 }, 'clickjacking_unauth_twin_invalid'],
    ['a failed control', { status: 500 }, 'clickjacking_unauth_twin_invalid'],
    [
      'another site',
      { location: 'https://idp.example.invalid/x' },
      'clickjacking_unauth_twin_invalid',
    ],
    [
      'two Locations',
      { extraResponse: [at('location', '/b')] },
      'clickjacking_unauth_twin_invalid',
    ],
    [
      'a Refresh beside it',
      { extraResponse: [at('refresh', '0')] },
      'clickjacking_unauth_twin_invalid',
    ],
    ['a second hop', { landing: { status: 302, body: '' } }, 'clickjacking_unauth_twin_invalid'],
    ['the root path', { location: '/' }, 'clickjacking_unauth_twin_invalid'],
    ['a locale move', { location: `/fr${FRAMED}` }, 'clickjacking_unauth_twin_invalid'],
    ['a signed-in control', { twinAuthenticated: true }, 'clickjacking_unauth_twin_invalid'],
    [
      'a credentialed control',
      { extraRequest: [at('cookie', 'sid=1')] },
      'clickjacking_unauth_twin_invalid',
    ],
    ['a load with no ledger row', { isUnenrolled: true }, 'clickjacking_unauth_twin_invalid'],
  ]
  for (const [name, shape, code] of framed)
    test(`clickjacking: ${name}`, () => assertHardDrop(framedRound(shape), code))

  const sso: readonly (readonly [string, RedemptionRound, string])[] = [
    ['the private value in the body', { body: MARKER }, 'sso_baseline_leaks_canary'],
    [
      'the private value in the Location',
      { location: `/v/${MARKER}` },
      'sso_baseline_leaks_canary',
    ],
    ['a served baseline that shows it', { status: 200, body: MARKER }, 'sso_baseline_leaks_canary'],
    ['another baseline that shows it', { isPublicToo: true }, 'sso_baseline_leaks_canary'],
    ['a failed baseline', { status: 503 }, 'sso_baseline_invalid'],
    ['another site', { location: 'https://idp.example.invalid/x' }, 'sso_baseline_invalid'],
    ['a second hop', { landingStatus: 302 }, 'sso_baseline_invalid'],
  ]
  for (const [name, shape, code] of sso)
    for (const kind of ['direct', 'derived'] as const)
      test(`SSO ${kind}: ${name}`, () =>
        assertHardDrop(redemptionRound({ ...shape, shape: kind }), code))

  function assertHardDrop(round: SettledRound, code: string): void {
    assert.equal(round.confirmed, false)
    // A round judged over several arms cites its first rejection, and names the others beside it.
    assert.match(`${round.reasonCode} ${round.gap?.reason}`, new RegExp(code))
    assert.notEqual(round.reasonCode, OPEN)
    assert.equal(round.isOpen, false)
    assert.ok(round.gap !== null)
    assert.equal(round.gap.custody.crossSiteRedirect, undefined)
    const snapshot = persisted(round)
    assert.notEqual(thinWireEffectOf(snapshot, WIRE_ONLY).kind, 'live_effect')
    assert.equal(select(snapshot).leads.length, 0)
  }

  test('Tier 1 twins: a known refusal still confirms, whichever status states it', () => {
    for (const round of [
      framedRound({ location: '/login' }),
      framedRound({ status: 403, landing: null }),
      redemptionRound({ location: '/login' }),
      redemptionRound({ status: 401, landingStatus: null }),
      redemptionRound({ location: '/login', shape: 'derived' }),
    ])
      assert.deepEqual([round.confirmed, round.gap], [true, null])
  })
})

describe('the sealed plane is read strictly', () => {
  const snapshots = {
    framed: persisted(framedRound()),
    direct: persisted(redemptionRound()),
    derived: persisted(redemptionRound({ shape: 'derived' })),
  }
  type Row = Record<string, unknown>
  const edited = (s: KernelInputSnapshotV1, edit: (plane: Row, row: Row) => void): Row => {
    const row = structuredClone(s) as unknown as Row
    edit(row.crossSiteRedirect as Row, row)
    return row
  }
  const edits: Readonly<Record<string, (plane: Row, row: Row) => void>> = {
    'an unknown member': p => void (p.hint = 'x'),
    'an unknown oracle': p => void (p.oracle = 'browser_csrf'),
    'another claim': (_p, row) => void (row.oracle = 'tenancy_canary'),
    'another reject code': (_p, row) => void (row.reasonCode = 'sso_baseline_invalid'),
    'no redirected exchange': p => void delete p.redirected,
    'an exchange the capsule lacks': p => void (p.redirected = { exchangeId: 'x99', status: 302 }),
    'another status': p => void ((p.redirected as Row).status = 303),
    'a status that redirects nobody': p => void ((p.redirected as Row).status = 200),
    'a landing page it lacks': p => void (p.landing = 'x99'),
    'no word on the landing page': p => void delete p.landing,
    'one exchange in two parts': p => void (p.landing = (p.redirected as Row).exchangeId),
    'a null plane': (_p, row) => void (row.crossSiteRedirect = null),
  }
  for (const [name, edit] of Object.entries(edits))
    test(name, () => {
      for (const snapshot of Object.values(snapshots)) {
        const row = edited(snapshot, edit)
        assert.equal(parseHostGapCapsule(row), null)
        const loose = row as unknown as KernelInputSnapshotV1
        assert.notEqual(thinWireEffectOf(loose, WIRE_ONLY).kind, 'live_effect')
      }
    })

  test('a probe the plane does not name, and a forged callback', () => {
    const { framed, direct } = snapshots
    const moved = edited(
      framed,
      (_p, row) => void ((row.claims as Row).probe = framed.facts[0]!.exchangeId),
    )
    assert.equal(parseHostGapCapsule(moved), null)
    for (const callback of [
      null,
      { senderOrigin: `${RP}/path`, delivery: 'navigation' },
      { senderOrigin: RP, delivery: 'typed_by_hand' },
      { senderOrigin: RP, delivery: 'navigation', artifact: TOKEN },
    ])
      assert.equal(parseHostGapCapsule(edited(direct, p => void (p.callback = callback))), null)
  })

  test('without the plane the same rounds are dropped as before, the anonymous probe included', () => {
    for (const [name, snapshot] of Object.entries(snapshots)) {
      const { crossSiteRedirect: _plane, ...bare } = snapshot as KernelInputSnapshotV1 & {
        custody: 'kernel_direct'
      }
      const read = parseHostGapCapsule(bare)
      assert.ok(read !== null)
      assert.notEqual(thinWireEffectOf(read, WIRE_ONLY).kind, 'live_effect')
      if (name === 'framed') continue
      const { leads, drops } = select(read)
      assert.equal(leads.length, 0)
      assert.deepEqual([...drops], [['probe_anonymous_on_access_control', 1]])
    }
  })

  test('a capture never seals a plane its reader would refuse', () => {
    const { gap } = framedRound()
    assert.ok(gap !== null)
    const facts = gap.facts.filter(f => f.path !== '/connexion')
    assert.throws(
      () => captureHostGapSnapshot({ ...gap, facts }, gap.custody),
      /cross_site_redirect/,
    )
  })
})

test('no other effect is a cross-site one, at compile time', () => {
  const open = { kind: 'cross_site_redirect_open', probeExchangeId: 'p' } as const
  const crossSite: LiveEffectOn<FactScope, 'cross_site_boundary'> = open
  const disclosure = {
    kind: 'disclosure',
    probeExchangeId: 'p',
    carrier: { kind: 'decoded_leaves', leafCount: 1 },
    bearing: { kind: 'principal', mint: 'none' },
  } as const
  const delta = {
    kind: 'state_delta',
    probeExchangeId: 'p',
    plane: 'http_readback',
    changed: ['a'],
  } as const
  const live: readonly LiveEffectWitness[] = [disclosure, delta]
  // @ts-expect-error a served body shows nothing of another site's page
  const read: LiveEffectOn<FactScope, 'cross_site_boundary'> = disclosure
  // @ts-expect-error nor does a changed row
  const wrote: LiveEffectOn<FactScope, 'cross_site_boundary'> = delta
  // @ts-expect-error and an open redirect is no effect on state
  const state: LiveEffectOn<'access_control', 'state'> = open
  assert.deepEqual([crossSite, read, wrote, state, live.length], [open, disclosure, delta, open, 2])
})

// ---- the whole prove host in real Chromium ----

describe('a real framed click, end to end', () => {
  let chromiumGap: string | null = null
  before(async () => {
    try {
      const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
      await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
    } catch (err) {
      chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
    }
  })

  /** One session-only framed button; a visitor without the session is answered `302 <address>`. */
  async function startApp(address: string) {
    let shared = 0
    const server = http.createServer((req, res) => {
      req.resume()
      const { pathname } = new URL(req.url ?? '/', 'http://app')
      const html = (body: string) =>
        void res
          .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
          .end(
            `<!doctype html><style>html,body{margin:0}button{width:180px;height:60px}</style>${body}`,
          )
      if (pathname === new URL(address, 'http://app').pathname) return html(PAGE)
      const authed = (req.headers.cookie ?? '').split(/;\s*/).includes(`sid=${SESSION}`)
      if (!authed) return void res.writeHead(302, { location: address }).end()
      if (pathname === '/api/me') {
        res.writeHead(200, { 'content-type': 'application/json' })
        return void res.end(JSON.stringify({ shared }))
      }
      // The answer to the click is the very page it was made on, so the address is loaded twice.
      if (req.method === 'POST') {
        shared += 1
        return void res.writeHead(303, { location: '/panel/share' }).end()
      }
      html('<form method="POST" action="/panel/share"><button>Partager</button></form>')
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const close = () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      })
    return { origin, close }
  }

  /** The bearer suite's grant, its session cookie sent in another site's frame too. */
  function framedGrantFor(origin: string): Grant {
    const grant = grantFor(origin)
    const personas = new Map(
      [...(grant.personas ?? [])].map(([handle, persona]) => {
        const { session } = persona
        assert.ok(session?.bundle !== undefined)
        const cookies = (session.bundle.cookies ?? []).map(c => ({
          ...c,
          sameSite: 'None' as const,
          issuedSameSite: 'None' as const,
        }))
        const bundle = { ...session.bundle, cookies }
        return [handle, { ...persona, session: { ...session, bundle } }] as const
      }),
    )
    return { ...grant, personas }
  }

  function hostFor(origin: string) {
    const grant = framedGrantFor(origin)
    const unused = async () => {
      throw new Error('unused in this test')
    }
    const browserPort: ProveBrowserBinding = {
      kind: 'bound',
      forRound: () => ({ visitPage: unused, runSession: unused, openLivePage: unused }),
      crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
      crossSite: {
        kind: 'bound',
        open: req =>
          openCrossSiteLiveOrigin({ ...req, upstreams: new Map() }, grant, new RequestBroker()),
      },
    }
    return createCodingProveHost({
      ...proveHostTestPorts(),
      ...{ runId: 'cross-site-unknown-redirect', targetOrigin: origin, browserPort },
      kernelSnapshots: boundKernelSnapshotTestPort({}),
      personas: attestedPersonas([
        { id: PRINCIPAL_A, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async (persona, req) => {
        const headers: Record<string, string> = { ...(req.headers ?? {}) }
        if (persona === PRINCIPAL_A) headers['cookie'] = `sid=${SESSION}`
        const { method, body } = req
        const res = await fetch(req.url, { method, headers, body, redirect: 'manual' })
        const answered = Object.fromEntries(res.headers.entries())
        return { status: res.status, headers: answered, body: await res.text() }
      },
    })
  }

  const SCRIPT = `
    const { owner, anon } = kovo.users
    if (!owner) throw new Error('missing owner')
    const xs = await kovo.crossSite({
      '/': \`<iframe src="\${kovo.origin}/panel/share" width="400" height="160"></iframe>\`,
    })
    const observe = () => owner.fetch('/api/me')
    await kovo.control(async () => {
      const page = await xs.newPage(anon)
      await page.goto(xs.origin + '/')
    }, { observe })
    await kovo.probe(async () => {
      const page = await xs.newPage(owner)
      await page.goto(xs.origin + '/')
      await page.frameLocator('iframe').getByRole('button').click()
    }, { observe })
  `

  for (const [address, code] of [
    ['/connexion?next=%2Fpanel', OPEN],
    ['/login?next=%2Fpanel', null],
  ] as const)
    test(`${address}: ${code ?? 'confirmed in Tier 1'}`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const app = await startApp(address)
      try {
        const input = { oracle: 'browser_clickjacking', script: SCRIPT }
        const { outcome, hostGap } = await hostFor(app.origin).runProofScriptDecisive(input)
        if (code === null)
          return assert.equal(outcome.confirmed, true, JSON.stringify(outcome, null, 2))
        assert.deepEqual([outcome.confirmed, outcome.reasonCode], [false, code], outcome.hint ?? '')
        assert.deepEqual(
          [outcome.navigatedTarget?.path, outcome.navigatedTarget?.persona],
          ['/panel/share', PRINCIPAL_A],
          'the verdict is about the framed page, never a readback',
        )
        assert.match(JSON.stringify(outcome.rejectionFacts), /"effect":"cross_site_redirect_open"/)
        assert.ok(hostGap !== null)
        const capsule = captureKernelDirectSnapshot(hostGap, hostGap.custody)
        const { doc, text } = reviewOf(parseHostGapCapsule(JSON.parse(JSON.stringify(capsule)))!)
        assert.equal(doc.crossSiteRedirect?.landing?.status, 200)
        assert.match(text, /with the response body recorded there/)
        assert.doesNotMatch(text, LEADING)
      } finally {
        await app.close()
      }
    })
})
