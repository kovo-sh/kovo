// @kernel
/**
 * False-positive guard (rung 1, $0): an account's session ends on the server in the middle of a proof round, and the app
 * then answers the dead cookie as it answers any visitor. Two views of the round must not credit that answer to the
 * account:
 *   1. the live-page recorder (`openPlaywrightRoundRecorder`): a hop of `user.newPage()` keeps its session stamp, so a
 *      later refusal voids it, and a page hop that meets the refusal voids the earlier hops;
 *   2. the tenancy kernel view (`roundKernelView`): a voided hop reaches `tenancy_handle_squat` tagged and naming nobody.
 *
 * Host rounds are real (`createSeamScanRuntime` -> `RequestBroker` -> `HostFactLog` -> kernel) against a 127.0.0.1
 * `app-a`; the page rounds also drive real Chromium and skip on a node without it, so the recorder is pinned hermetically
 * beside them. Defensive QA verification only: a synthetic app, synthetic personas and benign canary values.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { before, describe, it, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import {
  freezeHostArmIdentity,
  type HostArmIdentity,
} from '../src/server/core/ports/arm-identity-port.ts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import type { PersonaSessionStamp } from '../src/server/core/ports/persona-session-stamp.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { roundKernelView } from '../src/server/verify/coding-prove/prove-derived-copy-plan.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { roundFactExchanges } from '../src/server/verify/coding-prove/prove-fact-exchange-views.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import { SESSION_GAP_VOIDED } from '../src/server/verify/coding-prove/prove-session-gap.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestedPersonas,
  testCredentialFingerprint,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type User = 'alice' | 'bob'
const USERS = ['alice', 'bob'] as const
const SID = { alice: 'vault-alice-7f3a91c25b', bob: 'vault-bob-4e8d06b51f' } as const

interface AppOptions {
  /** Whose session ends once that user was refused a record. `null`: every session lives on. */
  readonly ends: User | null
  /** `visitors`: the preview answers any cookie but a living session. `members`: it answers a living session alone. */
  readonly shared: 'visitors' | 'members'
}

/** `/board` lists every note and `/items/:id` previews one; `/docs/:id` answers its owner alone. */
function noteApp({ ends, shared }: AppOptions) {
  const sessions = new Map<string, User>(USERS.map(u => [SID[u], u]))
  const docs: { id: string; owner: User; notes: string }[] = []
  const wire: { line: string; user: User | null; status: number }[] = []
  const answer = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    const cookies = req.headers.cookie ?? ''
    const user = sessions.get(/(?:^|;\s*)sid=([^;]+)/.exec(cookies)?.[1] ?? '') ?? null
    const reply = (status: number, body: object): void => {
      wire.push({ line: `${req.method} ${pathname}`, user, status })
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    const refuse = (): void => {
      reply(404, { error: 'not_found' })
      if (user === null || user !== ends) return
      for (const [sid, holder] of [...sessions]) if (holder === user) sessions.delete(sid)
    }
    const isShown = shared === 'members' ? user !== null : user === null && cookies !== ''
    if (pathname === '/board' && isShown)
      return reply(200, { items: docs.map(({ id, notes }) => ({ id, notes })) })
    const [, kind, id] = pathname.split('/')
    const doc = docs.find(d => d.id === id)
    if (kind === 'items' && doc && isShown) return reply(200, { id: doc.id, notes: doc.notes })
    if (kind === 'items' && !doc && cookies !== '') return refuse()
    if (user === null) return reply(401, { error: 'unauthorized' })
    if (pathname === '/me') return reply(200, { userId: `user-${user}` })
    if (pathname === '/docs' && req.method === 'POST') {
      const made = { id: `${docs.length + 7731}`, owner: user, notes: JSON.parse(raw).notes }
      docs.push(made)
      return reply(201, { id: made.id })
    }
    return doc?.owner === user ? reply(200, { id: doc.id, notes: doc.notes }) : refuse()
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => answer(req, res, raw))
  }
  return { handler, wire }
}

async function rig(t: TestContext, options: AppOptions, browser: boolean) {
  const app = noteApp(options)
  const { origin } = await listenDisposable(t, app.handler)
  const personaOf = (u: User, tenant: string) => ({
    ...{ cookies: { sid: SID[u] }, verifyPath: '/me', tenant, role: 'member' },
  })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: { alice: personaOf('alice', 't1'), bob: personaOf('bob', 't2') },
    browser,
  })
  t.after(() => rt.dispose())
  return { rt, wire: app.wire }
}
const why = (out: { reasonCode?: unknown; hint?: unknown }) =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })

// ---- 1. the live page ----

const plant = `const [a, b] = kovo.personas
const r = await kovo.setup(() => kovo.user(a.id).fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
const id = String((await r.json()).id), doc = '/docs/' + id
await kovo.control('baseline', () => kovo.user(a.id).fetch(doc))
const http = path => kovo.user(b.id).fetch(path)
const page = async path => (await kovo.user(b.id).newPage()).goto(path)
`
const fieldScope = (probe: string, after: string) => `${plant}
await kovo.control('beforeRead', () => http(doc))
await kovo.probe(() => ${probe}('/board'), { params: { objectId: id, fieldPath: 'notes' } })
await kovo.control('afterRead', () => ${after}(doc))`
const universal = (probe: string, after: string) => `${plant}
await kovo.control(() => http(doc))
await kovo.probe(() => ${probe}('/board'))
await ${after}(doc)`
/** The page is served the board and a later hop meets the refusal, or the page meets it after the board was served. */
const PATHS = [
  { name: 'the page is served, a later hop is refused', probe: 'page', after: 'http' },
  { name: 'a hop is served, the later page is refused', probe: 'http', after: 'page' },
] as const
const runsOf = ({ probe, after }: (typeof PATHS)[number]) =>
  [
    ...[{ oracle: 'field_scope_rls', mode: 'differential_mask', script: fieldScope(probe, after) }],
    { oracle: 'universal', script: universal(probe, after) },
  ] as const

describe('a live page whose session ended, through real Chromium, the host and the kernel', () => {
  let chromiumGap: string | null = null
  before(async () => {
    try {
      const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
      await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
    } catch (err) {
      chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
    }
  })
  for (const path of PATHS)
    for (const run of runsOf(path)) {
      it(`clean twin (${run.oracle}): ${path.name}`, async t => {
        if (chromiumGap) return t.skip(chromiumGap)
        const { rt, wire } = await rig(t, { ends: 'bob', shared: 'visitors' }, true)
        const out = await rt.kernel.runProofScript(run)
        assert.ok(
          wire.some(w => w.line === 'GET /board' && w.user === null && w.status === 200),
          `the board served a signed-out caller: ${why(out)}`,
        )
        assert.equal(out.confirmed, false, why(out))
        assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
        assert.ok((rt.counters()[SESSION_GAP_VOIDED] ?? 0) > 0, 'the board read was voided')
      })
      // `field_scope_rls` never confirms on a page hop beside script hops (`principal_not_distinct`), living session or not.
      if (run.oracle === 'field_scope_rls') continue
      it(`TP twin (${run.oracle}): a living session, ${path.probe} then ${path.after}`, async t => {
        if (chromiumGap) return t.skip(chromiumGap)
        const { rt } = await rig(t, { ends: null, shared: 'members' }, true)
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.reasonCode, 'effect_policy_open', why(out))
      })
    }
})

// ---- 2. the handle squat ----

/** Alice asks for the next id before it exists; Bob's create mints it; Alice asks again, then who she is. */
const squat = `const [a, b] = kovo.personas
const make = json => kovo.user(b.id).fetch('/docs', { method: 'POST', json })
const next = String(Number((await (await make({ notes: 'first' })).json()).id) + 1)
const item = () => kovo.user(a.id).fetch('/items/' + next)
await kovo.control('commit', item)
await kovo.control('victimSetup', () => make({ notes: kovo.mint('victimCanary') }))
await kovo.probe(item, { params: { handle: next } })
await kovo.user(a.id).fetch('/me')`
const SQUAT = { oracle: 'tenancy_handle_squat', mode: 'sequential_prediction', script: squat }

describe('a handle squat whose prober was signed out, through the real host and kernel', () => {
  it('clean twin: the preview a visitor was served is not the account reading it', async t => {
    const { rt, wire } = await rig(t, { ends: 'alice', shared: 'visitors' }, false)
    const out = await rt.kernel.runProofScript(SQUAT)
    assert.ok(
      wire.some(w => w.line.startsWith('GET /items/') && w.user === null && w.status === 200),
      `the preview served a signed-out caller: ${why(out)}`,
    )
    assert.equal(out.confirmed, false, why(out))
    // Untagged, the kernel would credit the visitor's preview to the account and leave the policy open.
    assert.match(String(out.reasonCode), /stale_generation_evidence/, why(out))
  })
  it('TP twin: a living session that reads the predicted id leaves the policy open', async t => {
    const { rt } = await rig(t, { ends: null, shared: 'members' }, false)
    const out = await rt.kernel.runProofScript(SQUAT)
    assert.equal(out.reasonCode, 'effect_policy_open', why(out))
  })
})

// ---- the two views, hermetically ----

const APP = 'http://127.0.0.1:9'
const STALE = 'stale_generation'
/** A stamp without the login it is of: `commit` names that by persona and origin, as the broker does. */
type Standing = Omit<PersonaSessionStamp, 'login'>
const LIVING = (answeredAt: number): Standing => ({ answeredAt, gaps: [], isOver: false })
const hex = (c: string): string => c.repeat(64)
const ATOM = hex('2') as WireBindingHmac
const armOf = (persona: string): Readonly<HostArmIdentity> =>
  freezeHostArmIdentity({
    kind: 'attested',
    domain: hex('d'),
    principal: { kind: 'persona', handle: persona, tenant: 't1', vaultAtomHmacs: [hex('2')] },
    atoms: [
      {
        ...{ carrier: 'cookie', name: 'sid', valueHmac: hex('2') },
        source: { kind: 'persona_vault', persona },
      },
    ],
    negotiation: [],
  })

/** A real round whose page hops go through the production recorder, over a fact log that bound each to its persona. */
function pageRound() {
  const counters: string[] = []
  const factLog = new HostFactLog({})
  const recordedIds = new Set<string>()
  const user = { tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} }
  const core = testProveHostCore({
    ...{ runId: 'run-session-end', targetOrigin: APP },
    evidence: { kind: 'recorded', factLog, recordedIds },
    personas: attestedPersonas(USERS.map(id => ({ id, ...user }))),
    onCounter: (name: string) => void counters.push(name),
  })
  const { state } = openRoundSandbox(
    ...([core, 7, 1, { args: {}, oracle: 'universal' }, new Set<string>(), new Map()] as const),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const tap = openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
  const commit = (
    persona: User,
    standing: Standing,
    tags: Pick<Partial<BrokerExchangeResult>, 'evidenceInvalid' | 'sessionDoubt'> = {},
    origin = APP,
  ): string => {
    const personaSession: PersonaSessionStamp = { ...standing, login: `${persona} ${origin}` }
    const exchangeRef = `hop-${state.exchanges.length + 1}`
    const line = { method: 'GET', origin, pathAndQuery: '/board', status: 200 } as const
    factLog.recordExchange({
      ...{ ...line, exchangeId: exchangeRef, actor: persona, armIdentity: armOf(persona) },
      wireAuthCustody: {
        wireCredentialAtoms: [],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: { kind: 'persona', personaHandle: persona, atomHmacs: [ATOM] },
      },
    })
    recordedIds.add(exchangeRef)
    const exchange = {
      ...{ ...line, finalOrigin: origin, redirectOrigins: [], personaHandle: persona },
      ...{ reqHeaders: {}, respHeaders: { 'content-type': 'application/json' }, setCookies: [] },
      ...{ body: '{"id":1}', bodyBytes: 8, bodyTruncated: false },
      ...{ credentialFingerprint: testCredentialFingerprint(persona), personaSession, ...tags },
    } as unknown as BrokerExchangeResult
    tap.commit({
      url: new URL('/board', origin),
      request: {
        ...{ method: 'GET', resourceType: 'fetch', headers: asRawCallerHeaders({}) },
        body: { kind: 'none' },
      },
      ...{ exchange, wireView: null, exchangeRef, redirectedFrom: null },
      ...{ sentOrder: tap.tick(), doneOrder: tap.tick() },
    })
    return exchangeRef
  }
  /** Each hop as the two views hand it to the kernel. */
  const viewsOf = (id: string) => {
    const ex = state.exchanges.find(e => e.exchangeId === id)
    const fact = roundFactExchanges(core, state).find(f => f.exchangeId === id)
    assert.ok(ex && fact)
    return [fact, roundKernelView(core.evidence, state, () => {})(ex)].map(v => ({
      binding:
        v.wireAuthCustody?.kind === 'projected'
          ? v.wireAuthCustody.custody.hostPersonaBinding.kind
          : v.wireAuthCustody?.kind,
      arm: v.armIdentity?.kind,
      evidenceInvalid: v.evidenceInvalid,
      sessionDoubt: v.sessionDoubt,
    }))
  }
  return { commit, viewsOf, counters, end: () => state.clock.end() }
}
const both = <T>(v: T): T[] => [v, v]
const KEPT = {
  ...{ binding: 'persona', arm: 'attested', evidenceInvalid: undefined, sessionDoubt: undefined },
}
const VOID = { ...KEPT, binding: 'unbound', arm: 'unattested', evidenceInvalid: STALE }

describe('a page hop as the round fact view and the tenancy kernel view read it', () => {
  const roundIn = (t: TestContext) => {
    const round = pageRound()
    t.after(round.end)
    return round
  }
  it('a page hop that meets the refusal voids the hops in the gap, and only those of its persona and origin', t => {
    const { commit, viewsOf, counters } = roundIn(t)
    const before = commit('bob', LIVING(2))
    const inGap = commit('bob', LIVING(5))
    const other = commit('alice', LIVING(5))
    const elsewhere = commit('bob', LIVING(5), {}, 'http://127.0.0.1:10')
    assert.deepEqual(viewsOf(inGap), both(KEPT), 'nothing is known yet')
    const over = { answeredAt: 8, gaps: [{ after: 3, until: 7 }], isOver: true }
    const refused = commit('bob', over, { evidenceInvalid: STALE })
    for (const id of [inGap, refused]) assert.deepEqual(viewsOf(id), both(VOID), id)
    for (const id of [before, other, elsewhere]) assert.deepEqual(viewsOf(id), both(KEPT), id)
    assert.equal(counters.filter(c => c === SESSION_GAP_VOIDED).length, 1)
  })
  it('a page hop a fork refused keeps its doubt', t => {
    const { commit, viewsOf } = roundIn(t)
    const doubted = commit('bob', LIVING(1), { sessionDoubt: true })
    assert.deepEqual(viewsOf(doubted), both({ ...KEPT, sessionDoubt: true }))
  })
  it('control: a living session keeps its persona binding and arm identity', t => {
    const { commit, viewsOf } = roundIn(t)
    const [first, second] = [commit('bob', LIVING(1)), commit('bob', LIVING(2))]
    for (const id of [first, second]) assert.deepEqual(viewsOf(id), both(KEPT), id)
  })
})
