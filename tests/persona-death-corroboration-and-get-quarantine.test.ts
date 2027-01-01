/**
 * Persona session-death attribution through the real broker (in-process `RequestBroker` + real custody + a
 * table-driven app transport, no network): a `2xx` declared shareable across principals (`Cache-Control: public`
 * asset) never proves a session alive — it is neither a liveness template nor a death-corroboration witness — and a
 * corroboration with no credential-dependent witness emits the `death_witness_missing` counter; a confirmed death is
 * attributed response-side to the persona's last exchange of ANY method (logout-style `GET` included) whose
 * `Set-Cookie` cleared / rewrote its carried session cookie, and that route is refused before the wire, while a `GET`
 * leaving those cookies untouched is never blamed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { credentialGeneration } from '../src/server/boundary/auth/persona-auth-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import { PersonaAuthCustody } from '../src/server/boundary/transport/persona-auth-custody.ts'
import type { CustodyExchange } from '../src/server/boundary/transport/persona-auth-custody-types.ts'
import {
  Login,
  loginIn,
  loginMachine,
  On,
  type Suspect,
  suspectOf,
} from '../src/server/boundary/transport/login-machine.ts'
import type {
  CustodyHost,
  LivenessFirstHop,
  LivenessProbeOutcome,
  SessionConcurrencyMode,
} from '../src/server/boundary/transport/persona-custody-host.ts'
import {
  credentialDependentResponse,
  PersonaDeathAttribution,
  sessionCookieEffect,
  type WireSessionCookies,
} from '../src/server/boundary/transport/persona-death-attribution.ts'
import { quarantineSuspect } from '../src/server/boundary/transport/persona-death-blame.ts'
import {
  corroborateDeath,
  livenessOf,
  type SuspectedDeath,
  promoteLiveness,
} from '../src/server/boundary/transport/persona-death-corroboration.ts'
import { PersonaLivenessGate } from '../src/server/boundary/transport/persona-liveness-gate.ts'
import { livenessKey } from '../src/server/boundary/transport/persona-liveness-request.ts'
import { PersonaWitnessStore } from '../src/server/boundary/transport/persona-ok-gets.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import {
  LAB_ORIGIN,
  type LabWireReply,
  type LabWireRequest,
  labPersona,
  labTemplate,
  personaBrokerLab,
  tick,
} from './helpers/persona-broker-lab.ts'

const INTERVAL = PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
/** No session jar on the hop and nothing sent: the carrier's static cookie is the carried value. */
const NO_JAR: WireSessionCookies = { sent: new Map(), jarAdopts: false }
/** The guarded browser hop scope: no session jar binds, the hop carries the persona's vault cookie only. */
const JARLESS = { jarIsolation: 'isolated' } as const
const PUBLIC_ASSET: LabWireReply = {
  status: 200,
  headers: {
    'cache-control': 'public, max-age=31536000, immutable',
    'content-type': 'application/javascript',
  },
  body: 'console.log(1)',
}

/**
 * The app: public assets answer anyone; every other route needs a credential while the session is `alive`, and
 * `paths` override single routes (their own `Set-Cookie`, or a route-local 401).
 */
function app(paths: Readonly<Record<string, (req: LabWireRequest) => LabWireReply>> = {}): {
  alive: boolean
  route: (req: LabWireRequest) => LabWireReply
} {
  const state = {
    alive: true,
    route: (req: LabWireRequest): LabWireReply => {
      if (req.pathname.startsWith('/_next/') || req.pathname.startsWith('/static/'))
        return PUBLIC_ASSET
      if (!(req.cookie || req.authorization) || !state.alive) return { status: 401 }
      return paths[req.pathname]?.(req) ?? { status: 200 }
    },
  }
  return state
}

function lab(t: Parameters<typeof personaBrokerLab>[0], persona: ResolvedPersona, a = app()) {
  return { app: a, ...personaBrokerLab(t, { personas: [persona], route: a.route }) }
}

test('credential dependence follows Cache-Control sharing semantics, never paths or media types', () => {
  assert.equal(credentialDependentResponse(PUBLIC_ASSET.headers ?? {}), false)
  assert.equal(credentialDependentResponse({ 'Cache-Control': 'public, max-age=0' }), false)
  assert.equal(credentialDependentResponse({ 'cache-control': 's-maxage=60' }), false)
  assert.equal(credentialDependentResponse({}), true)
  assert.equal(credentialDependentResponse({ 'cache-control': 'private, max-age=60' }), true)
  assert.equal(credentialDependentResponse({ 'cache-control': 'public', vary: 'Cookie' }), true)
  // An authenticated image download is credential-dependent whatever its media type.
  assert.equal(credentialDependentResponse({ 'content-type': 'image/png' }), true)
})

test('a public static asset 200 never qualifies as a liveness template or death witness', async t => {
  const p = labPersona('m', 'bearer', 'tok_mmmmmmmmmmmm')
  const l = lab(t, p)
  // The asset is the FIRST GET: it must not become the liveness template either.
  assert.equal((await l.send('m', 'GET', '/_next/static/app.js')).status, 200)
  assert.equal((await l.send('m', 'GET', '/api/me')).status, 200)
  await tick()
  l.app.alive = false
  const mark = l.mark()
  assert.equal((await l.send('m', 'GET', '/api/feed')).status, 401)
  assert.deepEqual(
    l.credentialedSince(mark),
    ['/api/feed', '/api/me'],
    'only the credential-dependent liveness template is probed',
  )
  const missing = l.find('broker.persona_auth.death_witness_missing')
  assert.equal(missing?.detail.witnessMissing, 1)
  assert.equal(missing?.detail.shareableRefused, 1)
  assert.equal(l.find('broker.persona_dead')?.detail.livenessTemplate, labTemplate('/api/me'))
  assert.equal(l.count('broker.persona_auth.death_uncorroborated'), 0)
})

test('a credential-dependent GET is a witness: its alive answer keeps the session', async t => {
  const p = labPersona('m', 'bearer', 'tok_mmmmmmmmmmmm')
  const meDead = { on: false }
  const l = lab(
    t,
    p,
    app({
      '/api/me': () => ({ status: meDead.on ? 401 : 200 }),
      '/api/feed': () => ({ status: meDead.on ? 401 : 200 }),
    }),
  )
  await l.send('m', 'GET', '/api/me')
  await l.send('m', 'GET', '/api/projects')
  await tick()
  meDead.on = true
  const mark = l.mark()
  assert.equal((await l.send('m', 'GET', '/api/feed')).status, 401)
  assert.deepEqual(l.credentialedSince(mark), ['/api/feed', '/api/me', '/api/projects'])
  assert.equal(l.count('broker.persona_auth.death_uncorroborated'), 1)
  assert.equal(l.count('broker.persona_auth.death_witness_missing'), 0)
  assert.equal(l.count('broker.persona_dead'), 0)
})

test('sessionCookieEffect: cleared / rewritten carried cookies only', () => {
  const p = labPersona('c', 'cookie', 'sid=s1; theme=x')
  const url = new URL(`${LAB_ORIGIN}/bye`)
  const joined = 'a=1; Path=/, sid=s1; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/'
  const effect = (q: ResolvedPersona, setCookie: string, wire = NO_JAR) =>
    sessionCookieEffect(q, url, { 'set-cookie': setCookie }, wire)
  assert.equal(effect(p, joined), 'cleared')
  assert.equal(effect(p, 'sid=; Path=/'), 'cleared')
  assert.equal(effect(p, 'sid=s2; Path=/'), 'rewritten')
  assert.equal(effect(p, 'sid=s1; Max-Age=600'), null)
  assert.equal(effect(p, 'other=; Max-Age=0'), null)
  const bearer = labPersona('b', 'bearer', 'tok_bbbbbbbbbbbb')
  assert.equal(effect(bearer, 'sid=; Max-Age=0'), null)
  // Compared against the value SENT on the wire (the jar's rotation), never the stale static carrier secret.
  const rotated = { sent: new Map([['sid', 's2']]), jarAdopts: false }
  assert.equal(effect(p, 'sid=s2; Max-Age=600', rotated), null, 'a rolling re-send is untouched')
  assert.equal(effect(p, 'sid=s3; Path=/', rotated), 'rewritten')
  // A rotation the hop's session jar adopts is custody following it, never a kill; a clear still is.
  const jar = { sent: new Map([['sid', 's2']]), jarAdopts: true }
  assert.equal(effect(p, 'sid=s3; Path=/', jar), null)
  assert.equal(effect(p, 'sid=; Max-Age=0', jar), 'cleared')
})

test('a jar-rotated cookie session keeps its liveness evidence and never blames a benign re-issue', async t => {
  // The vault secret stays `sid=s1` while the broker's run-scoped jar carries the rotated value: the server rotates
  // (adopted by the jar), re-issues the live cookie (rolling) and re-seals it (adopted). None is a kill.
  const p = labPersona('c', 'cookie', 'sid=s1')
  const issue = (sid: string) => () => ({
    status: 200,
    headers: { 'set-cookie': `sid=${sid}; Max-Age=600; Path=/` },
  })
  const l = lab(t, p, app({ '/api/me': issue('s2'), '/api/projects': issue('s2') }))
  await l.send('c', 'GET', '/api/me')
  await tick()
  await l.send('c', 'GET', '/api/projects')
  await tick()
  const feed = l.mark()
  await l.send('c', 'GET', '/api/feed', {})
  assert.equal(l.wire[feed]?.cookie, 'sid=s2', 'the jar carries the rotated session')
  await tick()
  l.app.alive = false
  const mark = l.mark()
  assert.equal((await l.send('c', 'GET', '/api/items')).status, 401)
  const probed = l.credentialedSince(mark).slice(1)
  assert.equal(probed[0], '/api/me', 'the rotating first GET is the liveness template')
  assert.ok(probed.includes('/api/feed'), 'a jar-carried GET stays a death-corroboration witness')
  assert.equal(l.count('broker.persona_auth.death_witness_missing'), 0)
  assert.equal(l.count('broker.session_self_brick_quarantined'), 0, 'no benign re-issue is blamed')
  // The degraded fence's next half-open send of the re-issuing route reaches the app: it was never quarantined.
  l.advance(INTERVAL)
  const replay = l.mark()
  await l.send('c', 'GET', '/api/projects')
  assert.deepEqual(l.credentialedSince(replay).slice(0, 1), ['/api/projects'])
})

test('evidence refused for a session-cookie effect is counted on the missing-witness telemetry', async t => {
  const p = labPersona('c', 'cookie', 'sid=s1')
  const rewrite = () => ({ status: 200, headers: { 'set-cookie': 'sid=s9; Path=/' } })
  const l = lab(t, p, app({ '/api/switch': rewrite }))
  await l.send('c', 'GET', '/api/me')
  await tick()
  // A jar-less hop: the rewrite of the carried `sid=s1` is never adopted, so it cannot witness the session.
  await l.send('c', 'GET', '/api/switch', JARLESS)
  await tick()
  l.app.alive = false
  assert.equal((await l.send('c', 'GET', '/api/feed')).status, 401)
  const missing = l.find('broker.persona_auth.death_witness_missing')
  assert.equal(missing?.detail.sessionCookieRefused, 1)
})

test('a GET whose response clears the session cookie is blamed and quarantined', async t => {
  const p = labPersona('c', 'cookie', 'sid=s1')
  const a = app({
    '/account/bye': () => (
      (a.alive = false),
      { status: 200, headers: { 'set-cookie': 'sid=; Max-Age=0; Path=/' } }
    ),
  })
  const l = lab(t, p, a)
  await l.send('c', 'GET', '/api/me')
  await tick()
  assert.equal((await l.send('c', 'GET', '/account/bye')).status, 200)
  await tick()
  // A public asset 200 after the kill proves nothing: it neither clears the suspect nor becomes a witness.
  assert.equal((await l.send('c', 'GET', '/static/app.css')).status, 200)
  await tick()
  const mark = l.mark()
  assert.equal((await l.send('c', 'GET', '/api/feed')).status, 401)
  assert.deepEqual(
    l.credentialedSince(mark),
    ['/api/feed', '/api/me'],
    'the killing GET is never replayed as a witness',
  )
  const q = l.find('broker.session_self_brick_quarantined')
  assert.equal(q?.detail.method, 'GET')
  assert.equal(q?.detail.template, labTemplate('/account/bye'))
  assert.equal(q?.detail.cause, 'session_cookie_cleared')
  const replay = l.mark()
  await assert.rejects(l.send('c', 'GET', '/account/bye'), (e: unknown) => {
    assert.ok(e instanceof BrokerDenied)
    assert.match(e.message, /Quarantined/)
    return true
  })
  assert.deepEqual(l.wire.slice(replay), [], 'refused before the wire')
})

test('a GET that leaves the session cookie untouched is never blamed', async t => {
  const p = labPersona('c', 'cookie', 'sid=s1')
  const untouched = 'theme=dark; Path=/, sid=s1; Max-Age=600; Path=/'
  const l = lab(
    t,
    p,
    app({ '/api/prefs': () => ({ status: 200, headers: { 'set-cookie': untouched } }) }),
  )
  await l.send('c', 'GET', '/api/me')
  await tick()
  await l.send('c', 'GET', '/api/prefs', JARLESS)
  await tick()
  l.app.alive = false
  assert.equal((await l.send('c', 'GET', '/api/feed')).status, 401)
  assert.equal(l.count('broker.persona_dead'), 1)
  assert.equal(l.count('broker.session_self_brick_quarantined'), 0)
  // The degraded fence's next half-open send of the untouched route reaches the app: never quarantined.
  l.advance(INTERVAL)
  const replay = l.mark()
  await l.send('c', 'GET', '/api/prefs', JARLESS)
  assert.deepEqual(l.credentialedSince(replay).slice(0, 1), ['/api/prefs'])
})

test('a credential-dependent success sent after a rewriting GET clears it: the session survived', async t => {
  const p = labPersona('c', 'cookie', 'sid=s1')
  const rotate = () => ({ status: 200, headers: { 'set-cookie': 'sid=s2; Path=/' } })
  const l = lab(t, p, app({ '/api/refresh': rotate }))
  await l.send('c', 'GET', '/api/me')
  await tick()
  await l.send('c', 'GET', '/api/refresh', JARLESS)
  await tick()
  await l.send('c', 'GET', '/api/projects', JARLESS)
  await tick()
  l.app.alive = false
  assert.equal((await l.send('c', 'GET', '/api/feed')).status, 401)
  assert.equal(l.count('broker.persona_dead'), 1)
  assert.equal(l.count('broker.session_self_brick_quarantined'), 0)
})

/** A dead `401` GET of `path` by bearer persona `m` (custody key `run\0m`). */
const deadGet = (path: string): CustodyExchange => ({
  ...{ runKey: 'run', personaKey: 'run\0m', handle: 'm' },
  persona: labPersona('m', 'bearer', 'tok_mmmmmmmmmmmm'),
  ...{ origin: LAB_ORIGIN, pathAndQuery: path, template: path },
  ...{
    method: 'GET',
    mutating: false,
    status: 401,
    startedAt: 50,
    servedGeneration: credentialGeneration(0),
  },
  ...{ wireCookies: NO_JAR, callerAuthHeaders: [], withheldAuthHeaders: [], declared: false },
})

const ORIGIN_KEY = `run\0${LAB_ORIGIN}`

/** A custody host at clock 100 whose persona probes answer `verdict`; every anonymous control answers 401. */
function recordingHost(verdict: 'alive' | 'dead') {
  const events: string[] = []
  const probed: string[] = []
  const host: CustodyHost = {
    probe: async t => (probed.push(t.template), verdict),
    probeAnonymous: async () => ({ status: 401, redirect: null, expiry: null }),
    registerSecret: () => assert.fail('no credential is adopted here'),
    event: kind => void events.push(kind),
    reauthSignal: () => new AbortController().signal,
    callerAborted: () => false,
    now: () => 100,
  }
  return { host, events, probed }
}

test('corroborateDeath: every same-carrier, never-public, other GET of the persona must answer dead', async () => {
  const x = deadGet('/api/feed')
  const liveness = livenessOf(deadGet('/api/me'))
  const PATHS = ['/api/old', '/api/new', '/api/me', '/api/feed', '/api/demoted']
  const run = async (verdict: 'alive' | 'dead', paths: readonly string[]) => {
    const witnesses = new PersonaWitnessStore()
    const ok = (path: string, over: Partial<CustodyExchange> = {}) =>
      witnesses.recordOk({ ...deadGet(path), status: 200, ...over })
    for (const path of paths) ok(path)
    ok('/page', { persona: labPersona('m', 'cookie', 'sid=s1') })
    ok('/api/peer', { personaKey: 'run\0other' })
    const gate = new PersonaLivenessGate()
    const open = async () => ({ status: 200, redirect: null, expiry: null })
    const demoted = livenessOf(deadGet('/api/demoted'))
    await gate.gated(x, demoted, { ...recordingHost(verdict).host, probeAnonymous: open })
    assert.equal(gate.isPublic('run\0m', demoted), true)

    const h = recordingHost(verdict)
    const lastAliveProbeAt = new Map<string, number>()
    const templates = new Map([['run\0m', liveness]])
    const stores = {
      ...{ liveness: templates, witnesses, lastAliveProbeAt, gate },
      attribution: new PersonaDeathAttribution(),
    }
    const suspected = { liveness, verdict: 'dead' } as const
    const decision = await corroborateDeath(stores, x, suspected, 'every_page', h.host)
    const dead = decision.kind === 'dead'
    const aliveAt = lastAliveProbeAt.get('run\0m')
    const template = templates.get('run\0m')?.template
    const refused = witnesses
      .candidatesFor('run\0m')
      .flatMap(w => (w.status === 'refused' ? [w.template.template] : []))
    return { dead, probed: h.probed, events: h.events, aliveAt, template, refused }
  }
  assert.deepEqual(await run('alive', PATHS), {
    ...{ dead: false, probed: ['/api/new'], aliveAt: 100, template: '/api/new' },
    ...{ events: ['broker.persona_auth.death_uncorroborated'], refused: ['/api/me'] },
  })
  assert.deepEqual(await run('dead', PATHS), {
    ...{ dead: true, probed: ['/api/new', '/api/old'], aliveAt: undefined, events: [] },
    ...{ template: '/api/me', refused: ['/api/me', '/api/new', '/api/old'] },
  })
  assert.deepEqual(await run('alive', []), {
    ...{ dead: true, probed: [], aliveAt: undefined, template: '/api/me', refused: [] },
    events: ['broker.persona_auth.death_witness_missing'],
  })
})

for (const sessionEnds of [false, true])
  test(`the page a re-probe healed keeps its own carrier; the session ${sessionEnds ? 'ends: dead' : 'lives: alive'}`, async t => {
    const refused = new Set(['/api/secret'])
    const answer = (path: string) => () => ({ status: refused.has(path) ? 401 : 200 })
    const jar = () => ({ status: 200, headers: { 'set-cookie': 'sid=s1; Path=/' } })
    const l = lab(
      t,
      labPersona('m', 'bearer', 'tok_mmmmmmmmmmmm'),
      app({
        ...{ '/api/jar': jar, '/api/secret': answer('/api/secret') },
        '/api/feed': answer('/api/feed'),
      }),
    )
    // `/api/me` is witnessed on the bearer alone, before the session jar holds any cookie.
    for (const path of ['/api/me', '/api/jar']) await l.send('m', 'GET', path)
    await tick()
    l.app.alive = false
    await l.send('m', 'GET', '/api/me')
    assert.equal(l.count('broker.persona_dead'), 1)
    l.app.alive = true
    l.advance(INTERVAL + 1)
    const heal = l.mark()
    await l.send('m', 'GET', '/api/secret')
    assert.ok(l.wire[heal]?.cookie, 'the healing exchange carries the jar cookie too')
    await tick()

    assert.equal((await l.send('m', 'GET', '/api/feed', JARLESS)).status, 200)
    await tick()
    refused.add('/api/feed')
    l.app.alive = !sessionEnds
    const mark = l.mark()
    assert.equal((await l.send('m', 'GET', '/api/feed', JARLESS)).status, 401)
    const lastAsked = sessionEnds ? ['/api/jar'] : []
    assert.deepEqual(l.credentialedSince(mark), ['/api/feed', '/api/me', ...lastAsked])
    assert.equal(l.count('broker.persona_dead'), sessionEnds ? 2 : 1)
  })

/** `count` witnessed pages (`/p0` the oldest), asked over a host whose persona probes answer `verdictOf`. */
async function walk(
  count: number,
  verdictOf: (path: string) => LivenessProbeOutcome,
  callerAborted: () => boolean = () => false,
) {
  const x = deadGet('/api/feed')
  const witnesses = new PersonaWitnessStore()
  for (let i = 0; i < count; i++) witnesses.recordOk({ ...deadGet(`/p${i}`), status: 200 })
  const waves: string[][] = []
  let open: string[] | null = null
  const { host, events } = recordingHost('dead')
  const probe: CustodyHost['probe'] = async t => {
    if (open === null) waves.push((open = []))
    open.push(t.template)
    await new Promise(resolve => setImmediate(resolve))
    open = null
    return verdictOf(t.template)
  }
  const templates = new Map([['run\0m', livenessOf(x)]])
  const stores = {
    ...{ liveness: templates, witnesses, lastAliveProbeAt: new Map<string, number>() },
    ...{ gate: new PersonaLivenessGate(), attribution: new PersonaDeathAttribution() },
  }
  const suspected = { liveness: livenessOf(x), verdict: 'dead' } as const
  const probing = { ...host, probe, callerAborted }
  const decision = await corroborateDeath(stores, x, suspected, 'every_page', probing)
  const dead = decision.kind === 'dead'
  const refused = witnesses.candidatesFor('run\0m').filter(w => w.status === 'refused').length
  const template = templates.get('run\0m')?.template
  return { dead, waves, widths: waves.map(w => w.length), events, refused, template }
}

test('corroborateDeath asks one witness, then doubling waves, and every witness before a death', async () => {
  const live = await walk(10, () => 'alive')
  assert.deepEqual([live.dead, live.waves, live.template], [false, [['/p9']], '/p9'])

  const ended = await walk(300, () => 'dead')
  assert.deepEqual([ended.dead, ended.refused, ended.events], [true, 300, []])
  assert.deepEqual(ended.widths, [1, 1, 2, 4, 8, 16, ...Array<number>(8).fill(32), 12])

  // The fourth wave asks /p5 .. /p2: the first live one in priority order wins, the dead ones are all refused.
  const mixed = await walk(10, path => (['/p5', '/p3'].includes(path) ? 'alive' : 'dead'))
  assert.deepEqual([mixed.dead, mixed.template, mixed.refused], [false, '/p5', 6])
  assert.deepEqual(mixed.widths, [1, 1, 2, 4])
})

test('a caller that gives up mid-walk proves neither a death nor a live session', async () => {
  const run = (late: LivenessProbeOutcome) => {
    let aborted = false
    const verdictOf = (path: string) => {
      if (path === '/p9' || path === '/p8') return 'dead'
      aborted = true
      return path === '/p6' ? late : 'inconclusive'
    }
    return walk(10, verdictOf, () => aborted)
  }
  const cut = await run('inconclusive')
  assert.deepEqual([cut.dead, cut.widths, cut.refused], [false, [1, 1, 2], 2])
  assert.deepEqual(cut.events, ['broker.persona_auth.death_corroboration_aborted'])
  // An answer that did arrive still counts.
  const answered = await run('alive')
  assert.deepEqual([answered.dead, answered.template], [false, '/p6'])
  assert.deepEqual(answered.events, ['broker.persona_auth.death_uncorroborated'])
  // Without an abort, an inconclusive answer keeps the session as before.
  const unclear = await walk(10, () => 'inconclusive')
  assert.deepEqual([unclear.dead, unclear.widths], [false, [1]])
  assert.deepEqual(unclear.events, ['broker.persona_auth.death_uncorroborated'])
})

/** Two walks over the same five pages: the first is cut short after /p4 and /p3 answered, `between` runs, then the second. */
async function resumedWalk(
  verdictOf: (path: string) => LivenessProbeOutcome,
  between: (witnesses: PersonaWitnessStore) => void = () => {},
) {
  const x = deadGet('/api/feed')
  const witnesses = new PersonaWitnessStore()
  for (let i = 0; i < 5; i++) witnesses.recordOk({ ...deadGet(`/p${i}`), status: 200 })
  const { host, events } = recordingHost('dead')
  const stores = {
    ...{ liveness: new Map([['run\0m', livenessOf(x)]]), witnesses },
    ...{ lastAliveProbeAt: new Map<string, number>(), gate: new PersonaLivenessGate() },
    attribution: new PersonaDeathAttribution(),
  }
  let cut = false
  const suspected = { liveness: livenessOf(x), verdict: 'dead' } as const
  const first = await corroborateDeath(stores, x, suspected, 'every_page', {
    ...host,
    callerAborted: () => cut,
    probe: async t => {
      cut ||= !['/p4', '/p3'].includes(t.template)
      return cut ? 'inconclusive' : verdictOf(t.template)
    },
  })
  assert.deepEqual(first, { kind: 'kept' })
  between(witnesses)
  const remembered = witnesses
    .candidatesFor('run\0m')
    .filter(w => witnesses.walkOutcomeOf('run\0m', livenessKey('run\0m', w.template)))
    .map(w => w.template.template)
    .sort()
  const asked: string[] = []
  const probe: CustodyHost['probe'] = async t => (asked.push(t.template), verdictOf(t.template))
  const again = await corroborateDeath(stores, x, suspected, 'every_page', { ...host, probe })
  const dead = again.kind === 'dead'
  const left = witnesses
    .candidatesFor('run\0m')
    .filter(w => witnesses.walkOutcomeOf('run\0m', livenessKey('run\0m', w.template)))
  assert.deepEqual(left, [], 'a finished walk leaves no progress behind')
  return { dead, remembered, asked, events }
}

test('a walk cut short resumes with the pages still open, then asks the others again, and restarts once the persona showed life', async () => {
  // The three pages still open first, then the two the first walk asked: they may have healed since.
  const resumed = ['/p2', '/p1', '/p0', '/p4', '/p3']
  const ended = await resumedWalk(() => 'dead')
  assert.deepEqual([ended.dead, ended.asked], [true, resumed])
  assert.deepEqual(ended.remembered, ['/p3', '/p4'])
  // A page of the first walk that is dead again counts when every page left answers as signed out, and the reverse.
  const deadFirst = await resumedWalk(p => (p === '/p4' ? 'dead' : 'as_signed_out'))
  assert.deepEqual([deadFirst.dead, deadFirst.asked], [true, resumed])
  const undecided = await resumedWalk(() => 'as_signed_out')
  assert.deepEqual([undecided.dead, undecided.asked], [false, resumed])
  assert.deepEqual(undecided.events, [
    'broker.persona_auth.death_corroboration_aborted',
    'broker.persona_auth.death_uncorroborated',
  ])
  const stillLive = await resumedWalk(p => (p === '/p0' ? 'alive' : 'dead'))
  assert.equal(stillLive.dead, false)

  const p4 = { ...deadGet('/p4'), status: 200 }
  for (const showLife of [
    (w: PersonaWitnessStore) => void w.recordOk(p4),
    (w: PersonaWitnessStore) => w.markOk(livenessKey('run\0m', p4)),
    (w: PersonaWitnessStore) => w.clearWalk('run\0m'),
  ]) {
    const restarted = await resumedWalk(() => 'dead', showLife)
    assert.deepEqual(restarted.remembered, [])
    assert.deepEqual(restarted.asked.sort(), ['/p0', '/p1', '/p2', '/p3', '/p4'])
  }
  // Another persona's life says nothing about this one.
  const peer = { ...p4, personaKey: 'run\0mm' }
  const other = await resumedWalk(
    () => 'dead',
    w => void w.recordOk(peer),
  )
  assert.deepEqual([other.remembered, other.asked], [['/p3', '/p4'], resumed])
  const disposed = await resumedWalk(
    () => 'dead',
    w => w.disposeRun('run'),
  )
  assert.deepEqual(disposed.asked, [])
})

test('the custody forgets an unfinished walk on a heal, a 2xx of any method and a live template probe', async () => {
  const p0 = deadGet('/p0')
  const key = livenessKey('run\0m', p0)
  const reply = { headers: {}, body: '{}', mediaType: 'application/json' }
  const known = async (then: (c: PersonaAuthCustody, host: CustodyHost) => unknown) => {
    const custody = new PersonaAuthCustody()
    const { host } = recordingHost('alive')
    custody.observe({ ...p0, status: 200 }, reply, host)
    custody.witnesses.recordWalkOutcome('run\0m', key, 'dead')
    await then(custody, host)
    return custody.witnesses.walkOutcomeOf('run\0m', key)?.verdict
  }
  const post = { ...deadGet('/save'), method: 'POST', mutating: true }
  assert.equal(await known(() => {}), 'dead')
  assert.equal(await known((c, host) => c.observe(post, reply, host)), 'dead')
  assert.equal(
    await known((c, host) => c.observe({ ...post, status: 200 }, reply, host)),
    undefined,
  )
  assert.equal(await known((c, host) => c.noteRotated(p0, null, host)), undefined)
  const refused = deadGet('/admin')
  const recover = (c: PersonaAuthCustody, host: CustodyHost) =>
    c.recover(refused, 'http_401', undefined, undefined, false, () => {}, host)
  assert.equal(await known(recover), undefined)
})

for (const { name, pages, survivor, deaths } of [
  {
    name: '80 refused pages and one that still answers: alive',
    pages: 80,
    survivor: true,
    deaths: 0,
  },
  { name: '100 refused pages: dead', pages: 100, survivor: false, deaths: 1 },
])
  /**
   * Every answer takes 40 ms, so asking one page after another would outlast the caller's 5 s. The broker clock moves on
   * with each request: this isolates round trips from the per-origin request rate, which waves cannot raise.
   */
  test(`${name}, decided before the caller gives up`, async t => {
    let refusing = false
    const l = personaBrokerLab(t, {
      personas: [labPersona('m', 'cookie', 'sid=live')],
      route: async ({ cookie, pathAndQuery }) => {
        l.advance(1_000)
        if (refusing) await new Promise(resolve => setTimeout(resolve, 40))
        const open = !refusing || (survivor && pathAndQuery === '/survivor')
        return { status: cookie === 'sid=live' && open ? 200 : 401 }
      },
    })
    // The survivor is the oldest page, so it is asked last.
    if (survivor) await l.send('m', 'GET', '/survivor')
    for (let i = 0; i < pages; i++) assert.equal((await l.send('m', 'GET', `/p${i}`)).status, 200)
    await tick()
    refusing = true
    const mark = l.mark()
    assert.equal((await l.send('m', 'GET', '/p0')).status, 401)
    const asked = new Set(l.credentialedSince(mark))
    assert.equal(l.count('broker.persona_dead'), deaths)
    assert.equal(asked.size, survivor ? pages + 1 : pages, 'every witness was asked')
    assert.equal(l.count('broker.persona_auth.death_corroboration_aborted'), 0)
    const kept = l.find('broker.persona_auth.death_uncorroborated')?.detail
    assert.equal(kept?.corroboration, survivor ? labTemplate('/survivor') : undefined)
  })

test('promoteLiveness: the refused GET supersedes the template, a repeat promotion is silent', () => {
  const { host, events } = recordingHost('dead')
  const liveness = new Map([['run\0m', livenessOf(deadGet('/api/me'))]])
  promoteLiveness(liveness, deadGet('/api/feed'), host)
  promoteLiveness(liveness, deadGet('/api/feed'), host)
  assert.equal(liveness.get('run\0m')?.template, '/api/feed')
  assert.deepEqual(events, ['broker.persona_liveness_template_promoted'])
})

/** A login with one suspect. */
const loginSuspecting = (suspect: Suspect): Login => {
  const step = loginMachine.decide(Login.SigningIn(), On.Suspected({ suspect }))
  return typeof step === 'object' && 'to' in step ? step.to : assert.fail()
}

test('quarantineSuspect: the newest mutation on the origin is blamed unless a sibling re-mint evicted the session', () => {
  const suspect = (handle: string, at: number): Suspect => ({
    by: 'write',
    ...{ personaKey: `run\0${handle}`, handle, method: 'POST', template: `/api/${handle}` },
    ...{ at, pathname: `/api/${handle}`, exchangeSeq: at },
  })
  const run = (o: {
    ownAt: number
    peerAt: number
    mode: SessionConcurrencyMode
    mintAt: number
  }) => {
    const { host, events } = recordingHost('dead')
    const own = suspect('m', o.ownAt)
    const peer = suspect('peer', o.peerAt)
    const logins = new Map([own, peer].map(s => [s.personaKey, loginSuspecting(s)]))
    const originSuspects = new Map([[ORIGIN_KEY, peer]])
    const quarantined = new Set<string>()
    const stores = {
      ...{ originSuspects, quarantined, attribution: new PersonaDeathAttribution() },
      login: loginIn(logins.get('run\0m') ?? assert.fail()),
      heard: (s: Suspect) => {
        const step = loginMachine.decide(
          logins.get(s.personaKey) ?? assert.fail(),
          On.Blamed({ suspect: s }),
        )
        logins.set(s.personaKey, typeof step === 'object' && 'to' in step ? step.to : assert.fail())
      },
      lastOkSentAt: new Map([['run\0m', 10]]),
      siblingMintAt: new Map([['run\0m', o.mintAt]]),
      concurrency: new Map([['run\0m', o.mode]]),
    }
    quarantineSuspect(stores, deadGet('/api/feed'), livenessOf(deadGet('/api/me')), host)
    return {
      quarantined: [...quarantined],
      left: [
        ...[...logins]
          .filter(([, login]) => suspectOf(loginIn(login), 'write'))
          .map(([key]) => key),
        ...originSuspects.keys(),
      ],
      events,
    }
  }
  const concurrent = { kind: 'concurrent', probedAt: 1 } as const
  const single = { kind: 'single_session', probedAt: 1 } as const
  const bricked = ['broker.session_self_brick_quarantined']
  assert.deepEqual(run({ ownAt: 20, peerAt: 30, mode: concurrent, mintAt: 40 }), {
    ...{ quarantined: ['run\0peer\0POST\0/api/peer'], left: ['run\0m'], events: bricked },
  })
  assert.deepEqual(run({ ownAt: 30, peerAt: 30, mode: single, mintAt: 29 }), {
    ...{ quarantined: ['run\0m\0POST\0/api/m'], left: ['run\0peer', ORIGIN_KEY], events: bricked },
  })
  // A peer mutation no newer than the persona's last success is not blamed over the persona's own.
  assert.deepEqual(run({ ownAt: 5, peerAt: 10, mode: concurrent, mintAt: 0 }).quarantined, [
    'run\0m\0POST\0/api/m',
  ])
  assert.deepEqual(run({ ownAt: 20, peerAt: 5, mode: single, mintAt: 20 }), {
    ...{ quarantined: [], left: ['run\0peer', ORIGIN_KEY] },
    events: ['broker.persona_session_evicted_by_sibling_mint'],
  })
})

test('quarantineSuspect: a bearer death with no recorded suspect blames the newest 2xx mutation of its scope', () => {
  const { host, events } = recordingHost('dead')
  const attribution = new PersonaDeathAttribution()
  const revoke = { ...deadGet('/api/keys'), method: 'POST', mutating: true, status: 200 }
  attribution.observe(revoke, {}, host)
  const quarantined = new Set<string>()
  const login = loginIn(Login.SigningIn())
  const none = {
    login,
    heard: () => assert.fail(),
    originSuspects: new Map(),
    concurrency: new Map(),
  }
  const clocks = { lastOkSentAt: new Map([['run\0m', 10]]), siblingMintAt: new Map() }
  const stores = { ...none, ...clocks, quarantined, attribution }
  quarantineSuspect(stores, deadGet('/api/feed'), livenessOf(deadGet('/api/me')), host)
  assert.deepEqual([...quarantined], ['run\0m\0POST\0/api/keys'])
  assert.deepEqual(events, [
    'broker.persona_credential_died',
    'broker.session_self_brick_quarantined',
  ])
})

test('a page whose signed-out control was throttled, down or unanswered is skipped, never remembered as gated', async () => {
  const x = deadGet('/api/feed')
  const down = (status: number) => ({ status, redirect: null, expiry: null })
  const itself: SuspectedDeath = { liveness: livenessOf(x), verdict: 'dead' }
  const run = async (
    first: LivenessFirstHop | null,
    downPages: readonly string[],
    suspected = itself,
  ) => {
    const witnesses = new PersonaWitnessStore()
    for (const path of ['/p0', '/p1']) witnesses.recordOk({ ...deadGet(path), status: 200 })
    const stores = {
      ...{ liveness: new Map([['run\0m', livenessOf(x)]]), witnesses },
      ...{ lastAliveProbeAt: new Map<string, number>(), gate: new PersonaLivenessGate() },
      attribution: new PersonaDeathAttribution(),
    }
    const h = recordingHost('dead')
    const probeAnonymous: CustodyHost['probeAnonymous'] = async t =>
      downPages.includes(t.template) ? first : h.host.probeAnonymous(t)
    const throttled = { ...h.host, probeAnonymous }
    const during = await corroborateDeath(stores, x, suspected, 'every_page', throttled)
    const asked = [...h.probed]
    const after = await corroborateDeath(stores, x, suspected, 'every_page', h.host)
    const askedAfter = h.probed.length - asked.length
    return { during: during.kind, asked, events: h.events, after: after.kind, askedAfter }
  }
  for (const first of [...[429, 502, 503, 504].map(down), null]) {
    // Undecided, no persona request and no "no witness" report; once the server recovers, the same pages decide.
    assert.deepEqual(await run(first, ['/p0', '/p1']), {
      ...{ during: 'no_say', asked: [], events: [], after: 'dead', askedAfter: 2 },
    })
    // Twin: one page down never hides the death the other page proves.
    assert.deepEqual(await run(first, ['/p1']), {
      ...{ during: 'dead', asked: ['/p0'], events: [], after: 'dead', askedAfter: 2 },
    })
  }
  // A dead template asked beside the refused page confirms the death alone; one that has no say confirms nothing.
  const template = livenessOf(deadGet('/api/me'))
  const beside = await run(down(503), ['/p0', '/p1'], { liveness: template, verdict: 'dead' })
  assert.deepEqual([beside.during, beside.asked], ['dead', []])
  const mute = await run(down(503), ['/p0', '/p1'], {
    liveness: template,
    verdict: 'as_signed_out',
  })
  assert.deepEqual([mute.during, mute.asked, mute.after], ['no_say', [], 'dead'])
  // A public page is no witness at all: with nothing else to ask, the death stands and is reported as unwitnessed.
  const open = await run(down(200), ['/p0', '/p1'])
  assert.deepEqual([open.during, open.asked], ['dead', []])
  assert.ok(open.events.includes('broker.persona_auth.death_witness_missing'))
})
