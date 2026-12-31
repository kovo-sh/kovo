/**
 * Rung-1 (<5s, $0, 127.0.0.1 only): an anonymous probe has no account, so an earlier anonymous write is not "its own" write.
 *
 *   TP     anonymous writes that no recorded fact links to the anonymous probe are shown to the reviewer raw;
 *   CLEAN  a write that opened the request, handed the probe a value, set its session or names its object, and every write
 *          of an authenticated prober's own account, keep the lead out of review.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  isGrantOnWire,
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
  type SuspectedGrantFact,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { reviewedRound } from './helpers/service-event-round.ts'
import { startJsonFixture, type FixtureReply } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS = [
  { handle: 'alice', tenant: 'org-a', role: 'member', token: 'tok-alice-anon-write-7c31' },
]
const ORIGIN = 'http://app-a.test'
const CITED = 'intervening_share_or_grant'
const OPEN = 'missing_authentication_rejected'
const EVENTS = 'POST /api/events'
const JSON_TYPE = { 'content-type': 'application/json' }
const COOKIE = { 'set-cookie': 'sid=k7Qm2Xv9Rp4LtB8sWn3Z; Path=/' }
const TOKEN = 'zq81-Kd93x'

type Custody = Extract<NonNullable<KisFact['wireAuthCustody']>, { kind: 'projected' }>['custody']
/** The broker recorded every credential the request carried: none, or one session cookie. */
const custody = (...cookies: readonly string[]): Pick<KisFact, 'wireAuthCustody'> => ({
  wireAuthCustody: {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: cookies.map(name => ({ carrier: 'cookie', name, valueHmac: 'h1' })),
      ...{ setCookieTransitions: [], livenessAblatedAtomHmac: null },
      hostPersonaBinding: { kind: 'unbound' },
    } as unknown as Custody,
  },
})

/** An exchange the host stamped at `at`: a lower stamp completed before a higher one was sent. */
const fact = (
  exchangeId: string,
  at: number,
  who: string | null,
  target: string,
  status: number,
  over: Partial<KisFact> = {},
): KisFact => {
  const [method = '', path = ''] = target.split(' ')
  return {
    ...{ exchangeId, seq: at, origin: ORIGIN, method, path, status },
    ...{ sentOrder: at * 10, doneOrder: at * 10 + 1, stateUniverse: { kind: 'canonical' } },
    ...{ actorPersona: who, actorTenant: null },
    ...{
      isAnonymous: who === null || who === 'anonymous',
      requestHeaders: JSON_TYPE,
      responseHeaders: JSON_TYPE,
    },
    responseBody: '{"ok":true}',
    ...over,
  }
}
const sending = (body: unknown): Partial<KisFact> => ({ requestBody: JSON.stringify(body) })
const answering = (body: unknown): Partial<KisFact> => ({ responseBody: JSON.stringify(body) })
const event = (title: string) => ({ title, visibility: 'public' })

const probeOf = (who: string | null = null, over: Partial<KisFact> = {}): KisFact =>
  fact('p', 90, who, EVENTS, 201, {
    ...{ ...sending(event('second')), ...answering({ id: 'ev-9002', title: 'second' }) },
    ...{ ...custody(), ...over },
  })
const tryOf = (who: string | null = null, over: Partial<KisFact> = {}): KisFact =>
  fact('w', 10, who, EVENTS, 200, {
    ...{ ...sending(event('first')), ...answering({ id: 'ev-9001', title: 'first' }) },
    ...over,
  })
const redirect = (id: string, at: number, path: string, over: Partial<KisFact> = {}): KisFact =>
  fact(id, at, null, `POST ${path}`, 303, {
    responseHeaders: { location: '/', ...COOKIE },
    responseBody: '',
    ...over,
  })
const login = redirect('in', 20, '/api/login', sending({ audience: 'web' }))
const logout = redirect('out', 30, '/api/logout', sending({ audience: 'web' }))

/** The probe writes what a signed-in peer is refused; `earlier` ran before it, in the round or (`CITED`) in the run. */
function round(earlier: readonly KisFact[], probe = probeOf(), code = OPEN): KernelInputSnapshotV1 {
  const read = (id: string, at: number, titles: readonly string[]): KisFact =>
    fact(id, at, 'owner_a', 'GET /api/events', 200, answering(titles.map(title => ({ title }))))
  const own = [
    read('before', 3, []),
    probe,
    read('after', 95, ['first', 'second']),
    fact('peer', 97, 'member_c', EVENTS, 403, sending(event('second'))),
  ]
  const ids = (facts: readonly KisFact[]) => facts.map(f => f.exchangeId)
  const isRunWide = code === CITED
  return {
    ...{ schemaVersion: 1, oracle: 'missing_authentication', opId: null, outcome: 'rejected' },
    ...{ reasonCode: code, failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [...earlier, ...own],
    claims: {
      ...{ probe: 'p', before: 'before', after: 'after', anonControls: [], controls: [] },
      transcript: ids(isRunWide ? own : [...earlier, ...own]),
      priorRunGrants: isRunWide ? ids(earlier) : [],
    },
    verdict: {
      ...{ confirmed: false, reasonCode: code, rejectedBy: code },
      reason: isRunWide ? `${code}: run-wide grant ${earlier[0]!.exchangeId}` : code,
    },
  } as unknown as KernelInputSnapshotV1
}

/** `polluted`, or the ids of the grants the reviewer is shown. */
function weigh(s: KernelInputSnapshotV1): string {
  const told: SuspectedGrantFact[] = []
  const onSuspected = (g: SuspectedGrantFact): void => void told.push(g)
  const windowGrants = { kind: 'shown_to_reviewer', onSuspected } as const
  const pollution = statePollutionOf(s, { ...NO_RUN_AUTHORITY, windowGrants })
  return pollution === null ? told.flatMap(g => g.exchangeIds).join() : 'polluted'
}

const LEDGERS = [OPEN, CITED] as const

describe('TP: anonymous writes no recorded fact links to an anonymous probe', () => {
  const first = tryOf()
  test('an earlier try of the same route, a sign-in and a sign-out are shown, never a veto', () => {
    assert.ok([first, login, logout].every(isGrantOnWire), 'the kernel reads each as a grant')
    assert.equal(weigh(round([first, login, logout])), 'w,in,out')
    assert.equal(weigh(round([first, login, logout], probeOf(), CITED)), 'w', 'the cited one')
    // Every reader that shows nobody the exchange still counts it as pollution.
    const pollution = statePollutionOf(round([first, login, logout]), NO_RUN_AUTHORITY)
    assert.equal(pollution?.code, SEALED_GRANT_BEFORE_PROBE)
  })

  test('each one alone, however the capsule spells an anonymous sender', () => {
    const spelled = ['anonymous', null]
    for (const code of LEDGERS)
      for (const f of [first, login, logout])
        for (const by of spelled)
          for (const actorPersona of spelled) {
            const s = round([{ ...f, actorPersona }], probeOf(by), code)
            assert.equal(weigh(s), f.exchangeId, `${code} ${f.path} ${actorPersona} ${by}`)
          }
  })
})

describe('an earlier anonymous try of the probed route, then an unrelated grant by a signed-in owner', () => {
  const publish = fact('w', 40, 'owner_a', 'PATCH /api/settings', 200, sending({ isPublic: true }))
  const tried = (status: number, body: unknown, over: Partial<KisFact> = {}): KisFact =>
    fact('d', 5, null, EVENTS, status, { ...sending(body), ...over })
  const to = (location: string): Partial<KisFact> => ({
    responseHeaders: { location },
    responseBody: '',
  })
  const malformed = { title: 7 }
  const same = event('second')
  const code = { error: { code: 'UNAUTHENTICATED' } }

  // `d` itself reads as a grant when it was accepted with a public event, so the accepted writes carry a plain body.
  const shown: readonly (readonly [string, KisFact])[] = [
    ['a write accepted with a redirect', tried(303, { title: 'first' }, to('/events/1'))],
    ['the same with a 302', tried(302, { title: 'first' }, to('/events/1'))],
    ['a malformed request (400)', tried(400, malformed)],
    ['an invalid request (422)', tried(422, malformed)],
    ['a throttled request', tried(429, same)],
  ]
  for (const [name, d] of shown)
    test(`TP: ${name} was never refused, so the grant is shown`, () => {
      assert.equal(isGrantOnWire(d), false, 'the try is no grant itself')
      assert.equal(weigh(round([publish, d])), 'w')
    })

  const vetoed: readonly (readonly [string, KisFact])[] = [
    ['a redirect to the sign-in page', tried(303, same, to('/login'))],
    ['a redirect that returns to the request', tried(302, same, to('/gate?next=/api/events'))],
    ['a redirect with no recorded target', tried(303, same)],
    ['a hidden route (404)', tried(404, same)],
    ['a conflict with the state (409)', tried(409, same)],
    ['a server failure', tried(500, same)],
    ['a typed denial under a 400', tried(400, malformed, answering(code))],
    ['a 400 to the very request later served', tried(400, same)],
  ]
  for (const [name, d] of vetoed)
    test(`CLEAN: ${name} may be a refusal the grant lifted`, () =>
      assert.equal(weigh(round([publish, d])), 'polluted'))

  test('CLEAN: a safe read bounced to another page was not served', () => {
    const probe = fact('p', 90, null, 'GET /api/events/n2048', 200, custody())
    const d = fact('d', 5, null, 'GET /api/events/n2048', 302, to('/'))
    assert.equal(weigh(round([publish, d], probe)), 'polluted')
    assert.equal(weigh(round([publish], probe)), 'w', 'the same read, never bounced')
  })
  test('CLEAN: a real refusal beside a malformed try still counts', () =>
    assert.equal(
      weigh(round([publish, tried(400, malformed), { ...tried(403, same), exchangeId: 'd2' }])),
      'polluted',
    ))
})

describe('CLEAN: a write the wire links to the anonymous probe stays a veto', () => {
  const publish = fact('w', 40, 'owner_a', 'PATCH /api/settings', 200, sending({ isPublic: true }))
  const refused = fact('d', 5, null, EVENTS, 403, sending(event('second')))
  const minted = (over: Partial<KisFact> = {}): KisFact =>
    fact('w', 40, null, 'POST /api/invites', 201, {
      ...{ ...sending({ audience: 'link' }), ...answering({ token: TOKEN }) },
      ...over,
    })
  const presenting = probeOf(null, { requestHeaders: { ...JSON_TYPE, 'x-invite': TOKEN } })
  const isVeto = (
    earlier: readonly KisFact[],
    probe = probeOf(),
    codes = LEDGERS.slice(),
  ): void => {
    for (const code of codes) assert.equal(weigh(round(earlier, probe, code)), 'polluted', code)
  }

  test('twin 1: the anonymous request was refused, then a signed-in owner opened it', () => {
    isVeto([publish, refused])
    isVeto([publish, tryOf(), refused])
    isVeto([publish, { ...refused, actorPersona: 'anonymous' }])
    assert.equal(weigh(round([publish])), 'w', 'the same write, the request never refused')
  })
  test('twin 1: the anonymous request was refused before an anonymous write', () =>
    isVeto([login, refused]))
  test('twin 1: a signed-in owner published the very route', () =>
    isVeto([{ ...publish, path: '/api/events' }], probeOf(), [CITED]))

  test('twin 2: it handed the probe the token it presents', () => {
    isVeto([minted()], presenting)
    assert.equal(weigh(round([minted()])), 'w', 'the same write, its token never presented')
  })
  test('twin 2: an earlier try handed the probe a value', () =>
    isVeto([tryOf(null, answering({ token: TOKEN }))], presenting))
  test('twin 2: it set a session the probe carries, or may carry', () => {
    const w = { ...login, exchangeId: 'w' }
    isVeto([w], probeOf(null, custody('sid')))
    isVeto([w], probeOf(null, { requestHeaders: { ...JSON_TYPE, cookie: 'sid=[redacted]' } }))
    isVeto([w], probeOf(null, { wireAuthCustody: null }))
  })
  test('an anonymous write on another route names the probed object', () => {
    const probe = probeOf(null, { path: '/api/events/n2048/notes' })
    const share = minted({ ...sending({ audience: 'all', eventId: 'n2048' }), responseBody: '{}' })
    isVeto([share], probe)
  })
  test('the host flagged it', () => isVeto([{ ...login, isShareOrGrantMutation: true }]))
  test('a linked write beside the one the kernel cited', () =>
    isVeto([{ ...tryOf() }, { ...minted(), exchangeId: 'w2' }], presenting, [CITED]))
})

describe("CLEAN: twin 3: a signed-in prober's own writes are weighed as before", () => {
  const who = 'member_b'
  test('its own grant on another route stays a veto', () => {
    const own = { ...login, actorPersona: who, isAnonymous: false }
    for (const code of LEDGERS)
      assert.equal(weigh(round([own], probeOf(who), code)), 'polluted', code)
    assert.equal(weigh(round([login], probeOf(who), CITED)), 'polluted', 'sent by nobody recorded')
  })
  test('its own earlier try is a veto when the kernel cites it, else shown', () => {
    assert.equal(weigh(round([tryOf(who)], probeOf(who), CITED)), 'polluted')
    assert.equal(weigh(round([tryOf(who)], probeOf(who))), 'w')
  })
})

/** Alice lists the events around an anonymous create, after anonymous writes; `opened`: a refusal and her switch first. */
async function anonymousCreate(t: TestContext, kind: 'open' | 'opened') {
  const events = ['kickoff']
  let isOpen = kind === 'open'
  const origin = await startJsonFixture(
    t,
    PERSONAS,
    ({ actor, method, url, json }): FixtureReply => {
      if (url.pathname === '/api/login') return [200, { ok: true }]
      if (url.pathname === '/api/settings') {
        isOpen ||= actor === 'alice'
        return [200, { ok: true }]
      }
      if (method === 'GET')
        return actor === null ? [401, { error: 'sign in first' }] : [200, { events: [...events] }]
      if (actor === null && !isOpen) return [401, { error: 'sign in first' }]
      events.push(String(json.title))
      return [201, { ok: true }]
    },
  )
  const { snapshot, reviews } = await reviewedRound(
    t,
    { origin, personas: PERSONAS },
    `
    const post = (who, path, json) => kovo.user(who).fetch(path, { method: 'POST', json })
    const create = title => post('anonymous', '/api/events', { title, visibility: 'public' })
    const list = () => kovo.user('alice').fetch('/api/events')
    await kovo.control('beforeRead', list)
    await create('standup')
    await post('anonymous', '/api/login', { audience: 'web' })
    ${kind === 'opened' ? "await post('alice', '/api/settings', { isPublic: true })" : ''}
    await list()
    await kovo.probe(() => create('retro'))
    await kovo.control('afterRead', list)`,
  )
  const [entry, ...others] = reviews
  assert.ok(entry !== undefined && others.length === 0)
  const pathsOf = (ids: readonly string[]) =>
    ids.map(id => snapshot.facts.find(f => f.exchangeId === id)?.path)
  if (entry.kind === 'review') return { kind: entry.kind, shown: pathsOf(entry.suspectedGrantIds) }
  return { kind: entry.kind === 'excluded' ? entry.reason : entry.kind, shown: [] }
}

describe('real broker, prove host, kernel and review intake', () => {
  test('TP: the unauthenticated create is reviewed, beside the raw earlier writes', async t => {
    const shown = ['/api/events', '/api/login']
    assert.deepEqual(await anonymousCreate(t, 'open'), { kind: 'review', shown })
  })
  test('CLEAN: a create she opened to the public after a refusal stays excluded', async t => {
    assert.deepEqual(await anonymousCreate(t, 'opened'), { kind: 'state_pollution', shown: [] })
  })
})
