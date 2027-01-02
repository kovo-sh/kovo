/**
 * A review of the rule that lets the pages of a scan save in the lab's Firestore, by somebody who did not write it. Without a browser:
 * messages of a page that no library writes, connections that break, and what the broker refuses of a page's ordinary write. Counted is
 * what arrived at the emulator, never what the page was told. With a browser: `tests/ui/lab-firestore-buttons-review.test.ts`.
 *
 * The case with `todo` does not hold; its ticket stands there. Defensive QA verification only: loopback-only benign lab.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { scanChangeTurns } from '../src/server/boundary/browser/lab-data-turns.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  whyNoTurn,
  type AskedChange,
  type ChangeTurn,
} from '../src/server/boundary/egress/lab-firestore-turns.ts'
import { personaSessionKeeperKey } from '../src/server/boundary/auth/broker-session-keys.ts'
import { routeCircuitKey, routeScopeForHop } from '../src/server/boundary/transport/broker-types.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { isBrokerDenied } from '../src/server/boundary/transport/broker-denial.ts'
import {
  type BrokerHttpRequest,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { On } from '../src/server/boundary/transport/login-machine.ts'
import type { ForkabilityResolver } from '../src/server/core/ports/target-forkability.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  type Asked,
  bearer,
  channel,
  DATABASE,
  DOCUMENTS,
  get,
  HOST,
  idIn,
  line,
  opens,
  ORIGIN,
  post,
  startLab,
  waits,
} from './helpers/firestore-asks.ts'
import { ADA } from './helpers/firebase-sign-in-lab.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import { changesAt, cuttable, pause, until } from './helpers/lab-firestore-buttons-review.ts'
import { scanBrowser } from './helpers/scan-browser.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { withEnv } from './helpers/with-env.ts'

const name = (path: string) => `${DATABASE}/documents/${path}`
const says = (path: string, t = 'by the page') => ({
  update: { name: name(path), fields: { t: { stringValue: t } } },
})
const inWrite = (asked: Asked): Asked => ({
  ...asked,
  url: asked.url.replace('/Listen/', '/Write/'),
})
/** A request in the channel `Write` with `messages`, numbered from `first` on. */
const saying = (id: string, first: number, messages: readonly object[], rid = first + 1): Asked =>
  inWrite(
    post(
      channel(id, { RID: String(rid), AID: '0' }),
      String(
        new URLSearchParams({
          ...{ count: String(messages.length), ofs: String(first) },
          ...Object.fromEntries(
            messages.map((said, i) => [`req${i}___data__`, JSON.stringify(said)]),
          ),
        }),
      ),
    ),
  )

/**
 * Ada's page of a scan and Kovo's real Firestore server. `turns`: each turn that began, whether it is over, and whether each of
 * `watched` had been made at that moment.
 */
async function startPage(t: TestContext) {
  const lab = await startLab(t)
  const cut = await cuttable(t, lab.routes)
  const token = (await lab.rig.signIn(ADA.email, ADA.password)).body.idToken as string
  const { emulator } = lab.firestore
  const turns: { readonly documents: string; made: readonly string[] | null }[] = []
  const isMade = (path: string) => emulator.fieldsOf(path) !== null
  const page = lab.browser(
    scanBrowser(() => [ADA.password], {
      ...{ isOwn: text => text === token, isApp: origin => origin === ORIGIN.origin },
      turns: {
        begin: async ({ documents }: AskedChange) => {
          const paths = documents.map(path => path.join('/'))
          const turn = { documents: paths.join(), made: null as readonly string[] | null }
          turns.push(turn)
          return { kind: 'begun', over: () => void (turn.made = paths.filter(isMade)) }
        },
      },
    }),
    [ADA.password, token],
  )
  const openWrite = async () => {
    const greeting = JSON.stringify({ database: DATABASE })
    return idIn(
      (await page.send(inWrite(opens({ inForm: [line(token)], message: greeting })))).text,
    )
  }
  /** Asks for the news in the channel until each turn is over. */
  const hears = async (id: string) => {
    for (let seen = 0; turns.some(({ made }) => made === null);) {
      const { text } = await page.send(inWrite(waits(id, seen)))
      seen = Math.max(
        seen,
        ...[...text.matchAll(/\[(\d+),\[/g)].map(([, number]) => Number(number)),
      )
      await pause(1)
    }
  }
  return { lab, cut, token, emulator, turns, page, openWrite, hears, isMade }
}
/** As for every write of a page that the broker sends; the limit is older than this rule. */
const LOST =
  'systemic-05bfd04083: when the gate or the server breaks the connection, the turn ends with it, though the server still makes the change'

describe('each change is made while its turn lasts', () => {
  test('when a message comes twice, in two requests, beside others and before the one that it follows', async t => {
    const { page, turns, openWrite, hears, emulator, lab } = await startPage(t)
    emulator.slow.changeMs = 60
    const writes = (path: string) => ({ streamToken: 'MA==', writes: [says(path)] })
    const id = await openWrite()
    const [one, two, three] = ['kc_signed/one', 'kc_signed/two', 'kc_signed/three'].map(writes)
    // The third first: the server keeps it until the others are there.
    const early = page.send(saying(id, 3, [three!], 9))
    await until(() => turns.length === 1)
    const all = [
      page.send(saying(id, 1, [one!])),
      page.send(saying(id, 1, [one!, two!], 3)),
      page.send(saying(id, 1, [one!], 4)),
      page.send(saying(id, 2, [two!, three!], 5)),
    ]
    await hears(id)
    for (const { status } of await Promise.all([early, ...all])) assert.equal(status, 200)
    for (const { documents, made } of turns) assert.equal(made?.join(), documents)
    await pause(100)
    assert.equal(changesAt(lab.firestore).length, 3, 'each was made once')
  })

  test('when the number before it never comes, nothing is made and the end of the visit ends the turn', async t => {
    const { page, turns, openWrite, lab } = await startPage(t)
    const id = await openWrite()
    await page.send(saying(id, 2, [{ streamToken: 'MA==', writes: [says('kc_signed/late')] }]))
    await pause(100)
    assert.deepEqual(turns, [{ documents: 'kc_signed/late', made: null }])
    await page.endsChanges()
    page.end()
    assert.ok((await until(() => turns[0]?.made !== null, 500)) !== null)
    // What it waited for comes too late.
    assert.equal((await page.send(saying(id, 1, [{ streamToken: 'MA==' }]))).status, 0)
    await pause(50)
    assert.equal(changesAt(lab.firestore).length, 0)
  })

  for (const [who, listens] of [
    ['nobody listens', false],
    ['the page listens', true],
  ] as const)
    test(`when the server starts anew with a change in a channel, and ${who}`, async t => {
      const { page, turns, openWrite, emulator, lab } = await startPage(t)
      emulator.slow.changeMs = 300
      const id = await openWrite()
      const news = listens ? page.send(inWrite(waits(id, 0))) : null
      const said = { streamToken: 'MA==', writes: [says('kc_signed/anew')] }
      assert.equal((await page.send(saying(id, 1, [said]))).status, 200)
      await until(() => changesAt(lab.firestore).length === 1)
      assert.equal(turns[0]?.made, null, 'its turn lasts while its server is there')
      const isOver = () => turns.every(({ made }) => made !== null)
      // Nobody will ever tell what became of it: the turn ends, whether anybody asks while no server is there or afterwards.
      await lab.firestore.startsAnew(async () => void (await until(isOver, 100)))
      assert.ok((await until(isOver, 1_000)) !== null)
      await news
      // The page finds its channel gone, opens another one and says its change again, which has a turn of its own.
      assert.equal((await page.send(inWrite(waits(id, 0)))).status, 400)
      emulator.slow.changeMs = 0
      const again = await openWrite()
      const answered = page.send(inWrite(waits(again, 0)))
      assert.equal((await page.send(saying(again, 1, [said]))).status, 200)
      await answered
      assert.ok((await until(isOver, 1_000)) !== null)
      assert.deepEqual(turns[1], { documents: 'kc_signed/anew', made: ['kc_signed/anew'] })
    })

  test('when the page is between two of its requests for news, and it still gets that news', async t => {
    const { page, turns, openWrite } = await startPage(t)
    const id = await openWrite()
    const said = { streamToken: 'MA==', writes: [says('kc_signed/between')] }
    assert.equal((await page.send(saying(id, 1, [said]))).status, 200)
    // Kovo asks for the answer itself, and so the turn is over before the page asks.
    assert.ok((await until(() => turns[0]?.made !== null, 1_000)) !== null)
    assert.deepEqual(turns[0]?.made, ['kc_signed/between'])
    const { status, text } = await page.send(inWrite(waits(id, 0)))
    assert.equal(status, 200)
    assert.match(text, /writeResults/)
  })

  test('when a transaction is tried again, each try has a turn', async t => {
    const { page, turns, token, lab } = await startPage(t)
    const commit = { writes: [{ ...says('kc_signed/tried'), currentDocument: { exists: false } }] }
    lab.firestore.emulator.refuseNext(403, 'PERMISSION_DENIED', 'try again')
    for (const status of [403, 200]) {
      const answer = await page.send(post(`${DOCUMENTS}:commit`, commit, bearer(token)))
      assert.equal(answer.status, status, answer.text)
    }
    await pause(5)
    assert.deepEqual(turns, [
      { documents: 'kc_signed/tried', made: [] },
      { documents: 'kc_signed/tried', made: ['kc_signed/tried'] },
    ])
  })

  test('when the connection breaks before the answer to a plain call', { todo: LOST }, async t => {
    const { page, turns, token, lab, cut, isMade, emulator } = await startPage(t)
    emulator.slow.changeMs = 300
    const asked = post(`${DOCUMENTS}:commit`, { writes: [says('kc_signed/lost')] }, bearer(token))
    const answer = page.send(asked)
    await until(() => changesAt(lab.firestore).length === 1)
    cut()
    assert.equal((await answer).status, 0)
    assert.ok(
      (await until(() => isMade('kc_signed/lost'))) !== null,
      'the server makes it all the same',
    )
    assert.ok(
      turns[0]?.made === null || turns[0]?.made.length === 1,
      'made after its turn was over',
    )
  })

  test('when the page stops with the change on its way', async t => {
    const { page, turns, token, lab, isMade, emulator } = await startPage(t)
    emulator.slow.changeMs = 300
    void page.send(post(`${DOCUMENTS}:commit`, { writes: [says('kc_signed/lost')] }, bearer(token)))
    await until(() => changesAt(lab.firestore).length === 1)
    page.end()
    assert.ok(
      (await until(() => isMade('kc_signed/lost'))) !== null,
      'the server makes it all the same',
    )
    assert.ok(
      turns[0]?.made === null || turns[0]?.made.length === 1,
      'made after its turn was over',
    )
  })
})

const RUN = 'run-buttons-review'
const IDS = { admin: 'u-admin-1', bob: 'u-bob-2', eve: 'u-eve-3' }

/** A run whose accounts have read who they are, as the broker learns it, and a visit of each at the data address. */
async function startBroker(
  t: TestContext,
  forkability: ForkabilityResolver,
  more: BrokerOptions = {},
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const seen: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    if (req.method !== 'GET') seen.push(`${req.method} ${req.url}`)
    const who = String(req.headers.authorization).slice('Bearer tok-'.length) as keyof typeof IDS
    const isLimited = req.url?.includes('/kc_limited') === true
    res.writeHead(isLimited ? 429 : req.url?.includes('/kc_broken/') ? 503 : 200, {
      'content-type': 'application/json',
      ...(isLimited ? { 'retry-after': '120' } : {}),
    })
    res.end(JSON.stringify({ id: IDS[who], name: who }))
  })
  const rate = { rps: 1_000 }
  const personas = new Map(
    Object.keys(IDS).map(handle => [
      handle,
      {
        ...{ id: `persona-${handle}`, handle, roleLabel: handle, originAllowlist: [origin] },
        ...{ authKind: 'header', headerName: 'Authorization', secret: `Bearer tok-${handle}` },
        canaryMarkers: [],
      } as unknown as ResolvedPersona,
    ]),
  )
  const grant: Grant = {
    ...{ tier: 3, allowLocalLab: true, getMaxRpsPerOrigin: () => rate.rps, personas },
    canRead: asked => asked === origin,
    isStateChangeApproved: () => ({ kind: 'approved' }),
    audit: () => undefined,
    labGateway: {
      ...{ kind: 'gateway', origin, publicHeaders: [], tokens: { kind: 'as_sent' } },
      calledAs: { kind: 'other', origin: HOST, dataPath: `/v1/${DATABASE}/documents` },
    },
  }
  const broker = new OpenBroker(more)
  t.after(() => broker.closeTransport())
  broker.bindRunEgressSeal(RUN, {
    ...{ authority: 'run_session', approvedOrigins: [origin], forkability },
    sharedPersonas: new Set(['admin', 'bob']),
  })
  const http = (method: BrokerHttpRequest['method'], pathAndQuery: string, persona: string) =>
    broker.executeHttp(
      {
        ...{
          hopCustody: 'isolated_prove',
          egress: { plane: 'page_http', load: 'subresource', roundId: null },
        },
        ...{ origin, method, pathAndQuery, runId: RUN, persona },
        ...(method === 'GET'
          ? {}
          : { body: '{}', headers: { 'content-type': 'application/json' } }),
      } as BrokerHttpRequest,
      grant,
      AbortSignal.timeout(5_000),
    )
  for (const persona of Object.keys(IDS)) await http('GET', '/api/me', persona)
  /** The turn of a change by the page of `persona`. */
  const turnOf = (
    persona: string,
    documents: readonly (readonly string[])[],
    signal = AbortSignal.timeout(5_000),
    cut: () => void = () => undefined,
    onLeaving: () => void = () => undefined,
  ): Promise<ChangeTurn> =>
    scanChangeTurns({
      ...{ broker, grant, persona, runId: RUN, assignmentId: undefined, secrets: [] },
      ...{
        requestGuard: UNGUARDED_REQUESTS,
        quiesceOf: HOP_LEASE_ONLY,
        onLeaving,
      },
    }).begin({ writes: [], documents, told: '' }, signal, cut)
  /** Why it may not make it; or `begun`. */
  const begins = async (...change: Parameters<typeof turnOf>): Promise<string> => {
    const turn = await turnOf(...change)
    if (turn.kind === 'refused') return turn.why
    turn.over()
    return turn.kind
  }
  /** What the broker says of the same change as an ordinary write of a page. */
  const ordinary = (persona: string, path: string) =>
    http('PATCH', `/v1/${DATABASE}/documents/${path}`, persona).then(
      () => 'sent',
      error => (isBrokerDenied(error) ? String(error.reasonCode) : String(error)),
    )
  return { broker, grant, seen, turnOf, begins, ordinary, origin, rate }
}
type BrokerOptions = NonNullable<ConstructorParameters<typeof RequestBroker>[0]>
const NOTE = ['kc_notes', '1']
const OTHER = ['kc_other', '1']
/** The real broker, whose book of the accounts a test may write in. */
class OpenBroker extends RequestBroker {
  readonly attribution = this.authCustody['attribution']
  readonly lifecycle = this.authCustody['lifecycle']
  custodyHost(origin: string, grant: Grant, handle: string) {
    const read: BrokerHttpRequest = {
      ...{ origin, method: 'GET', pathAndQuery: '/api/me', runId: RUN, persona: handle },
      hopCustody: 'isolated_prove',
      egress: { plane: 'auth_handshake', roundId: null },
    }
    return this.brokerCustodyHost(read, grant, handle, undefined, AbortSignal.timeout(5_000))
  }
}

describe("what the scan's guards refuse", () => {
  test('one document in a batch is enough, wherever it stands and however its name is written', async t => {
    const { begins, ordinary } = await startBroker(t, forkableAtS0)
    const note = ['kc_notes', '1']
    const shared = [
      ['users', IDS.bob],
      ['users', IDS.bob, 'visits', 'v1'],
      ['tenants', 'a', 'users', IDS.admin],
    ]
    for (const one of shared)
      for (const batch of [
        [one],
        [one, note],
        [note, one, note],
        [...Array.from({ length: 40 }, () => note), one],
      ])
        assert.equal(await begins('eve', batch), 'shared_account', one.join('/'))
    for (const one of [note, ['users', `${IDS.bob}x`], ['kc_notes', 'a?b#c']])
      assert.equal(await begins('eve', [one]), 'begun', one.join('/'))
    // Her own account is no more hers to change than by an ordinary write; for another page it is one document of many.
    assert.equal(await ordinary('eve', `users/${IDS.eve}`), 'own_principal_mutation')
    assert.equal(await begins('eve', [['users', IDS.eve]]), 'own_account')
    assert.equal(await ordinary('bob', `users/${IDS.eve}`), 'sent')
    assert.equal(await begins('bob', [['users', IDS.eve]]), 'begun')
  })

  test("an account's page changes the account that every test uses no more than by an ordinary write", async t => {
    const { begins, ordinary, seen } = await startBroker(t, refusedAtS0('engine_unforkable'))
    assert.equal(await ordinary('bob', `users/${IDS.bob}`), 'own_principal_mutation')
    assert.deepEqual(seen, [])
    assert.notEqual(await begins('bob', [['users', IDS.bob]]), 'begun')
  })

  test('nor does any page while a round that ends sessions is open', async t => {
    const { broker, begins, ordinary, seen } = await startBroker(
      t,
      refusedAtS0('engine_unforkable'),
    )
    t.after(broker.openSessionEndingRound(RUN, new Set(['bob'])))
    assert.equal(await ordinary('eve', `users/${IDS.bob}`), 'session_ending_shared_principal')
    assert.deepEqual(seen, [])
    assert.notEqual(await begins('eve', [['users', IDS.bob]]), 'begun')
  })

  test('a name that the lab reads in another way changes nothing there', async t => {
    const { page, token, lab, emulator } = await startPage(t)
    const by = bearer(token)
    const fields = { fields: { t: { stringValue: 'x' } } }
    const patch = (path: string): Asked => ({
      ...post(`${DOCUMENTS}/${path}`, fields, by),
      method: 'PATCH',
    })
    const commit = (full: string) =>
      post(`${DOCUMENTS}:commit`, { writes: [{ update: { name: full, ...fields } }] }, by)
    const odd: Asked[] = [
      ...[
        'kc_open%2Fx%2Fkc_signed/a',
        'kc_signed/a%2Fkc_signed%2Fb',
        'kc_signed/%252e%252e',
        'kc_signed/%00a%2F',
      ].map(patch),
      ...['a/kc_signed/b', '../kc_open/b', '..', '', 'a%2Fb/c/d'].map(id =>
        post(`${DOCUMENTS}/kc_signed?${new URLSearchParams({ documentId: id })}`, fields, by),
      ),
      post(`${DOCUMENTS}/kc_signed?document_id=a`, fields, by),
      post(`${DOCUMENTS}/kc_signed?documentId=a&documentId=b`, fields, by),
      ...[
        DATABASE.replace('app-a-lab', 'app-b-lab'),
        DATABASE.replace('(default)', 'other'),
        DATABASE.replace('app-a-lab', 'APP-A-LAB'),
        `/${DATABASE}`,
      ].map(database => commit(`${database}/documents/kc_signed/a`)),
      ...['kc_signed/../kc_open/a/b', 'kc_signed//a/b', 'kc_signed/.', 'kc_signed/a/'].map(path =>
        commit(name(path)),
      ),
      {
        ...post(`${DOCUMENTS}/kc_signed/a`, fields, by),
        url: `${HOST}/v1/${DATABASE.replace('(default)', 'other')}/documents/kc_signed/a`,
        method: 'PATCH',
      },
      post(`${DOCUMENTS}%3Acommit`, { writes: [says('kc_signed/a')] }, by),
      post(`${DOCUMENTS}/kc_open%3AbatchWrite`, { writes: [says('kc_signed/a')] }, by),
      { ...get(`${DOCUMENTS}/kc_signed/a`, { ...by, 'x-http-method-override': 'DELETE' }) },
    ]
    for (const asked of odd) await page.send(asked)
    const changed = changesAt(lab.firestore).map(({ method, path }) => `${method} ${path}`)
    // `%252e%252e` is a document whose id is the text `%2e%2e`, for Kovo and for the lab alike.
    t.diagnostic(`arrived: ${changed.join(' ')}`)
    assert.ok(
      changed.every(one => /%252e%252e$/i.test(one)),
      changed.join(' '),
    )
    assert.equal(emulator.fieldsOf('kc_signed/a'), null)
    assert.equal(emulator.fieldsOf('kc_signed/b'), null)
  })

  test('whoever is told why a change did not leave is told the truth when the run was stopped', async t => {
    const { broker, begins, origin } = await startBroker(t, forkableAtS0)
    const scope = { runId: RUN, assignmentId: 'proof', origin }
    await broker.acquireQuiesceLease(scope, AbortSignal.timeout(5_000))
    const waiting = begins('eve', [['kc_notes', '1']])
    await pause(50)
    broker.disposeRun(RUN)
    assert.notEqual(await waiting, 'no_turn')
  })

  test('a place that the scan leaves out, for one document of many as for an ordinary write', async t => {
    const closed = { explicitDenylist: { pathPrefixes: [`/v1/${DATABASE}/documents/kc_notes`] } }
    const { begins, ordinary, seen } = await startBroker(t, forkableAtS0, {
      admissionEngine: new RequestAdmissionEngine(closed),
    })
    assert.notEqual(await ordinary('eve', NOTE.join('/')), 'sent')
    assert.deepEqual(seen, [])
    assert.equal(await begins('eve', [OTHER, NOTE]), 'not_allowed')
    assert.equal(await ordinary('eve', OTHER.join('/')), 'sent')
    assert.equal(await begins('eve', [OTHER, ['kc_notes2', '1']]), 'begun')
  })

  test('a change like the one that ended a session of the scan before', async t => {
    const { broker, grant, begins, ordinary, origin } = await startBroker(t, forkableAtS0)
    const { pathname } = new URL(`${origin}/v1/${DATABASE}/documents/${NOTE.join('/')}`)
    const route = routeScopeForHop('PATCH', pathname, { 'content-type': 'application/json' })
    const template = routeCircuitKey(requireCanonicalOrigin(origin), route)
    broker.attribution.quarantineSharedRoute(
      RUN,
      'bob',
      {
        ...{ personaKey: 'bob', handle: 'bob', method: 'PATCH', template, at: Date.now() },
        ...{ effect: 'cleared', pathAndQuery: pathname },
      },
      broker.custodyHost(origin, grant, 'bob'),
    )
    assert.equal(await ordinary('eve', NOTE.join('/')), 'shared_route_quarantined')
    assert.equal(await begins('eve', [OTHER, NOTE]), 'ended_session')
    assert.equal(await ordinary('eve', OTHER.join('/')), 'sent')
    assert.equal(await begins('eve', [OTHER]), 'begun')
  })

  test('an account that cannot sign in any more, but for the one try that every write of it has', async t => {
    const { broker, grant, begins, ordinary, origin } = await startBroker(t, forkableAtS0)
    const { lifecycle } = broker
    const personaKey = personaSessionKeeperKey(RUN, 'eve', null)
    const why = { source: 'shared_session', reason: 'relogin_failed' } as const
    lifecycle.degrade(
      { runKey: RUN, personaKey, handle: 'eve' },
      why,
      null,
      {},
      broker.custodyHost(origin, grant, 'eve'),
    )
    assert.equal(await ordinary('eve', NOTE.join('/')), 'persona_degraded')
    assert.equal(await begins('eve', [NOTE]), 'signed_out')
    assert.equal(await begins('bob', [NOTE]), 'begun')
    // One change of many documents is one try, and not one for each of them.
    lifecycle.send(personaKey, On.FenceRaised({ at: Date.now() - 60_000 }))
    assert.equal(await begins('eve', [NOTE, OTHER, NOTE]), 'begun')
    assert.equal(await begins('eve', [NOTE]), 'signed_out')
  })

  test('everything, once somebody has stopped Kovo', async t => {
    const killSwitch = new GlobalKillSwitch()
    const { begins } = await startBroker(t, forkableAtS0, { killSwitch })
    assert.equal(await begins('eve', [NOTE]), 'begun')
    killSwitch.trip({ reason: 'operator stop' })
    assert.equal(await begins('eve', [NOTE]), 'stopped')
  })

  test('what goes beyond the rate of the scan waits, and a change without an answer keeps nobody out', async t => {
    const { begins, turnOf, ordinary, rate } = await startBroker(t, forkableAtS0)
    /** How long fifteen of them take, when the scan sends at most `rps` in a second. */
    const all = async (rps: number, one: () => Promise<string>, is: string): Promise<number> => {
      rate.rps = rps
      const from = performance.now()
      for (let i = 0; i < 15; i++) assert.equal(await one(), is)
      return performance.now() - from
    }
    const [begin, send] = [
      () => begins('eve', [NOTE]),
      () => ordinary('eve', NOTE.join('/')),
    ] as const
    assert.ok((await all(1_000, begin, 'begun')) < 400)
    // Ten are free at first; each one more waits for a tenth of a second.
    const [changes, writes] = [await all(10, begin, 'begun'), await all(10, send, 'sent')]
    t.diagnostic(
      `fifteen changes ${Math.round(changes)} ms, as many writes after them ${Math.round(writes)} ms`,
    )
    assert.ok(changes > 400 && writes > 1_000)
    rate.rps = 1_000
    const open = await Promise.all(Array.from({ length: 200 }, () => turnOf('eve', [NOTE])))
    assert.ok(open.every(({ kind }) => kind === 'begun'))
    assert.equal(await send(), 'sent')
  })

  test('whoever is told why is told of the errors when the scan sends nothing more to the address', async t => {
    const { begins, ordinary } = await startBroker(t, forkableAtS0, { circuit5xxThreshold: 2 })
    assert.equal(await begins('eve', [NOTE]), 'begun')
    for (let i = 0; i < 12; i++) await ordinary('eve', `kc_broken/${i}`)
    assert.match(await ordinary('eve', NOTE.join('/')), /BrokerCircuitOpen/)
    assert.equal(await begins('eve', [NOTE]), 'no_room')
    assert.match(whyNoTurn('no_room'), /too many errors/)
  })

  test('whoever is told why is told of the rate when the address asked the scan to wait', async t => {
    const { begins, ordinary, seen } = await startBroker(t, forkableAtS0)
    assert.equal(await begins('eve', [NOTE]), 'begun')
    // Two places that answer so: the whole address asks for it.
    for (const place of ['kc_limited_a/1', 'kc_limited_b/1'])
      assert.equal(await ordinary('eve', place), 'sent')
    const arrived = seen.length
    assert.match(await ordinary('eve', NOTE.join('/')), /BrokerThrottled/)
    assert.equal(seen.length, arrived)
    assert.equal(await begins('eve', [NOTE]), 'no_room')
    assert.match(whyNoTurn('no_room'), /too many of them/)
  })

  test('a change that the scan cannot note down does not leave, and no proof waits for it', async t => {
    const { broker, turnOf, origin } = await startBroker(t, forkableAtS0)
    const cannot = () => assert.fail('the storage is busy')
    const turn = await turnOf('eve', [NOTE], undefined, undefined, cannot)
    assert.equal(turn.kind, 'refused')
    const proof = { runId: RUN, assignmentId: 'proof', origin }
    const held = await broker.acquireQuiesceLease(proof, AbortSignal.timeout(1_500))
    broker.releaseQuiesceLease(RUN, held)
  })

  test('the end of the run ends a change that never gets an answer, and only of that run', async t => {
    const { broker, turnOf } = await startBroker(t, forkableAtS0)
    const cut: string[] = []
    const begun = async (name: string) => {
      const turn = await turnOf('eve', [NOTE], undefined, () => void cut.push(name))
      return turn.kind === 'begun' ? turn.over : assert.fail(turn.why)
    }
    const overBefore = await begun('has its answer')
    await begun('has none')
    overBefore()
    broker.disposeRun('another-run')
    assert.deepEqual(cut, [])
    broker.disposeRun(RUN)
    assert.deepEqual(cut, ['has none'])
  })
})
