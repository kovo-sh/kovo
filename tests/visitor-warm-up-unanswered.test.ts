/**
 * The pages a visitor opens for a form token before a signed-in `POST` is repeated without an account, when one of them
 * gives no answer. The other pages are still asked and the lost one is remembered: a `403` that a visitor then gets while
 * it holds only a doubtful token (a plain `<meta name="token">`, which may be a map key) says nothing of who is allowed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { EgressDeniedError } from '../src/server/boundary/egress/gateway-types.ts'
import {
  BrokerCircuitOpen,
  BrokerDenied,
  BrokerThrottled,
} from '../src/server/boundary/transport/broker-types.ts'
import { OriginQuiesceError } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { KillSwitchTrippedError } from '../src/server/core/kill-switch/kill-switch-state.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import { RunLimitError } from '../src/server/engine/run-limit-error.ts'
import { acquireSurfaceCsrfPreWindow } from '../src/server/verify/coding-prove/choreography/csrf-surface-custody.ts'
import { sendPageTwins } from '../src/server/verify/coding-prove/choreography/public-page-twins.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { releaseRoundFork } from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { sendWitnessReplay } from '../src/server/verify/coding-prove/support/anon-control-custody.ts'
import {
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
  type Who,
} from './helpers/authz-core-loopback.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { attestedPersonas, testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { proofForkLedger } from './helpers/round-universes.ts'

useAuthzLoopbackHost()

/** What a page does when a visitor opens it. `cut`: it promises more bytes than it sends. */
type Page = 'token' | 'map_key' | 'plain' | 'drops' | 'cut' | 'to_lost'

interface App {
  /** The page each request is sent from (its `Referer`), which the host opens first. */
  readonly first: Page
  /** The start page, which it opens next. */
  readonly start: Page
  /** Who is shown a note under an alias: anybody who holds a form token, or any signed-in member (the flaw). */
  readonly readers: 'everyone' | 'members'
}

interface Seen {
  /** The pages a visitor asked for, in order. */
  readonly pages: string[]
  /** What a visitor's `POST`s were answered. */
  readonly posts: number[]
}

/** A notes app on GraphQL: a note is its author's, but the guard misses an aliased field. */
async function serveNotes({ first, start, readers }: App, seen: Seen): Promise<AppCopy> {
  const notes = new Map<string, { id: string; owner: Who; text: string; visibility: string }>()
  const issued = new Set<string>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const html = (head: string): void => {
        res.writeHead(200, { 'content-type': 'text/html' }).end(`<html><head>${head}</head></html>`)
      }
      const pages: Readonly<Record<string, Page>> = {
        '/': start,
        '/notes': first,
        '/lost': 'drops',
      }
      const page = pages[req.url ?? '']
      if (page !== undefined) {
        seen.pages.push(req.url!)
        switch (page) {
          case 'drops':
            return void req.socket.destroy()
          case 'cut':
            res.writeHead(200, { 'content-type': 'text/html', 'content-length': 500 })
            return void res.write('<html>', () => req.socket.destroy())
          case 'to_lost':
            return void res.writeHead(302, { location: '/lost' }).end()
          case 'plain':
            return html('')
          case 'map_key':
            return html('<meta name="token" content="mapkey-5b1f0c7d9e2a">')
          case 'token': {
            const token = `form-${issued.size + 1}-9f8e7d6c5b4a3021`
            issued.add(token)
            return html(`<meta name="csrf-token" content="${token}">`)
          }
        }
      }
      if (req.url !== '/graphql' || req.method !== 'POST') return send(404, { error: 'not_found' })
      const who = USERS.get(req.headers.authorization ?? '')
      if (who === undefined) {
        const hasToken = issued.has(String(req.headers['x-csrf-token']))
        const status = !hasToken ? 403 : readers === 'everyone' ? 200 : 401
        seen.posts.push(status)
        if (status !== 200) return send(status, { error: 'refused' })
      }
      const { query, variables } = JSON.parse(raw) as {
        query: string
        variables: Readonly<Record<string, string>>
      }
      if (query.startsWith('mutation')) {
        const id = `note_${randomUUID().slice(0, 13)}`
        const { text = '', visibility = '' } = variables
        notes.set(id, { id, owner: who ?? 'olga', text, visibility })
        return send(200, { data: { addNote: { id } } })
      }
      const key = query.includes('n: note(') ? 'n' : 'note'
      const note = notes.get(variables.id ?? '')
      if (key === 'note' && note?.owner !== who) return send(403, { error: 'forbidden' })
      return send(200, { data: { [key]: note ?? null } })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

/** Mia reads her own note in both framings, then asks for Olga's under an alias; the plain query refuses her each time. */
const SCRIPT = `
const headers = { Referer: new URL('/notes', kovo.origin).href }
const ADD = 'mutation($text: String!, $visibility: String!) { addNote(text: $text, visibility: $visibility) { id } }'
const gql = (who, query, variables) =>
  kovo.user(who).fetch('/graphql', { method: 'POST', json: { query, variables }, headers })
const add = async (who, text) =>
  (await (await gql(who, ADD, { text, visibility: 'workspace' })).json()).data.addNote.id
const plain = (who, id) =>
  gql(who, 'query($id: ID!) { note(id: $id) { id owner text visibility } }', { id })
const aliased = (who, id) =>
  gql(who, 'query($id: ID!) { n: note(id: $id) { id owner text visibility } }', { id })
const own = await add('mia', 'mine')
await plain('mia', own)
await aliased('mia', own)
const id = await add('olga', String(kovo.mint('victimCanary')))
await plain('olga', id)
await kovo.probe(() => aliased('mia', id), { observe: () => plain('mia', id) })
`

async function prove(app: App) {
  const seen: Seen = { pages: [], posts: [] }
  const proof = await proveOnForks({
    ...{ oracle: 'cross_tenant_read', tenants: TWO_WORKSPACES, guard: 'none', script: SCRIPT },
    serve: () => serveNotes(app, seen),
  })
  return { ...proof, seen }
}

const ACQUIRED = 'coding_prove.auto_armer.csrf_surface_acquired'
const PUBLIC = 'public_route_or_anon_canary_leak'

describe('a first page that gives no answer: the start page is asked all the same', () => {
  for (const [first, pages] of [
    ['drops', ['/notes', '/']],
    ['cut', ['/notes', '/']],
    ['to_lost', ['/notes', '/lost', '/']],
  ] as const) {
    test(`clean twin (${first}): the visitor holds the token and is served, so nothing confirms`, async () => {
      const { out, seen, counters, why } = await prove({
        ...{ first, start: 'token', readers: 'everyone' },
      })
      assert.deepEqual(seen, { pages, posts: [200] }, why)
      assert.equal(out.confirmed, false, why)
      assert.equal(out.reasonCode, PUBLIC, why)
      assert.equal(counters[ACQUIRED], 1, why)
    })

    test(`TP twin (${first}): the visitor holds the token and is refused, so the flaw confirms`, async () => {
      const { out, seen, why } = await prove({ first, start: 'token', readers: 'members' })
      assert.deepEqual(seen, { pages, posts: [401] }, why)
      assert.equal(out.confirmed, true, why)
    })
  }
})

describe('no page gave a token that is known to be real, and one of them did not answer', () => {
  for (const [first, reason] of [
    ['map_key', '/ (ECONNRESET)'],
    ['plain', '/ (ECONNRESET)'],
    ['drops', '/notes (ECONNRESET), / (ECONNRESET)'],
  ] as const)
    test(`a 403 is no refusal of visitors (first page: ${first})`, async () => {
      const { out, seen, why } = await prove({ first, start: 'drops', readers: 'everyone' })
      assert.deepEqual(seen, { pages: ['/notes', '/'], posts: [403] }, why)
      assert.equal(out.confirmed, false, why)
      assert.equal(out.reasonCode, 'refuter_unsent', why)
      assert.ok(String(out.hint).includes(`gave no answer: ${reason}.`), why)
    })

  test('a real token beside a lost page is no doubt: the refusal counts', async () => {
    const { out, seen, why } = await prove({ first: 'token', start: 'drops', readers: 'members' })
    assert.deepEqual(seen, { pages: ['/notes'], posts: [401] }, why)
    assert.equal(out.confirmed, true, why)
  })
})

const ORIGIN = 'http://127.0.0.1:4331'
const SECOND = 'http://127.0.0.1:4332'
const MAP_KEY_PAGE = {
  ...{ status: 200, headers: { 'content-type': 'text/html' } },
  body: '<meta name="token" content="mapkey-5b1f0c7d9e2a">',
}

/** A settling proof round whose every send is answered by `send` (the edge of the host). */
function roundOver(
  send: CodingProveHostOptions['send'],
  more: Partial<CodingProveHostOptions> = {},
) {
  const counters: string[] = []
  const core = testProveHostCore({
    ...{ targetOrigin: ORIGIN, allowedOrigins: [ORIGIN, SECOND], send },
    personas: attestedPersonas([
      { id: 'mia', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => void counters.push(name),
    ...more,
  })
  const io = { args: {} }
  const used = new Set<string>()
  const opened = openRoundSandbox(core, 1, 1, io, used, new Map(), [], PROOF_ROUND_IO, null)
  const state: RoundState = Object.assign(opened.state, {
    settlementIntent: { kind: 'universal' as const },
  })
  return { core, state, counters }
}

const warm = ({ core, state }: ReturnType<typeof roundOver>) =>
  acquireSurfaceCsrfPreWindow(core, state, {
    ...{ persona: 'mia', method: 'POST', resolvedUrl: new URL(`${ORIGIN}/act`) },
    ...{ resolvedHeaders: {}, dial: CANONICAL_DIAL },
  })

const failing = (error: unknown) => roundOver(async () => Promise.reject(error))

const coded = (code: string) => Object.assign(new Error('x'), { code })
const timeout = () => new DOMException('The operation was aborted due to timeout', 'TimeoutError')

describe('which failure of a send is a page that gave no answer', () => {
  const expected: readonly (readonly [string, unknown, string])[] = [
    ['a dropped connection', coded('ECONNRESET'), 'ECONNRESET'],
    ['a refused connection', coded('ECONNREFUSED'), 'ECONNREFUSED'],
    ['a time limit', timeout(), 'error'],
    ['a rate limit', new BrokerThrottled(ORIGIN, 1_500, 'cooldown'), 'BROKER_THROTTLED'],
    [
      'an open circuit',
      new SeamBrokerRefusal(
        ...(['BROKER_CIRCUIT_OPEN', ORIGIN, 'resets'] as const),
        new BrokerCircuitOpen(ORIGIN, 'resets', 'sent'),
      ),
      'BROKER_CIRCUIT_OPEN',
    ],
    ["the broker's refusal", new SeamBrokerRefusal('BROKER_DENIED', ORIGIN, null), 'BROKER_DENIED'],
    ["the broker's own refusal class", new BrokerDenied('no'), 'error'],
    [
      "the gateway's refusal",
      new EgressDeniedError('private_ip_blocked', 'no'),
      'egress_denied:private_ip_blocked',
    ],
    [
      'no turn at the origin',
      new OriginQuiesceError({ kind: 'no_turn', code: 'wait_timeout', detail: 'x' }),
      'wait_timeout',
    ],
  ]
  for (const [name, error, code] of expected)
    test(`${name} is`, async () => {
      const round = failing(error)
      const outcome = await warm(round)
      assert.equal(outcome?.kind, 'failed')
      assert.deepEqual(
        outcome.unanswered.map(p => [p.url, p.why.kind]),
        [[`${ORIGIN}/`, 'no_answer']],
      )
      assert.ok(round.counters.includes(`coding_prove.auto_armer.csrf_surface_failed.${code}`))
    })

  const killed = { trippedAt: 1, reason: 'stop', tenantId: null }
  const thrownOn: readonly (readonly [string, Error])[] = [
    ['a TypeError of ours', new TypeError('x is not a function')],
    ['a plain error of ours', new Error('unhandled state')],
    ["Node's refusal of a wrong argument", Object.assign(new TypeError('x'), { code: 'ERR_X' })],
    [
      'the kill switch',
      new KillSwitchTrippedError(killed as ConstructorParameters<typeof KillSwitchTrippedError>[0]),
    ],
    ['the end of the run', new RunLimitError('run_duration_limit', 'over')],
  ]
  for (const [name, error] of thrownOn)
    test(`${name} is not: it is thrown on`, async () => {
      const round = failing(error)
      await assert.rejects(async () => warm(round), error)
      assert.deepEqual(
        round.counters.filter(c => c.includes('csrf_surface_failed')),
        [],
      )
    })

  test('a lost connection after the round ended is the end of the round', async () => {
    const over = new AbortController()
    const round = roundOver(async () => {
      over.abort(new Error('the round is over'))
      throw coded('ECONNRESET')
    })
    Object.defineProperty(round.state, 'signal', { value: over.signal })
    await assert.rejects(async () => warm(round), /the round is over/)
  })
})

describe('a witness replay as a visitor, with a doubtful token and a lost page', () => {
  test('is not sent: its refusal could be of the token', async () => {
    const posts: string[] = []
    const { core, state } = roundOver(async (_persona, req) => {
      if (req.method !== 'GET') {
        posts.push(req.url)
        return { status: 403, headers: {}, body: '{}' }
      }
      if (new URL(req.url).pathname === '/') throw coded('ECONNRESET')
      return MAP_KEY_PAGE
    })
    const out = await sendWitnessReplay(core, state, 'anonymous', {
      ...{ actorPersona: 'mia', method: 'POST', origin: ORIGIN, pathAndQuery: '/act' },
      requestHeaders: { referer: `${ORIGIN}/form` },
    })
    assert.deepEqual(out, { kind: 'refused', reason: 'anti_forgery_unarmed' })
    assert.deepEqual(posts, [])
  })
})

describe("a guest's walk of the start page", () => {
  const PAGE = '/api/notes/1'
  const VALUE = 'kovo_tc_9f3a1b2c4d5e6f70a1b29f3a1b2c4d5e6f'
  const read = (exchangeId: string, seq: number, actorPersona: string, status: number) =>
    ({
      ...{ exchangeId, seq, actorPersona, status, origin: ORIGIN, method: 'GET' },
      ...{ path: PAGE, pathAndQuery: PAGE, query: {}, requestHeaders: {}, usedHandles: [] },
      ...{ requestBody: undefined, requestJson: undefined, responseHeaders: {} },
      ...{ actorTenant: null, actorRole: null, credentialFingerprint: null },
      responseBody: status === 200 ? JSON.stringify({ note: VALUE }) : '{}',
      responseJson: status === 200 ? { note: VALUE } : {},
    }) as unknown as RecordedProveExchange

  /** Mia is shown the page, and neither a visitor nor made-up credentials are: then a guest asks. */
  async function askAsGuest({ core, state, counters }: ReturnType<typeof roundOver>) {
    const probe = read('probe', 1, 'mia', 200)
    state.exchanges.push(probe, read('visitor', 2, 'anonymous', 401))
    const plan = { placement: 'any', keepSecrets: [VALUE] } as const
    await sendPageTwins(core, state, probe, plan, async () =>
      ok(read('made_up', 3, 'anonymous', 401)),
    )
    return { twin: state.choreography.madeUpTwins.get('probe'), counters }
  }

  test('a bug of ours is thrown on, never told as a start page that did not answer', async () => {
    const bug = new TypeError('x is not a function')
    await assert.rejects(askAsGuest(failing(bug)), bug)
  })

  test('a dropped connection leaves the page unjudged', async () => {
    const { twin } = await askAsGuest(failing(coded('ECONNRESET')))
    assert.equal(twin?.kind, 'unobserved')
    assert.deepEqual(twin.answer, { kind: 'no_response', reason: 'start_page_ECONNRESET' })
  })

  /** A round that runs on one copy of the target, with a guest page at an address of its own. */
  function onCopy() {
    const round = roundOver(async () => ({ status: 200, headers: {}, body: '' }), {
      guestEntryPages: () => [{ url: `${SECOND}/welcome`, cookieDomains: null }],
    })
    const copy = {
      ...{ forkId: 'kovo_fork_0000000000000001', origin: 'http://127.0.0.1:42001' },
      dbSnapshots: { kind: 'unavailable', reason: 'test_no_fork_db' } as const,
      ...{ ...FRESH_FORK_POD, ...FORK_IDLE, fsSentinel: { kind: 'not_armed' } as const },
      dispose: async () => undefined,
    }
    Object.assign(round.state, { fork: proofForkLedger(copy, ORIGIN) })
    return round
  }

  test('a page of an address the copy does not serve has no guest to compare with', async () => {
    const { twin, counters } = await askAsGuest(onCopy())
    assert.equal(twin?.kind, 'settled')
    assert.ok(counters.includes('coding_prove.anon_control.entry_page_off_fork'))
  })

  test('a page the round may not ask for, its copy being left, stays unjudged', async () => {
    const round = onCopy()
    await releaseRoundFork(round.state, round.core)
    const { twin, counters } = await askAsGuest(round)
    assert.equal(twin?.kind, 'unobserved')
    assert.ok(!counters.includes('coding_prove.anon_control.entry_page_off_fork'))
  })
})
