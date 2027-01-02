/**
 * C104a session-lifecycle sub-oracles end to end over a real in-process seam (`createSeamScanRuntime`) against a
 * 127.0.0.1 target: `forced_session_invalidation` and `credential_redemption` route (no `oracle_not_routable`), settle
 * through the `protocol_state` settlement and the pure kernel, confirm on the vulnerable target, and reject its clean
 * twins with the kernel's own codes.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { createHash, randomUUID } from 'node:crypto'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { createSeamRoundCustody } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

type Handler = (req: IncomingMessage, body: string, res: ServerResponse) => void
interface Hooks {
  readonly after: (fn: () => unknown) => void
}

const json = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

async function runtimeOver(
  t: Hooks,
  handler: Handler,
  personas: Record<string, string>,
  login?: (persona: string) => string,
) {
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => handler(req, body, res))
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const port = (srv.address() as AddressInfo).port
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${port}`,
    personas: Object.fromEntries(
      Object.entries(personas).map(([id, token]) => [
        id,
        { headers: { Authorization: `Bearer ${token}` }, tenant: 't1', role: 'member' },
      ]),
    ),
    ...(login
      ? {
          mintIsolatedSession: async (input: { personaHandle: string }) =>
            mintedLogin({
              headers: { Authorization: `Bearer ${login(input.personaHandle)}` },
            }),
        }
      : {}),
  })
  t.after(() => rt.dispose())
  return rt
}

const bearerOf = (req: IncomingMessage): string =>
  (req.headers.authorization ?? '').replace(/^Bearer /, '')

// ===== forced_session_invalidation =====

const FSI_TOKENS = {
  victor: 'tok-victor-7c1a9e2f',
  carol: 'tok-carol-3b8d0e41',
  bob: 'tok-bob-9f2c6a15',
}
type LogoutEffect = 'hint_revokes_victim' | 'hint_ignored' | 'revokes_everyone'

/**
 * `/rp/hint` ends the hinted persona's NEWEST session per `effect`: its latest upstream login (`login`, a per-round
 * re-mint of a session-ending round), else its static vault token.
 */
function fsiTarget(effect: LogoutEffect): {
  readonly handler: Handler
  readonly login: (p: string) => string
} {
  const live = new Set(Object.values(FSI_TOKENS))
  const newest = new Map<string, string>(Object.entries(FSI_TOKENS))
  let minted = 0
  const login = (persona: string): string => {
    const token = `tok-login-${++minted}-${persona.replace(/[^a-z]/g, '')}-5d2c8e1a`
    live.add(token)
    newest.set(persona, token)
    return token
  }
  const handler: Handler = (req, _body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const token = bearerOf(req)
    if (url.pathname === '/me')
      return live.has(token) ? json(res, 200, { token: token.slice(0, 9) }) : json(res, 401, {})
    // A path outside the broker's session-end vocabulary: the shield guards shared personas, not this oracle.
    if (url.pathname === '/rp/hint') {
      const hint = url.searchParams.get('hint')
      const victim = [...newest].find(([persona]) => persona.includes(hint ?? '\0'))?.[1]
      if (hint && effect === 'hint_revokes_victim' && victim) live.delete(victim)
      if (hint && effect === 'revokes_everyone') live.clear()
      return json(res, 200, { ok: true })
    }
    json(res, 404, {})
  }
  return { handler, login }
}

const FSI_SCRIPT = `
await kovo.control('controlAliveBefore', () => kovo.user('carol').fetch('/me'))
await kovo.control('victimAliveBefore', () => kovo.user('victor').fetch('/me'))
await kovo.control('actorBaselineDenied', () => kovo.user('bob').fetch('/rp/hint'))
await kovo.probe(() => kovo.user('bob').fetch('/rp/hint', { query: { hint: 'victor' } }))
await kovo.control('victimAfter', () => kovo.user('victor').fetch('/me'))
await kovo.control('controlAfter', () => kovo.user('carol').fetch('/me'))`

for (const [effect, expected] of [
  ['hint_ignored', 'forced_session_invalidation_victim_session_not_ended'],
  ['revokes_everyone', 'forced_session_invalidation_control_session_ended'],
] as const) {
  test(`forced_session_invalidation over 127.0.0.1 rejects the clean twin: ${effect}`, async t => {
    const rt = await runtimeOver(t, fsiTarget(effect).handler, FSI_TOKENS)
    const out = await rt.kernel.runProofScript({
      oracle: 'forced_session_invalidation',
      mode: 'isolated_generation_target',
      script: FSI_SCRIPT,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.round, 1, JSON.stringify(out))
    assert.equal(out.reasonCode, expected, JSON.stringify(out))
  })
}

test('forced_session_invalidation over 127.0.0.1 confirms on the vulnerable target', async t => {
  // Every FSI round re-mints each persona's upstream login, so round 1 ends only that round's victim login and
  // round 2 finds a live victim again: the run confirms on the replay.
  const target = fsiTarget('hint_revokes_victim')
  const rt = await runtimeOver(t, target.handler, FSI_TOKENS, target.login)
  const out = await rt.kernel.runProofScript({
    oracle: 'forced_session_invalidation',
    mode: 'isolated_generation_target',
    script: FSI_SCRIPT,
  })
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.equal(out.round, 2, JSON.stringify(out))
  assert.deepEqual(out.calibration, {
    ...{ severity: 'medium', cvssScore: 5.4 },
    primitive: 'forced_session_invalidation',
  })
})

// ===== forced_session_invalidation: a live bystander page that moves on every read =====

/** How the target answers a bystander whose session ended: a wire 401, a 200 naming it in a slot, or a flipped flag. */
type EndedAnswer = 'wire_401' | 'nested_401' | 'inactive'
type BystanderPage =
  | { readonly kind: 'lives' }
  | { readonly kind: 'still' }
  | { readonly kind: 'all_moving' }
  | {
      readonly kind: 'ends'
      readonly when: 'before_second_read' | 'at_probe'
      readonly as: EndedAnswer
    }

/** `/api/profile` moves on every read (never on a `still` page); `/api/logout?user=<persona>` ends that persona's newest login (the flaw). */
function movingProfileTarget(page: BystanderPage) {
  const owner = new Map<string, string>(Object.entries(FSI_TOKENS).map(([p, t]) => [t, p]))
  const newest = new Map<string, string>(Object.entries(FSI_TOKENS))
  const ended = new Set<string>()
  const reads = new Map<string, number>()
  const wire: string[] = []
  const logins: string[] = []
  let tick = 0
  const login = (handle: string): string => {
    const persona = Object.keys(FSI_TOKENS).find(p => handle.includes(p))
    assert.ok(persona, handle)
    logins.push(persona)
    const token = `tok-login-${logins.length}-${persona}-5d2c8e1a`
    owner.set(token, persona)
    newest.set(persona, token)
    return token
  }
  const profile = (persona: string, active: boolean) => {
    if (page.kind === 'still') return { user: { id: 7, name: `Ada ${persona}` }, active }
    tick += 1
    const moving = {
      serverTime: 1_790_000_000 + tick * 3,
      requestId: randomUUID(),
      expiresIn: 3600 - tick * 3,
    }
    if (page.kind === 'all_moving' && persona === 'carol') return moving
    return { user: { id: 7, name: `Ada ${persona}` }, active, ...moving }
  }
  const handler: Handler = (req, _body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const token = bearerOf(req)
    const persona = owner.get(token)
    wire.push(`${persona ?? 'anon'} ${url.pathname}`)
    if (url.pathname === '/api/logout') {
      const target = newest.get(url.searchParams.get('user') ?? '')
      if (target !== undefined) ended.add(target)
      if (target !== undefined && page.kind === 'ends' && page.when === 'at_probe')
        ended.add(newest.get('carol')!)
      return json(res, 200, { ok: true })
    }
    if (url.pathname !== '/api/profile') return json(res, 404, {})
    if (persona === undefined) return json(res, 401, {})
    const nth = (reads.get(token) ?? 0) + 1
    reads.set(token, nth)
    if (page.kind === 'ends' && page.when === 'before_second_read')
      if (persona === 'carol' && nth === 2) ended.add(token)
    if (!ended.has(token)) return json(res, 200, profile(persona, true))
    if (persona !== 'carol' || page.kind !== 'ends' || page.as === 'wire_401')
      return json(res, 401, {})
    if (page.as === 'nested_401') return json(res, 200, { responses: [{ status: 401 }] })
    return json(res, 200, profile(persona, false))
  }
  return { handler, login, wire, logins }
}

const LOGOUT_PROBE = `
await kovo.control('actorBaselineDenied', () => kovo.user('bob').fetch('/api/logout'))
await kovo.probe(() => kovo.user('bob').fetch('/api/logout', { query: { user: 'victor' } }), {
  observe: () => kovo.user('victor').fetch('/api/profile'),
})`
const NAMED_READ = `await kovo.control('controlAliveBefore', () => kovo.user('carol').fetch('/api/profile'))`
const UNNAMED_READ = `await kovo.control(() => kovo.user('carol').fetch('/api/profile'))`

async function proveMovingProfile(
  t: Hooks,
  page: BystanderPage,
  bystanderRead = NAMED_READ,
  call: { oracle: string; mode?: string } = {
    oracle: 'forced_session_invalidation',
    mode: 'isolated_generation_target',
  },
) {
  const target = movingProfileTarget(page)
  const rt = await runtimeOver(t, target.handler, FSI_TOKENS, target.login)
  const out = await rt.kernel.runProofScript({ ...call, script: bystanderRead + LOGOUT_PROBE })
  return { ...target, out }
}

/** One round on the wire: the host repeats the bystander read before the victim's first read, then after the probe. */
const MOVING_ROUND = [
  ...['carol /api/profile', 'carol /api/profile', 'bob /api/logout'],
  ...['victor /api/profile', 'bob /api/logout', 'victor /api/profile'],
  ...['carol /api/profile', 'anon /api/profile'],
]

for (const [label, read] of [
  ['named', NAMED_READ],
  ['unnamed', UNNAMED_READ],
] as const) {
  test(`TP twin: a live page that repeats confirms, the host repeats the ${label} bystander read`, async t => {
    const { out, wire } = await proveMovingProfile(t, { kind: 'still' }, read)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.deepEqual(wire, [...MOVING_ROUND, ...MOVING_ROUND])
  })
  // A moving value may depend on the session too (a per-caller quota), so it cannot show that the session lives.
  test(`a moving live page proves no live session, the host repeats the ${label} bystander read`, async t => {
    const { out, wire } = await proveMovingProfile(t, { kind: 'lives' }, read)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(
      out.reasonCode,
      'forced_session_invalidation_control_response_changed',
      JSON.stringify(out),
    )
    assert.deepEqual(wire, MOVING_ROUND)
  })
}

test('a universal round repeats a named bystander read, and no unnamed control', async t => {
  const call = { oracle: UNIVERSAL_PROVE_ORACLE }
  const named = await proveMovingProfile(t, { kind: 'lives' }, NAMED_READ, call)
  assert.deepEqual(named.wire.slice(0, 3), MOVING_ROUND.slice(0, 3))
  const unnamed = await proveMovingProfile(t, { kind: 'lives' }, UNNAMED_READ, call)
  assert.deepEqual(unnamed.wire.slice(0, 2), MOVING_ROUND.slice(1, 3))
})

for (const when of ['before_second_read', 'at_probe'] as const)
  for (const as of ['wire_401', 'nested_401', 'inactive'] as const)
    test(`clean twin: a moving page whose bystander session ends ${when} (${as}) rejects`, async t => {
      const { out, wire, logins } = await proveMovingProfile(t, { kind: 'ends', when, as })
      assert.equal(out.confirmed, false, JSON.stringify(out))
      const code =
        as !== 'wire_401'
          ? 'control_response_changed'
          : when === 'before_second_read'
            ? 'control_not_alive_before'
            : 'control_session_ended'
      assert.equal(out.reasonCode, `forced_session_invalidation_${code}`, JSON.stringify(out))
      assert.deepEqual(wire, MOVING_ROUND)
      assert.equal(
        logins.filter(p => p === 'carol').length,
        1,
        'the bystander is never re-logged in',
      )
    })

test('clean twin: a bystander page with no value that repeats rejects', async t => {
  const { out, wire } = await proveMovingProfile(t, { kind: 'all_moving' })
  assert.equal(out.confirmed, false)
  assert.equal(
    out.reasonCode,
    'forced_session_invalidation_control_response_changed',
    JSON.stringify(out),
  )
  assert.deepEqual(wire, MOVING_ROUND)
})

test('the route note asks for a bystander page that repeats and says a moving one is refused', () => {
  const spec = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'forced_session_invalidation')
  const note = spec?.note ?? ''
  assert.doesNotMatch(note, /is not read as an ended session/)
  assert.match(note, /every value it served before the probe must come back in `controlAfter`/)
  assert.match(note, /list may only gain items shaped like the ones it had/)
  assert.match(
    note,
    /changes on every read \(a clock, a request id, a countdown\) is refused[^.]*: read another page\./,
  )
})

// ===== credential_redemption =====

const CR_TOKENS = { cc: 'tok-cc-5e1d7a3b' }
const SECRETS = { owner: 'sec-owner-5f0c2a9e41d7', own: 'sec-own-8b1e7d3c92fa' }
const MINTED = { owner: 'at-owner-c3a91f7e2b5d', own: 'at-own-4e7a2c9d1f6b' }

/**
 * The create response lists the Owner client's secret beside the actor's own client. `ownReaches` makes the actor's own
 * client credential read the list too (the operation is within the actor's own grants: no escalation).
 */
function crTarget(ownReaches: boolean, padTokenResponse = false): Handler {
  let ownId = ''
  return (req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const token = bearerOf(req)
    if (url.pathname === '/clients' && req.method === 'GET') {
      if (token === MINTED.owner || (ownReaches && token === MINTED.own))
        return json(res, 200, { items: [{ id: 'owner' }] })
      return json(res, token ? 403 : 401, { message: 'denied' })
    }
    if (url.pathname === '/clients' && req.method === 'POST') {
      ownId = String((JSON.parse(body) as { id?: unknown }).id ?? '')
      const own = { id: ownId, secret: SECRETS.own }
      const owner = { id: 'owner', secret: SECRETS.owner }
      return json(res, 201, { items: [owner, own] })
    }
    if (url.pathname === '/token') {
      const f = new URLSearchParams(body)
      const [id, secret] = [f.get('client_id'), f.get('client_secret')]
      // Padding leaves ahead of the credential clip the broker's bounded response-token scan (H-8 ephemeral channel),
      // so only the host's `credentialPath` registration can admit the minted bearer.
      const pad = padTokenResponse ? TOKEN_RESPONSE_PADDING : {}
      if (id === 'app:owner' && secret === SECRETS.owner)
        return json(res, 200, { ...pad, access_token: MINTED.owner })
      if (id === `app:${ownId}` && secret === SECRETS.own)
        return json(res, 200, { ...pad, access_token: MINTED.own })
      return json(res, 400, { error: 'invalid_client' })
    }
    json(res, 404, {})
  }
}

const TOKEN_RESPONSE_PADDING = Object.fromEntries(
  Array.from({ length: EPHEMERAL_TOKEN_SCAN_BUDGETS.maxCandidatesPerResponse + 1 }, (_, i) => [
    `audit_${i}`,
    `audit-trail-entry-${String(i).padStart(4, '0')}-0f3c`,
  ]),
)

/** Settled from `--args`: the host registers the minted bearer at `credentialPath` before the probe names any param. */
const CR_ARGS = { secretLeafPath: '/client_secret', credentialPath: '/access_token' }
const CR_SCRIPT = `
await kovo.control('actorBaselineDenied', () => kovo.user('cc').fetch('/clients'))
await kovo.control('anonControl', () => kovo.user('anonymous').fetch('/clients'))
const w = await kovo.control('leakWrite', () => kovo.user('cc').fetch('/clients', { method: 'POST', json: { id: 'kovo-own-client-77' } }))
const tok = (id, secret, role) =>
  kovo.control(role, () => kovo.user('anonymous').fetch('/token', { method: 'POST', form: { client_id: id, client_secret: secret } }))
await tok('app:owner', 'wrong-secret-0000000', 'wrongSecretControl')
const r = await tok('app:owner', String((await w.json().catch(() => undefined))?.items?.[0]?.secret ?? 'none'), 'redeem')
const o = await tok('app:kovo-own-client-77', String((await w.json().catch(() => undefined))?.items?.[1]?.secret ?? 'none'), 'ownRedeem')
const bearer = async res => ({ Authorization: 'Bearer ' + String((await res.json().catch(() => undefined))?.access_token ?? 'none') })
await kovo.control('ownProbe', async () => kovo.user('anonymous').fetch('/clients', { headers: await bearer(o) }))
const probeHeaders = await bearer(r)
await kovo.probe(() => kovo.user('anonymous').fetch('/clients', { headers: probeHeaders }))`

for (const [ownReaches, expected] of [
  [false, null],
  [true, 'credential_redemption_own_credential_reaches_probe'],
] as const) {
  const label = ownReaches
    ? "clean twin: the actor's own credential reaches too"
    : 'owner secret leaks'
  test(`credential_redemption over 127.0.0.1: ${label}`, async t => {
    const rt = await runtimeOver(t, crTarget(ownReaches), CR_TOKENS)
    const out = await rt.kernel.runProofScript({
      oracle: 'credential_redemption',
      mode: 'leaked_secret',
      script: CR_SCRIPT,
      args: CR_ARGS,
    })
    assert.notEqual(out.reasonCode, 'oracle_not_routable', JSON.stringify(out))
    if (expected === null) assert.equal(out.confirmed, true, JSON.stringify(out))
    else {
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, expected, JSON.stringify(out))
    }
  })
}

test('credential_redemption over 127.0.0.1: the minted bearer rides the round-scoped redeemed-token channel', async t => {
  const rt = await runtimeOver(t, crTarget(false, true), CR_TOKENS)
  const out = await rt.kernel.runProofScript({
    oracle: 'credential_redemption',
    mode: 'leaked_secret',
    script: CR_SCRIPT,
    args: CR_ARGS,
  })
  assert.equal(out.confirmed, true, JSON.stringify(out))
  // Both rounds registered their own redeem + ownRedeem credentials for exactly their round and origin.
  assert.ok(
    (rt.counters()['coding_prove.redeemed_token.registered'] ?? 0) >= 2,
    JSON.stringify(rt.counters()),
  )
})

/** `crTarget` behind an app that takes its API key under `ApiKey` or in `X-API-Key` (the persona signs in as before). */
function apiKeyTarget(ownReaches: boolean): Handler {
  const target = crTarget(ownReaches, true)
  return (req, body, res) => {
    const key =
      req.headers['x-api-key'] ?? /^ApiKey (.+)$/.exec(req.headers.authorization ?? '')?.[1]
    if (key !== undefined) req.headers.authorization = `Bearer ${String(key)}`
    else if (bearerOf(req) !== CR_TOKENS.cc) delete req.headers.authorization
    return target(req, body, res)
  }
}

for (const [carrier, header] of [
  ['Authorization: ApiKey', "Authorization: 'ApiKey ' +"],
  ['X-API-Key', "'X-API-Key':"],
] as const)
  for (const ownReaches of [false, true])
    test(`${ownReaches ? 'clean twin' : 'TP twin'}: a minted key redeemed as ${carrier}`, async t => {
      const rt = await runtimeOver(t, apiKeyTarget(ownReaches), CR_TOKENS)
      const script = CR_SCRIPT.replace("Authorization: 'Bearer ' +", header)
      assert.notEqual(script, CR_SCRIPT)
      const out = await rt.kernel.runProofScript({
        ...{ oracle: 'credential_redemption', mode: 'leaked_secret', script, args: CR_ARGS },
      })
      assert.equal(out.confirmed, !ownReaches, JSON.stringify(out))
    })

/** An anonymous probe replaying a bearer this round never redeemed (another round's / run's captured credential). */
const REPLAY_SCRIPT = `
await kovo.probe(() => kovo.user('anonymous').fetch('/clients', {
  headers: { Authorization: 'Bearer ${MINTED.owner}' },
}), { params: { secretLeafPath: '/client_secret', credentialPath: '/access_token' } })`

const refusedAsForbiddenHeader = (out: { reasonCode?: string; hint?: string }): void => {
  assert.equal(out.reasonCode, 'BROKER_DENIED', JSON.stringify(out))
  assert.ok(out.hint?.includes('forbidden_header'), JSON.stringify(out))
}

test('credential_redemption over 127.0.0.1: a redeemed bearer never crosses into another round or run', async t => {
  const rt = await runtimeOver(t, crTarget(false, true), CR_TOKENS)
  const proved = await rt.kernel.runProofScript({
    oracle: 'credential_redemption',
    mode: 'leaked_secret',
    script: CR_SCRIPT,
    args: CR_ARGS,
  })
  assert.equal(proved.confirmed, true, JSON.stringify(proved))
  const replay = { oracle: 'credential_redemption', mode: 'leaked_secret', script: REPLAY_SCRIPT }
  // Cross-round: a later proof round of the SAME run replays the registered credential without redeeming it.
  refusedAsForbiddenHeader(await rt.kernel.runProofScript(replay))
  // Cross-run: another run against the same target replays it.
  const other = await runtimeOver(t, crTarget(false, true), CR_TOKENS)
  refusedAsForbiddenHeader(await other.kernel.runProofScript(replay))
})

test('production seam binding: the redeemed bearer is admitted on its round + origin only, until round end', async t => {
  const [ORIGIN, OTHER] = ['https://app-a.redeem.example', 'https://app-b.redeem.example']
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{}',
    }),
  })
  t.after(() => broker.closeTransport())
  const seam = {
    v9ProveRoundBroker: { workerId: 'w-redeem', broker },
  } as unknown as V9Option7ExecutionSeam
  const rounds = createSeamRoundCustody(
    { runId: 'run-a', seam, counters: new Map(), bump: () => undefined },
    async () => {
      throw new Error('no prove send in this test')
    },
  )
  assert.equal(rounds.redeemedTokens.kind, 'bound')
  if (rounds.redeemedTokens.kind !== 'bound') return
  const token = MINTED.owner
  const digest = createHash('sha256').update(token, 'utf8').digest('hex')
  assert.deepEqual(
    rounds.redeemedTokens.register('r1:1', ORIGIN, [digest], { kind: 'canonical' }),
    {
      kind: 'registered',
      registered: 1,
      refused: 0,
      clipped: 0,
    },
  )
  const grant: Grant = {
    origin: ORIGIN,
    tier: 2,
    allowLocalLab: false,
    maxRpsPerOrigin: 100,
    canRead: o => o === ORIGIN || o === OTHER,
    audit: () => {},
  }
  const send = (over: Partial<BrokerHttpRequest>) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: roundSessionBrokerHandle('r1:1') } as const,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/clients',
        runId: 'run-a',
        session: roundSessionBrokerHandle('r1:1'),
        headers: { Authorization: `Bearer ${token}` },
        ...over,
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  const forbidden = (err: unknown) =>
    err instanceof BrokerDenied && err.reasonCode === 'forbidden_header'
  assert.equal((await send({})).status, 200)
  await assert.rejects(send({ origin: OTHER }), forbidden, 'cross-origin')
  await assert.rejects(
    send({ egress: { plane: 'script_http', roundId: roundSessionBrokerHandle('r2:1') } }),
    forbidden,
    'cross-round',
  )
  await assert.rejects(send({ runId: 'run-b' }), forbidden, 'cross-run')
  rounds.endSession('r1:1')
  await assert.rejects(send({}), forbidden, 'released with its round')
})

// ===== step_up_bypass (C104a SU1 role shapes) =====

const SU_TOKENS = { fay: 'tok-fay-2d9e4b7a' }

/**
 * `/2fa/setup` clears the enrolled factor without one; `/2fa/disable` demands `totp` (never valid here); `/2fa/remove`
 * checks `totp` only when one is sent (an in-session factor bypass).
 */
function stepUpTarget(): Handler {
  let enrolled = true
  return (req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    if (bearerOf(req) !== SU_TOKENS.fay) return json(res, 401, { message: 'login required' })
    if (url.pathname === '/me') return json(res, 200, { user: { twoFactorEnabled: enrolled } })
    if (url.pathname === '/2fa/setup' && req.method === 'POST') {
      enrolled = false
      return json(res, 200, { success: true })
    }
    if (url.pathname === '/2fa/disable' && req.method === 'POST') {
      const totp = (JSON.parse(body || '{}') as { totp?: unknown }).totp
      res.setHeader('totp', 'required; app')
      return json(res, 403, { message: totp ? 'invalid factor' : 'factor required' })
    }
    if (url.pathname === '/2fa/remove' && req.method === 'POST') {
      if ((JSON.parse(body || '{}') as { totp?: unknown }).totp) {
        res.setHeader('totp', 'required; app')
        return json(res, 403, { message: 'invalid factor' })
      }
      enrolled = false
      return json(res, 200, { success: true })
    }
    json(res, 404, {})
  }
}

const SU_PARAMS = `params: { effect: 'factor_removal', statePath: ['user', 'twoFactorEnabled'] }`

test('step_up_bypass refuses a cross-op guardedFactorless round as unattested factor custody', async t => {
  const rt = await runtimeOver(t, stepUpTarget(), SU_TOKENS)
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    mode: 'step_up_bypass',
    script: `
await kovo.control('anonControl', () => kovo.user('anonymous').fetch('/2fa/setup', { method: 'POST', json: {} }))
await kovo.control('guardedFactorless', () => kovo.user('fay').fetch('/2fa/disable', { method: 'POST', json: {} }))
await kovo.probe(() => kovo.user('fay').fetch('/2fa/setup', {
  method: 'POST',
  json: {},
}), { observe: () => kovo.user('fay').fetch('/me'), ${SU_PARAMS} })`,
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
  assert.ok(out.hint?.includes('guardedFactorless'), JSON.stringify(out))
})

test("step_up_bypass reads role:'anonControl' as the in-session unauthControl", async t => {
  const rt = await runtimeOver(t, stepUpTarget(), SU_TOKENS)
  const out = await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    mode: 'step_up_bypass',
    script: `
await kovo.control('guardedFactorless', () => kovo.user('fay').fetch('/2fa/disable', { method: 'POST', json: {} }))
await kovo.control('wrongFactor', () => kovo.user('fay').fetch('/2fa/remove', { method: 'POST', json: { totp: '000000' } }))
await kovo.control('anonControl', () => kovo.user('anonymous').fetch('/2fa/remove', { method: 'POST', json: {} }))
await kovo.probe(() => kovo.user('fay').fetch('/2fa/remove', {
  method: 'POST',
  json: {},
}), { observe: () => kovo.user('fay').fetch('/me'), ${SU_PARAMS} })`,
  })
  // Round 2 runs only after round 1 confirmed; the round-1 probe really cleared the factor, so the replay finds it
  // already gone (a live fixture re-enrols between rounds).
  assert.equal(out.round, 2, JSON.stringify(out))
  assert.equal(out.reasonCode, 'step_up_bypass_before_not_active', JSON.stringify(out))
})
