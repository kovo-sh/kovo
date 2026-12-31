/**
 * Commit-time redeemed-bearer custody (`prove-redeemed-token-custody.ts`): once a round declares its `credentialPath`,
 * the credential an anonymous `2xx` response of that round mints is registered for `(run, round, origin)` the moment
 * the response lands, so the script's anonymous `Authorization: Bearer` probe is admitted without a prior
 * a `redeem` slot; binding that slot stays the same idempotent registration. Persona-authenticated, non-`2xx`,
 * cleanup, cross-origin, vault-custody and saturated-custody credentials never register, and an unregistered anonymous
 * Bearer stays `forbidden_header` with the actionable `credentialPath` / `redeem` slot hint.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import { EPHEMERAL_TOKEN_SCAN_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { createSeamRoundCustody } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import {
  type ProveRedeemedTokenPort,
  registerRoundRedeemedTokens,
} from '../src/server/verify/coding-prove/prove-redeemed-token-custody.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

type Hooks = { readonly after: (fn: () => unknown) => void }

const MINTED = 'at-minted-c3a91f7e2b5d0a44'
const PERSONA_TOKEN = 'tok-cc-5e1d7a3b9f20'
const REGISTERED = 'coding_prove.redeemed_token.registered'
const REFUSED = 'coding_prove.redeemed_token.refused'

/** Padding leaves ahead of the credential clip the broker's bounded H-8 response-token scan: only custody admits it. */
const PADDING = Object.fromEntries(
  Array.from({ length: EPHEMERAL_TOKEN_SCAN_BUDGETS.maxCandidatesPerResponse + 1 }, (_, i) => [
    `audit_${i}`,
    `audit-trail-entry-${String(i).padStart(4, '0')}-0f3c`,
  ]),
)

const json = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/**
 * `/token` mints `MINTED` (200, or 400 for `client_id=refused` — the body still carries the leaf); `/clients` answers
 * 200 only to `Bearer MINTED`. `seen` records every Bearer `/clients` received on the wire.
 */
async function target(t: Hooks) {
  const seen: string[] = []
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
      if (url.pathname === '/token') {
        const status = new URLSearchParams(body).get('client_id') === 'refused' ? 400 : 200
        return json(res, status, { ...PADDING, access_token: MINTED })
      }
      if (url.pathname === '/clients') {
        seen.push(bearer)
        return json(res, bearer === MINTED ? 200 : 401, { ok: bearer === MINTED })
      }
      json(res, 404, {})
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      cc: { headers: { Authorization: `Bearer ${PERSONA_TOKEN}` }, tenant: 't1', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  const run = (script: string, args: Readonly<Record<string, unknown>> = {}) =>
    rt.kernel.runProofScript({
      oracle: 'credential_redemption',
      mode: 'leaked_secret',
      args,
      script,
    })
  return { rt, seen, run }
}

const DECLARED = { secretLeafPath: '/client_secret', credentialPath: '/access_token' }
const redeemAs = (who: string, clientId = 'app-a') =>
  `kovo.user('${who}').fetch('/token', { method: 'POST', form: { client_id: '${clientId}', client_secret: 's-1' } })`
const probeWith = (
  opts = '',
) => `const bearer = async res => ({ Authorization: 'Bearer ' + (await res.json()).access_token })
const headers = await bearer(r)
await kovo.probe(() => kovo.users.anon.fetch('/clients', { headers })${opts})`
const PROBE = probeWith()

const assertForbiddenWithHint = (out: { reasonCode?: string; hint?: string }): void => {
  assert.equal(out.reasonCode, 'BROKER_DENIED', JSON.stringify(out))
  assert.ok(out.hint?.includes('forbidden_header'), JSON.stringify(out))
  assert.ok(
    out.hint?.includes("kovo.probe(fn, { params: { credentialPath: '/access_token' } })"),
    String(out.hint),
  )
  assert.ok(out.hint?.includes("kovo.control('redeem', fn)"), String(out.hint))
}

test('declared credentialPath: an anonymous 2xx redemption registers at commit, the Bearer probe is admitted', async t => {
  const { rt, seen, run } = await target(t)
  const out = await run(`const r = await ${redeemAs('anonymous')}\n${PROBE}`, DECLARED)
  assert.notEqual(out.reasonCode, 'BROKER_DENIED', JSON.stringify(out))
  assert.deepEqual(seen, [MINTED], 'the anonymous Bearer probe reached the wire')
  assert.equal(rt.counters()[REGISTERED], 1, JSON.stringify(rt.counters()))
})

test('a --args credentialPath pointer string declares the leaf too (the one parseProveJsonPath grammar)', async t => {
  const { seen, rt } = await target(t)
  const out = await rt.kernel.runProofScript({
    oracle: 'credential_redemption',
    mode: 'leaked_secret',
    args: { credentialPath: '/access_token' },
    script: `const r = await ${redeemAs('anonymous')}\n${PROBE}`,
  })
  assert.notEqual(out.reasonCode, 'BROKER_DENIED', JSON.stringify(out))
  assert.deepEqual(seen, [MINTED])
})

test('a redeem slot stays supported and idempotent with the commit-time registration', async t => {
  const { rt, seen, run } = await target(t)
  const out = await run(
    `const r = await kovo.control('redeem', () => ${redeemAs('anonymous')})\n${probeWith(`, { params: ${JSON.stringify(DECLARED)} }`)}`,
    DECLARED,
  )
  assert.notEqual(out.reasonCode, 'BROKER_DENIED', JSON.stringify(out))
  assert.deepEqual(seen, [MINTED])
  assert.equal(
    rt.counters()[REGISTERED],
    1,
    'one registration across commit, slot and restated params',
  )
})

test('credentialPath declared after the redemption: the probe params register the already committed response', async t => {
  const { seen, run } = await target(t)
  const out = await run(
    `const r = await ${redeemAs('anonymous')}\n${probeWith(`, { params: ${JSON.stringify(DECLARED)} }`)}`,
  )
  assert.notEqual(out.reasonCode, 'BROKER_DENIED', JSON.stringify(out))
  assert.deepEqual(seen, [MINTED])
})

for (const [label, script, args] of [
  ['no credentialPath declared', `const r = await ${redeemAs('anonymous')}\n${PROBE}`, {}],
  ['a non-2xx response', `const r = await ${redeemAs('anonymous', 'refused')}\n${PROBE}`, DECLARED],
  ['a persona-authenticated response', `const r = await ${redeemAs('cc')}\n${PROBE}`, DECLARED],
] as const) {
  test(`never registered: ${label}; the anonymous Bearer is forbidden_header with the actionable hint`, async t => {
    const { rt, seen, run } = await target(t)
    assertForbiddenWithHint(await run(script, args))
    assert.deepEqual(seen, [], 'the probe never reached the wire')
    assert.equal(rt.counters()[REGISTERED] ?? 0, 0, JSON.stringify(rt.counters()))
  })
}

test('never registered: an afterEach cleanup redemption (post-verdict sub-round, not the round transcript)', async t => {
  const { rt, run } = await target(t)
  await run(`afterEach(async () => { await ${redeemAs('anonymous')} })`, DECLARED)
  assert.equal(rt.counters()[REGISTERED] ?? 0, 0, JSON.stringify(rt.counters()))
})

// ===== production seam port: origin scope, vault custody, saturated custody =====

const ORIGIN = 'https://app-a.redeem.example'
const OTHER = 'https://app-b.redeem.example'
const VAULT_TOKEN = 'vault-persona-token-fedcba9876543210'

function anonExchange(id: string, origin: string, token: string): RecordedProveExchange {
  return {
    exchangeId: id,
    origin,
    status: 200,
    actorPersona: 'anonymous',
    responseJson: { access_token: token },
  } as unknown as RecordedProveExchange
}

/** A round none of whose exchanges dialed a fork. */
const LIVE = { scopes: [] }

function declaredRound(session: string, exchanges: RecordedProveExchange[]) {
  const bindings = newProveRoundBindings({ credentialPath: '/access_token' })
  return { session, bindings, exchanges, fork: LIVE }
}

function countersSink() {
  const counters: Record<string, number> = {}
  return {
    counters,
    count: (n: string, d = 1) => void (counters[n] = (counters[n] ?? 0) + d),
  }
}

test('seam port: a commit-registered credential is admitted on its own origin only; vault custody never', async t => {
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{}',
    }),
  })
  t.after(() => broker.closeTransport())
  const seam = createTestExecutionSeam({
    storage: realRunStore(after, { runs: ['run-a'] }).store,
    v9ProveRoundBroker: { workerId: 'w-commit', broker },
  })
  const rounds = createSeamRoundCustody(
    { runId: 'run-a', seam, counters: new Map(), bump: () => undefined },
    async () => {
      throw new Error('no prove send in this test')
    },
  )
  const sink = countersSink()
  const round = declaredRound('r1:1', [
    anonExchange('x1', ORIGIN, MINTED),
    anonExchange('x2', ORIGIN, VAULT_TOKEN),
  ])
  registerRoundRedeemedTokens(rounds.redeemedTokens, round, sink.count)
  registerRoundRedeemedTokens(rounds.redeemedTokens, round, sink.count)
  assert.equal(sink.counters[REGISTERED], 2, 'each exchange read once (idempotent)')
  const vault = {
    id: 'persona-member',
    handle: 'member',
    roleLabel: 'member',
    originAllowlist: [ORIGIN, OTHER],
    authKind: 'header',
    headerName: 'Authorization',
    secret: `Bearer ${VAULT_TOKEN}`,
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  const grant: Grant = {
    origin: ORIGIN,
    tier: 2,
    allowLocalLab: false,
    maxRpsPerOrigin: 100,
    canRead: o => o === ORIGIN || o === OTHER,
    audit: () => {},
    personas: new Map([[vault.handle, vault]]),
  }
  const send = (token: string, over: Partial<BrokerHttpRequest> = {}) =>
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
  const forbiddenWithHint = (err: unknown) =>
    err instanceof BrokerDenied &&
    err.reasonCode === 'forbidden_header' &&
    err.message.includes('credentialPath') &&
    err.message.includes("kovo.control('redeem', fn)")
  assert.equal((await send(MINTED)).status, 200)
  await assert.rejects(send(MINTED, { origin: OTHER }), forbiddenWithHint, 'cross-origin')
  await assert.rejects(send(VAULT_TOKEN), forbiddenWithHint, 'vault custody secret')
  await assert.rejects(send('never-minted-token-0123456789ab'), forbiddenWithHint, 'unregistered')
})

test('custody port: saturated / unavailable custody and foreign-role exchanges register nothing', () => {
  const calls: Array<{ origin: string }> = []
  const saturated: ProveRedeemedTokenPort = {
    kind: 'bound',
    register: (_s, origin) => (calls.push({ origin }), { kind: 'custody_saturated' }),
    bindBearer: () => null,
  }
  const sink = countersSink()
  const handshakeHop = { ...anonExchange('x2', ORIGIN, MINTED), roleTag: 'handshake' }
  const round = declaredRound('r1:1', [
    anonExchange('x1', OTHER, MINTED),
    handshakeHop as RecordedProveExchange,
  ])
  registerRoundRedeemedTokens(saturated, round, sink.count)
  assert.deepEqual(
    calls,
    [{ origin: OTHER }],
    "registered only for the minting exchange's own origin",
  )
  assert.equal(sink.counters[REGISTERED] ?? 0, 0)
  assert.equal(sink.counters[REFUSED], 1)
  const unavailable = countersSink()
  registerRoundRedeemedTokens(
    { kind: 'unavailable', reason: 'test' },
    declaredRound('r2:1', [anonExchange('x1', ORIGIN, MINTED)]),
    unavailable.count,
  )
  assert.deepEqual(unavailable.counters, { 'coding_prove.redeemed_token.unavailable': 1 })
})

// ===== a malformed / absent credentialPath is counted, never a silent skip =====

test('custody port: a malformed credentialPath is counted once and registers nothing', () => {
  const calls: string[] = []
  const port: ProveRedeemedTokenPort = {
    kind: 'bound',
    register: (_s, origin) => (
      calls.push(origin),
      { kind: 'registered', registered: 1, refused: 0, clipped: 0 }
    ),
    bindBearer: () => null,
  }
  for (const credentialPath of ['', 42, ['access_token', '']]) {
    const sink = countersSink()
    const bindings = newProveRoundBindings({ credentialPath })
    const exchanges = [anonExchange('x1', ORIGIN, MINTED)]
    const round = { session: 'r1:1', bindings, exchanges, fork: LIVE }
    registerRoundRedeemedTokens(port, round, sink.count)
    registerRoundRedeemedTokens(port, round, sink.count)
    assert.deepEqual(
      sink.counters,
      { 'coding_prove.redeemed_token.path_malformed': 1 },
      JSON.stringify(credentialPath),
    )
  }
  assert.deepEqual(calls, [])
})

test('custody port: a dotted --args credentialPath string registers (the shared parseProveJsonPath grammar)', () => {
  const sink = countersSink()
  const port: ProveRedeemedTokenPort = {
    kind: 'bound',
    register: () => ({ kind: 'registered', registered: 1, refused: 0, clipped: 0 }),
    bindBearer: () => null,
  }
  const bindings = newProveRoundBindings({ credentialPath: 'access_token' })
  registerRoundRedeemedTokens(
    port,
    {
      session: 'r1:1',
      bindings,
      exchanges: [anonExchange('x1', ORIGIN, MINTED)],
      fork: LIVE,
    },
    sink.count,
  )
  assert.deepEqual(sink.counters, { [REGISTERED]: 1 })
})

test('custody port: a bound redeem arm with no credentialPath is counted; a plain round stays quiet', () => {
  const port: ProveRedeemedTokenPort = { kind: 'unavailable', reason: 'test' }
  const redeemArm = {
    ...anonExchange('x1', ORIGIN, MINTED),
    roleTag: 'redeem',
  } as RecordedProveExchange
  const bound = countersSink()
  const round = {
    session: 'r1:1',
    bindings: newProveRoundBindings(),
    exchanges: [redeemArm],
    fork: LIVE,
  }
  registerRoundRedeemedTokens(port, round, bound.count)
  registerRoundRedeemedTokens(port, round, bound.count)
  assert.deepEqual(bound.counters, { 'coding_prove.redeemed_token.path_absent': 1 })
  const plain = countersSink()
  registerRoundRedeemedTokens(
    port,
    {
      session: 'r2:1',
      bindings: newProveRoundBindings(),
      exchanges: [anonExchange('x1', ORIGIN, MINTED)],
      fork: LIVE,
    },
    plain.count,
  )
  assert.deepEqual(plain.counters, {})
})
