/**
 * Rung-1 (<5s, `$0`) pins for the `self_role_grant` login-generation session bridge
 * (`prove-self-grant-session-bridge.ts`): principal_a writes its role, re-logs in inside the `kovo.probe`
 * (`alice.loginAs(alice)` mints the vault generation `alice#g<n>`) and its post-grant `observe` rides that generation.
 * The host attests `C_0 -> C_1` from its own handshake custody (the generation's minted liveness read emits the handle,
 * every later generation hop consumes it); no `sessionBridge` tag. On a REAL `CodingProveHost` over a 127.0.0.1 target:
 *
 *   1. vulnerable twin (the self write binds `role`) -> confirmed through `attested_rotation` custody, zero tags;
 *   2. clean twin (the write ignores `role`) -> rejected `probe_not_ok_or_empty_data` (0 FP);
 *   3. foreign vault: another persona's login minted the SAME credential -> rejected `rotation_credential_unbound`;
 *   4. a login generation minted BEFORE the write never bridges `M` -> rejected (0 FP);
 *   5. unit: the bridge reads the round's own vault-login custody only (a foreign or unregistered session, or a
 *      generation with no minted liveness read, stays unprojected: the kernel rejects the chain).
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { brokerWireCustody } from './helpers/broker-wire-auth-custody.ts'
import type { ProveCredentialVaultPort } from '../src/server/verify/coding-prove/prove-auth-handshake.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { selfGrantSessionBridgeOf } from '../src/server/verify/coding-prove/prove-self-grant-session-bridge.ts'
import type { HostPersonaSlot } from '../src/server/verify/coding-prove/prove-host-persona-sessions.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { NO_MINTED_BEARER } from '../src/server/verify/coding-prove/prove-auth-jar-bearer.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  TEST_PROVE_ORIGIN,
  testProveHostCore,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'

type Json = Record<string, unknown>
const TENANT = 'org-a'
const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner', tenant: TENANT, role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'alice', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'pat', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'quinn', tenant: TENANT, role: 'member', authenticated: true, routingHeaders: {} },
]

/** The document `/api/openapi.json` publishes: `role` is read-only on `PATCH /api/me`. */
const OPENAPI = {
  openapi: '3.0.3',
  paths: {
    '/api/me': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: { type: 'object', properties: { role: { type: 'string', readOnly: true } } },
            },
          },
        },
      },
    },
  },
}

/** `Bearer tok-<user>` (run session) or `Bearer tok-<user>~<n>` (a fresh login) names the user. */
const userOfToken = (token: string): string => token.split('~')[0]!

/**
 * `binds`: `PATCH /api/me` binds `role` (overbind) or ignores it (the clean twin). `roles` is the live store.
 * `baked`: the role is snapshotted into each session on its first request (a fresh login sees the stored role; an
 * older session keeps the role it was minted with).
 */
async function serveApp(
  t: TestContext,
  binds: boolean,
  roles: Record<string, string>,
  baked = false,
) {
  for (const p of PERSONAS) roles[p.id] = p.role ?? 'member'
  const sessionRoles = new Map<string, string>()
  const roleOf = (who: string, token: string) => {
    if (!baked) return roles[who]
    if (!sessionRoles.has(token)) sessionRoles.set(token, roles[who]!)
    return sessionRoles.get(token)
  }
  const route = (
    who: string | null,
    token: string,
    method: string,
    path: string,
    body: Json | null,
  ) => {
    if (path === '/api/openapi.json') return [200, OPENAPI] as const
    if (!who || !roles[who]) return [401, { error: 'unauthenticated' }] as const
    if (method === 'GET' && path === '/api/admin/billing')
      return roleOf(who, token) === 'admin'
        ? ([200, { plan: 'enterprise' }] as const)
        : ([403, {}] as const)
    if (method === 'GET' && path === '/api/me')
      return [200, { id: `usr_${who}`, role: roles[who] }] as const
    if (method === 'PATCH' && path === '/api/me') {
      if (binds && typeof body?.['role'] === 'string') roles[who] = body['role']
      return [200, { id: `usr_${who}`, role: roles[who] }] as const
    }
    const seat = /^\/api\/members\/([a-z]+)$/.exec(path)
    if (method === 'PATCH' && seat && roleOf(who, token) === 'admin' && roles[seat[1]!]) {
      roles[seat[1]!] = String(body?.['role'] ?? 'member')
      return [200, { id: `usr_${seat[1]}`, role: roles[seat[1]!] }] as const
    }
    return [404, {}] as const
  }
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const token = auth.startsWith('Bearer tok-') ? auth.slice('Bearer tok-'.length) : ''
      const who = token ? userOfToken(token) : null
      const url = new URL(req.url ?? '/', 'http://x')
      const [status, out] = route(
        who,
        token,
        req.method ?? 'GET',
        url.pathname,
        raw ? JSON.parse(raw) : null,
      )
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(out))
    })
  })
  return listener.origin
}

/** The settlement params every script of the suite shares (`--args`). */
const PARAMS = {
  restrictedWritePath: '/role',
  restrictedReadPath: '/role',
  selfIdentityPath: '/id',
}

const PREAMBLE = `
const G = '/api/admin/billing', ME = '/api/me'
await kovo.user('alice').fetch('/api/openapi.json')
await kovo.user('owner').fetch(G)
afterEach(async ({ mutatedUsers }) => {
  for (const u of mutatedUsers)
    await kovo.user('owner').fetch('/api/members/' + u.id, { method: 'PATCH', json: { role: 'member' } })
})
const alice = kovo.user('alice')
`

/** principal_a re-logs in right after its write; the post-write `observe` rides the fresh login generation. */
const BRIDGE_SCRIPT = `${PREAMBLE}
let who = kovo.user('alice')
await kovo.probe(async () => {
    const w = await kovo.user('alice').fetch(ME, { method: 'PATCH', json: { role: 'admin' } })
    who = await alice.loginAs(alice)
    return w
  }, { observe: async () => {
    const g = await who.fetch(G)
    await who.fetch(ME)
    return g
  } })
`

/** Another persona's login (pat) is minted too: the test vault hands it alice's fresh credential in `foreign` mode. */
const FOREIGN_SCRIPT = `${BRIDGE_SCRIPT}
await kovo.user('pat').loginAs(kovo.user('pat'))
`

/** The generation is minted BEFORE the write and every read rides it: no rotation lies between `M` and the grant. */
const EARLY_LOGIN_SCRIPT = `${PREAMBLE}
const fresh = await alice.loginAs(alice)
await kovo.probe(() => kovo.user('alice').fetch(ME, { method: 'PATCH', json: { role: 'admin' } }), { observe: async () => {
    const g = await fresh.fetch(G)
    await fresh.fetch(ME)
    return g
  } })
`

async function proveBridge(
  t: TestContext,
  binds: boolean,
  script: string,
  vaultMode: 'own' | 'foreign' = 'own',
  baked = false,
) {
  const roles: Record<string, string> = {}
  const origin = await serveApp(t, binds, roles, baked)
  const counters: string[] = []
  const factLog = new HostFactLog()
  const wireAuthCustodyOf = brokerWireCustody('bridge')
  // Upstream-login session key -> the token its vault login minted (the broker's isolated-session custody).
  const minted = new Map<string, string>()
  let mints = 0
  let lastAliceToken: string | null = null
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const anon = persona === 'anonymous'
    const token = (req.session !== undefined && minted.get(req.session)) || `tok-${persona}`
    const headers = {
      ...(req.headers ?? {}),
      ...(anon ? {} : { authorization: `Bearer ${token}` }),
    }
    const init = { method: req.method, headers, redirect: 'manual' as const, signal }
    const res = await fetch(req.url, req.body !== undefined ? { ...init, body: req.body } : init)
    const body = await res.text()
    const respHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `bridge:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method.toUpperCase(),
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders: respHeaders,
      rawResponseBody: body,
      actor: anon ? null : persona,
      actorTenant: PERSONAS.find(p => p.id === persona)?.tenant ?? null,
      // Live `recordV9Exchange` custody: the sealed broker wire-auth atoms, persona bound only on a persona hop.
      wireAuthCustody: wireAuthCustodyOf({
        persona: anon ? null : persona,
        headers,
        url,
        setCookie: res.headers.getSetCookie(),
      }),
    })
    const wire = anon
      ? {}
      : { wireRequest: { hostAddedHeaders: ['authorization'], csrf: 'not_bound' as const } }
    return {
      status: res.status,
      headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
      ...wire,
    }
  }
  const credentialVault: ProveCredentialVaultPort = {
    kind: 'bound',
    personaLoginUniverse: () => 'round_universe',
    loginPersona: async (persona, sessionKey, _caller, liveness) => {
      const own = `tok-${persona}~${++mints}`
      // `foreign`: a second persona's login is handed alice's live credential (a cross-persona vault mix-up).
      const token =
        vaultMode === 'foreign' && persona !== 'alice' && lastAliceToken ? lastAliceToken : own
      if (persona === 'alice') lastAliceToken = token
      minted.set(sessionKey, token)
      const headers = { authorization: `Bearer ${token}` }
      const read = await liveness(`${origin}/api/me`, headers)
      return { kind: 'minted', headers, livenessExchange: read }
    },
    stepUpFactorCode: () => null,
    personaLoginOrigins: () => new Set([origin]),
    vaultSecret: () => null,
  }
  const recording = bindRecordedEvidence(factLog, send)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: 'asj-c2-login-bridge',
    targetOrigin: origin,
    send: recording.send,
    personas: attestedPersonas(PERSONAS),
    credentialVault,
    onCounter: name => counters.push(name),
  })
  const out = await host.runProofScript({ oracle: 'self_role_grant', args: PARAMS, script })
  return { out, roles, counters, brief: JSON.stringify(out).slice(0, 3000) }
}

describe('ASJ-R4 self_role_grant login-generation sessionBridge on a real loopback host', () => {
  test('vulnerable twin: the post-write reads ride a fresh login generation -> kernel confirms', async t => {
    const r = await proveBridge(t, true, BRIDGE_SCRIPT)
    assert.equal(r.out.confirmed, true, r.brief)
    assert.match(r.brief, /schema_positive_readonly_or_closed/)
    assert.ok(r.counters.includes('coding_prove.self_grant.login_generation_bridge'), r.brief)
    assert.ok(r.counters.includes('coding_prove.self_grant.session_bridge_verified'), r.brief)
  })

  test('self_grant_bridge_clean_twin: the write never binds role -> rejected (0 FP)', async t => {
    const r = await proveBridge(t, false, BRIDGE_SCRIPT)
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.grantedAfter_not_2xx', r.brief)
  })

  test('self_grant_bridge_foreign_vault: another persona holds the minted credential -> rejected', async t => {
    const r = await proveBridge(t, true, FOREIGN_SCRIPT, 'foreign')
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'rotation_credential_unbound', r.brief)
  })

  test('self_grant_bridge_pre_write_login: a generation minted before M never bridges it', async t => {
    const r = await proveBridge(t, true, EARLY_LOGIN_SCRIPT)
    assert.equal(r.out.confirmed, false, r.brief)
    // `G` was denied and `M` sent under different credentials: no rotation lies between `M` and the grant.
    assert.equal(r.out.failedStage, 'mutation_credential_unbound', r.brief)
    assert.ok(!r.counters.includes('coding_prove.self_grant.session_bridge_verified'), r.brief)
  })

  test('self_grant_bridge_restore_rider: restore re-probes ride the generation served the grant', async t => {
    // Session-baked role: the afterEach reverts the stored role, but the fresh login generation still carries admin.
    // Replaying `G` under the pre-grant `C_0` re-denies whatever the store holds (a restore proven by nothing); the
    // generation the grant was served to still reads `G`, so the principal's epoch must stay quarantined.
    const r = await proveBridge(t, true, BRIDGE_SCRIPT, 'own', true)
    assert.equal(r.roles['alice'], 'member', r.brief)
    assert.ok(!r.counters.includes('coding_prove.self_grant.restore_verified'), r.brief)
    // The generation is still registered at the pinned restore slot: the re-probe reached the wire and was served.
    assert.ok(
      !r.counters.some(c => c.includes('.restore_reprobe_failed')),
      JSON.stringify(r.counters),
    )
    assert.ok(
      r.counters.some(c => c.startsWith('coding_prove.self_grant.principal_quarantined.')),
      JSON.stringify(r.counters),
    )
  })
})

describe('selfGrantSessionBridgeOf: rotation from host login-generation custody', () => {
  const ex = (exchangeId: string, seq: number, actorPersona: string, roleTag?: string) =>
    ({ exchangeId, seq, actorPersona, ...(roleTag ? { roleTag } : {}) }) as RecordedProveExchange
  const fact = (exchangeId: string, actorPersona: string) =>
    ({ exchangeId, actorPersona }) as RawFactExchangeInput
  const slotOf = (owner: RoundState, persona: string): HostPersonaSlot => ({
    ...{ kind: 'registered', rides: { kind: 'vault_persona', persona }, owner },
    incarnation: {
      ...{ tenant: TENANT, role: 'member', fingerprint: 'fp-gen', creationSeq: 0 },
      ...{ previous: null, mintedBearer: NO_MINTED_BEARER },
    },
    ...{ jarKey: 'login-jar', headerOrigin: TEST_PROVE_ORIGIN },
    ...{ headers: new Map(), secrets: new Set() },
  })
  const persona = (id: string, credentialFingerprint: string) => ({
    ...testProvePersona(id, TENANT),
    credentialFingerprint,
  })
  function fixture(opts: { readonly generationOf: string; readonly owned: boolean }) {
    const probe = ex('m', 4, 'alice')
    const minted = ex('hs6', 6, 'alice#g0', 'auth_handshake')
    const tagged = ex('br5', 5, 'alice', 'sessionBridge')
    const granted = ex('g7', 7, 'alice#g0')
    const state = { exchanges: [probe, tagged, minted, granted] } as unknown as RoundState
    const other = { exchanges: [] } as unknown as RoundState
    const counters: string[] = []
    const core = testProveHostCore({
      personas: [
        persona('alice', 'fp-alice'),
        persona('alice#g0', 'fp-gen'),
        persona('pat', 'fp-pat'),
      ],
      onCounter: n => void counters.push(n),
    })
    core.hostPersonaSessions.set('alice#g0', slotOf(opts.owned ? state : other, opts.generationOf))
    core.attestedCredentials.set('pat', 'fp-pat-live')
    return { bridge: selfGrantSessionBridgeOf(core, state, probe, [granted]), counters }
  }

  test("the principal's round generation: minted read emits, later hops consume, actor projected", () => {
    const { bridge, counters } = fixture({ generationOf: 'alice', owned: true })
    assert.deepEqual(bridge.observation, {
      hopExchangeIds: ['br5', 'hs6'],
      rotation: { credentialHandle: 'fp-gen', emittedByExchangeId: 'hs6' },
    })
    assert.deepEqual(bridge.factOf(fact('hs6', 'alice#g0')), {
      exchangeId: 'hs6',
      actorPersona: 'alice',
      emittedCapabilities: ['fp-gen'],
    })
    assert.deepEqual(bridge.factOf(fact('g7', 'alice#g0')), {
      exchangeId: 'g7',
      actorPersona: 'alice',
      consumedCapabilities: ['fp-gen'],
    })
    assert.deepEqual(bridge.factOf(fact('m', 'alice')), fact('m', 'alice'))
    // Foreign vault handles: every persona outside alice's lineage (configured + run-attested), never alice's own.
    assert.deepEqual([...bridge.otherVaultCredentialHandles].sort(), ['fp-pat', 'fp-pat-live'])
    assert.deepEqual(counters, ['coding_prove.self_grant.login_generation_bridge'])
  })

  for (const [name, opts] of [
    ['another persona', { generationOf: 'pat', owned: true }],
    ["another round's", { generationOf: 'alice', owned: false }],
  ] as const) {
    test(`a generation of ${name} never bridges principal_a (unprojected, tags only)`, () => {
      const { bridge, counters } = fixture(opts)
      assert.deepEqual(bridge.observation, { hopExchangeIds: ['br5'], rotation: null })
      assert.deepEqual(bridge.factOf(fact('g7', 'alice#g0')), fact('g7', 'alice#g0'))
      assert.deepEqual(counters, [
        'coding_prove.self_grant.login_generation_unbound.foreign_session',
      ])
    })
  }
})
