/**
 * COUNCIL-ARM-IDENTITY W1-EGRESS (rung 1, < 2s, $0): the broker mints one `HostArmIdentity` per exchange at egress
 * (Seam Edge E1), the host fact log seals it (signed entry + transcript rebuild), and KIS passes it through (E2).
 *
 * Real loopback: a production `RequestBroker` against one 127.0.0.1 listener, a real `HostFactLog`, and the real KIS
 * capture / hydrate pair. Covers each host custody source (`persona_vault`, `jar_entry`, `caller_supplied` with its
 * `observedInRun` clock), each principal (`persona` with the host-grant tenant, `anonymous`, `caller_principal`), the
 * fail-closed `ambiguous_source` arm (a caller credential beside persona vault custody), the run-scoped `HmacDomainId`
 * (equal within one broker run, distinct across brokers), and the `broker.arm_identity.projected` activation counter.
 * Defensive QA verification only: synthetic personas and a loopback listener.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import {
  ARM_IDENTITY_PROJECTED_EVENT,
  type HopWireAuthInput,
  projectHopWireAuth,
} from '../src/server/boundary/transport/broker-arm-identity.ts'
import { buildWireCredentialProvenance } from '../src/server/boundary/transport/broker-types.ts'
import { BrokerWireAuthCustody } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import {
  RequestBroker,
  type BrokerExchangeResult,
  type Grant,
} from '../src/server/boundary/transport/broker.ts'
import {
  freezeHostArmIdentity,
  type HostArmIdentity,
} from '../src/server/core/ports/arm-identity-port.ts'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  assessHostFactCredit,
  sealHostFactEvidence,
} from '../src/server/host-fact-evidence-view.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createHostVerifiedExchangeWitness,
  createKernel,
  type HeaderContractInput,
  type HeaderContractVerdict,
  type RefusedThenDoneInput,
} from '../src/server/kernel/index.ts'
import { armIdentitiesAdmit } from '../src/server/kernel/support/arm-identity-relation.ts'
import { toOracleExchange } from '../src/server/verify/replay/kernel-input-snapshot-hydrator.ts'
import {
  captureCausalProofSnapshot,
  captureHeaderContractSnapshot,
  inlineKernelInputSnapshot,
  KIS_ARM_IDENTITY_SCHEMA_VERSION,
  KIS_SCHEMA_VERSION,
  readKernelInputSnapshot,
  type KisFact,
  type KisHeaderContractInput,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisArmIdentityOf } from '../src/server/verify/replay/kis-arm-identity.ts'
import type { KisCausalProofInput } from '../src/server/verify/replay/kis-causal-capsule.ts'
import {
  capsuleFactViewOf,
  captureScenarioSnapshot,
  type KisScenarioCapsule,
  withCapsuleArmIdentities,
} from '../src/server/verify/replay/kis-extended-capsules.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const POST_W1 = { kind: 'post_w1' } as const
const PRE_W1 = { kind: 'pre_w1' } as const
const UNBOUND = { kind: 'unattested', reason: 'fact_log_unbound' } as const

const OWNER_KEY = 'key-owner-a-51c9e0d4'
const RUN = 'run-arm-identity-w1'
const HEX64 = /^[0-9a-f]{64}$/

type Ev = { kind: string; detail: Record<string, unknown> | undefined }

function persona(over: Partial<ResolvedPersona>): ResolvedPersona {
  return {
    id: `persona-${over.handle ?? 'x'}`,
    handle: 'x',
    roleLabel: 'member',
    originAllowlist: [],
    authKind: 'header',
    headerName: 'X-API-Key',
    loginConfig: null,
    secret: '',
    canaryMarkers: [],
    ...over,
  }
}

function attested(id: Readonly<HostArmIdentity> | undefined) {
  assert.ok(id, 'the broker minted an arm identity')
  assert.equal(id.kind, 'attested', JSON.stringify(id))
  if (id.kind !== 'attested') throw new Error('unreachable')
  assert.match(id.domain, HEX64)
  return id
}

test('the broker mints one host-attested arm identity per exchange; the fact log and KIS carry it', async t => {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (req.url === '/session') headers['set-cookie'] = 'sid=s-7d2e; Path=/'
    res.writeHead(200, headers)
    res.end('{"ok":true}')
  })
  const origin = listener.origin
  const owner = persona({
    handle: 'owner_a',
    originAllowlist: [origin],
    secret: OWNER_KEY,
    tenantRef: 'tenant-a',
  })
  const events: Ev[] = []
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([['owner_a', owner]]),
    secrets: [{ value: OWNER_KEY, placeholder: '[redacted:owner_a]' }],
    storage: {
      insertSecondOrderCanary: () => {
        throw new Error('unused')
      },
      event: (_r: string | null, kind: string, _m: string, detail?: Record<string, unknown>) =>
        void events.push({ kind, detail }),
    },
  }
  const newBroker = () => {
    const b = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
    t.after(() => b.closeTransport())
    return b
  }
  const broker = newBroker()
  const send = (
    path: string,
    opts: { persona?: string; session?: string; headers?: Record<string, string> } = {},
    via: RequestBroker = broker,
  ): Promise<BrokerExchangeResult> =>
    via.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: 'GET',
        pathAndQuery: path,
        runId: RUN,
        headers: opts.headers ?? {},
        ...(opts.persona ? { persona: opts.persona } : {}),
        ...(opts.session ? { session: opts.session } : {}),
      },
      grant,
      new AbortController().signal,
    )

  // persona: the vault header is `persona_vault` custody, the tenant is the host grant's.
  const ownerRes = await send('/api/me', { persona: 'owner_a' })
  const ownerId = attested(ownerRes.armIdentity)
  assert.equal(ownerId.atoms.length, 1)
  const [vaultAtom] = ownerId.atoms
  assert.deepEqual(
    { carrier: vaultAtom!.carrier, name: vaultAtom!.name, source: vaultAtom!.source },
    { carrier: 'header', name: 'x-api-key', source: { kind: 'persona_vault', persona: 'owner_a' } },
  )
  assert.deepEqual(ownerId.principal, {
    kind: 'persona',
    handle: 'owner_a',
    tenant: 'tenant-a',
    vaultAtomHmacs: [vaultAtom!.valueHmac],
  })
  assert.notEqual(vaultAtom!.valueHmac, OWNER_KEY, 'an atom carries an HMAC, never the value')
  assert.ok(Object.isFrozen(ownerId) && Object.isFrozen(ownerId.atoms))

  // anonymous: no credential on the wire is attested anonymous with zero atoms, in the same run domain.
  const anonId = attested((await send('/api/public')).armIdentity)
  assert.deepEqual(anonId.principal, { kind: 'anonymous' })
  assert.deepEqual(anonId.atoms, [])
  assert.equal(anonId.domain, ownerId.domain, 'one broker run, one HmacDomainId')

  // jar: a cookie the session jar supplied is `jar_entry` custody; the jar-only hop stays anonymous.
  await send('/session', { session: 'jar-a' })
  const jarId = attested((await send('/api/notes', { session: 'jar-a' })).armIdentity)
  assert.deepEqual(jarId.principal, { kind: 'anonymous' })
  assert.deepEqual(
    jarId.atoms.map(a => ({ carrier: a.carrier, name: a.name, source: a.source })),
    [{ carrier: 'cookie', name: 'sid', source: { kind: 'jar_entry', guest: false } }],
  )

  // caller_principal: a script-supplied credential header is caller custody; its value is first unseen, then observed.
  const callerHeaders = { 'x-auth-token': 'tok-caller-0b31' }
  const firstCaller = attested((await send('/api/me', { headers: callerHeaders })).armIdentity)
  assert.deepEqual(firstCaller.principal, { kind: 'caller_principal' })
  assert.deepEqual(
    firstCaller.atoms.map(a => a.source),
    [{ kind: 'caller_supplied', observedInRun: false }],
  )
  const againCaller = attested((await send('/api/me', { headers: callerHeaders })).armIdentity)
  assert.deepEqual(
    againCaller.atoms.map(a => a.source),
    [{ kind: 'caller_supplied', observedInRun: true }],
  )
  assert.equal(againCaller.atoms[0]!.valueHmac, firstCaller.atoms[0]!.valueHmac)

  // fail closed: a caller credential beside persona vault custody names no single principal.
  const mixed = await send('/api/me', { persona: 'owner_a', headers: callerHeaders })
  assert.deepEqual(mixed.armIdentity, { kind: 'unattested', reason: 'ambiguous_source' })

  // a second broker instance keys its own run: same wire, distinct HmacDomainId.
  const otherId = attested((await send('/api/public', {}, newBroker())).armIdentity)
  assert.notEqual(otherId.domain, ownerId.domain)

  // E1 activation counter: one projection event per brokered exchange (kinds and counts only, never values).
  const projected = events.filter(e => e.kind === ARM_IDENTITY_PROJECTED_EVENT)
  assert.equal(projected.length, 8)
  assert.equal(JSON.stringify(projected).includes(OWNER_KEY), false)
  assert.deepEqual(projected[0]!.detail, {
    runId: RUN,
    kind: 'attested',
    principal: 'persona',
    atoms: 1,
  })

  // Host fact log: the identity is sealed on the fact and survives a signed transcript round trip verbatim.
  const factLog = new HostFactLog({ signingKey: 'arm-identity-w1-signing-key' })
  const fact = factLog.recordBrokerExchange(
    'ex-owner',
    { origin, method: 'GET', pathAndQuery: '/api/me', persona: 'owner_a' },
    kernelExchangeOf({ ...ownerRes, bodyTruncated: false }),
    {
      actorTenant: 'tenant-a',
      ...(ownerRes.armIdentity ? { armIdentity: ownerRes.armIdentity } : {}),
    },
  )
  assert.deepEqual(fact.armIdentity, ownerId)
  assert.ok(Object.isFrozen(fact.armIdentity))
  // The host signature covers the whole entry (canonical HMAC), so the projected identity is sealed beside it. The
  // kernel entry type gains the field with W1-KERNEL; the projected entry already carries it.
  const entry = factLog.toHostSignedTranscript().entries?.[0]
  assert.deepEqual((entry as { readonly armIdentity?: unknown } | undefined)?.armIdentity, ownerId)
  assert.match(entry?.hostSignature ?? '', HEX64)
  const rebuilt = HostFactLog.fromTranscript(factLog.toHostSignedTranscript(), {
    signingKey: 'arm-identity-w1-signing-key',
  })
  assert.deepEqual(rebuilt.getExchange('ex-owner')?.armIdentity, ownerId)
  // The fact keeps a deep-frozen copy: it never aliases the recorded identity object.
  assert.notEqual(fact.armIdentity, ownerRes.armIdentity)
  assert.ok(fact.armIdentity?.kind === 'attested' && Object.isFrozen(fact.armIdentity.atoms[0]))

  // KIS (E2): capture keeps the identity through JSON persistence; hydrate re-seals it onto the kernel exchange, and
  // a tampered persisted record replays `unattested`, never as a partial attestation.
  const kisFact: KisFact = JSON.parse(
    JSON.stringify({
      exchangeId: 'ex-owner',
      seq: 1,
      origin,
      method: 'GET',
      path: '/api/me',
      status: 200,
      actorPersona: 'owner_a',
      actorTenant: 'tenant-a',
      ...kisArmIdentityOf({ armIdentity: ownerId }, POST_W1),
    }),
  ) as KisFact
  assert.deepEqual(kisArmIdentityOf(toOracleExchange(kisFact), POST_W1), { armIdentity: ownerId })
  assert.deepEqual(
    kisArmIdentityOf({}, POST_W1),
    { armIdentity: UNBOUND },
    'post-W1 absent is unbound',
  )
  assert.deepEqual(kisArmIdentityOf({}, PRE_W1), { armIdentity: { kind: 'legacy_pre_w1' } })
  assert.deepEqual(
    kisArmIdentityOf({ armIdentity: { ...ownerId, atoms: [vaultAtom, vaultAtom] } }, POST_W1),
    { armIdentity: { kind: 'unattested', reason: 'duplicate_carrier' } },
  )
  assert.deepEqual(
    kisArmIdentityOf({ armIdentity: { ...ownerId, domain: 'not-a-domain' } }, POST_W1),
    { armIdentity: { kind: 'unattested', reason: 'malformed_record' } },
  )
})

// ------------------------------------------------------------------------------------------------
// Round 2 (systemic-800c810898 / -727fe0d472): per-hop minting, negotiation plane, caller cookies, signed-only
// transcript ingestion and post-W1 KIS stamps.
// ------------------------------------------------------------------------------------------------

type Send = (
  path: string,
  opts?: {
    persona?: string
    session?: string
    headers?: Record<string, string>
    hostCookieSlotSwap?: { name: string; value: string }
  },
) => Promise<BrokerExchangeResult>

/** One loopback broker rig: a persona grant over `origin` (plus any `extraOrigins` the grant may read). */
async function brokerRig(
  t: TestContext,
  handler: (req: IncomingMessage, res: ServerResponse, origin: string) => void,
  opts: {
    transportConfig?: { headerProfile: { headers: ReadonlyMap<string, string> } }
    extraOrigins?: (origin: string) => string[]
  } = {},
): Promise<{ origin: string; send: Send }> {
  let origin = ''
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) =>
    handler(req, res, origin),
  )
  origin = listener.origin
  const readable = new Set([origin, ...(opts.extraOrigins?.(origin) ?? [])])
  const owner = persona({
    handle: 'owner_a',
    originAllowlist: [origin],
    secret: OWNER_KEY,
    tenantRef: 'tenant-a',
  })
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => readable.has(new URL(o).origin),
    audit: () => undefined,
    personas: new Map([['owner_a', owner]]),
    secrets: [{ value: OWNER_KEY, placeholder: '[redacted:owner_a]' }],
  }
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    ...(opts.transportConfig ? { transportConfig: opts.transportConfig } : {}),
  })
  t.after(() => broker.closeTransport())
  const send: Send = (path, o = {}) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: 'GET',
        pathAndQuery: path,
        runId: RUN,
        headers: o.headers ?? {},
        ...(o.persona ? { persona: o.persona } : {}),
        ...(o.session ? { session: o.session } : {}),
        ...(o.hostCookieSlotSwap ? { hostCookieSlotSwap: o.hostCookieSlotSwap } : {}),
      },
      grant,
      new AbortController().signal,
    )
  return { origin, send }
}

const ok = (res: ServerResponse, headers: Record<string, string> = {}) => {
  res.writeHead(200, { 'content-type': 'application/json', ...headers })
  res.end('{"ok":true}')
}

test('per-hop minting: a redirect never binds one hop identity to another hop request line', async t => {
  // Two origins on one listener: `127.0.0.1:<port>` and `localhost:<port>` (cross-origin by RFC 6454).
  const crossOf = (origin: string) => origin.replace('127.0.0.1', 'localhost')
  const { origin, send } = await brokerRig(
    t,
    (req, res, o) => {
      if (req.url === '/doc/1') {
        res.writeHead(302, { location: `${crossOf(o)}/landing` })
        return void res.end()
      }
      if (req.url === '/doc/2') {
        res.writeHead(302, { location: '/login', 'set-cookie': 'login_state=ls-91; Path=/' })
        return void res.end()
      }
      if (req.url === '/slash') {
        res.writeHead(301, { location: '/slash/' })
        return void res.end()
      }
      ok(res)
    },
    { extraOrigins: o => [crossOf(o)] },
  )
  assert.ok(origin.includes('127.0.0.1'), origin)

  // GET /doc/1 as a persona -> 302 cross-origin: hop 1 carried the vault key, hop 2 none. Never attested anonymous.
  const crossPersona = await send('/doc/1', { persona: 'owner_a' })
  assert.equal(crossPersona.finalOrigin, crossOf(origin), 'the redirect was followed cross-origin')
  assert.deepEqual(crossPersona.armIdentity, { kind: 'unattested', reason: 'redirect_hops_differ' })

  // The same redirect sent credential-free: every hop was anonymous, so anonymous is the true identity.
  const crossAnon = attested((await send('/doc/1')).armIdentity)
  assert.deepEqual(crossAnon.principal, { kind: 'anonymous' })

  // 302 -> /login minting a jar cookie: the login hop's jar atom never binds to the /doc/2 request line.
  const login = await send('/doc/2', { session: 'jar-login' })
  assert.deepEqual(login.redirectPaths, ['/login'])
  assert.deepEqual(login.armIdentity, { kind: 'unattested', reason: 'redirect_hops_differ' })

  // Clean twin: a same-origin redirect whose hops send the same credential keeps the persona identity.
  const slash = attested((await send('/slash', { persona: 'owner_a' })).armIdentity)
  assert.equal(slash.principal.kind, 'persona')
  assert.deepEqual(
    slash.atoms.map(a => a.source),
    [{ kind: 'persona_vault', persona: 'owner_a' }],
  )
})

test('caller-supplied cookies are caller custody; a slot-swap stand-in beside persona vault custody is unattested', async t => {
  const { send } = await brokerRig(t, (req, res) =>
    req.url === '/session' ? ok(res, { 'set-cookie': 'sid=s-7d2e; Path=/' }) : ok(res),
  )
  // A host cookie slot swap's stand-in is never jar custody: a caller principal alone, unattested beside a persona.
  await send('/session', { session: 'jar-swap' })
  const swap = { name: 'sid', value: 'standin-41' }
  const swapped = attested(
    (await send('/api/notes', { session: 'jar-swap', hostCookieSlotSwap: swap })).armIdentity,
  )
  assert.deepEqual(swapped.principal, { kind: 'caller_principal' })
  assert.deepEqual(
    swapped.atoms.map(a => a.source.kind),
    ['caller_supplied'],
  )
  await send('/session', { persona: 'owner_a', session: 'jar-swap-persona' })
  const personaSwap = await send('/api/notes', {
    persona: 'owner_a',
    session: 'jar-swap-persona',
    hostCookieSlotSwap: swap,
  })
  assert.deepEqual(personaSwap.armIdentity, { kind: 'unattested', reason: 'ambiguous_source' })
  // Clean twin: the same jar cookie without a swap stays jar custody on an anonymous arm.
  const jar = attested((await send('/api/notes', { session: 'jar-swap' })).armIdentity)
  assert.deepEqual(jar.principal, { kind: 'anonymous' })
  assert.deepEqual(
    jar.atoms.map(a => a.source),
    [{ kind: 'jar_entry', guest: false }],
  )

  // Cookie bytes outside vault / jar custody (the broker's caller admission refuses a raw `Cookie`, so the projection
  // is driven directly): a pasted session cookie names a caller principal, never anonymous; beside persona vault
  // atoms it names no single principal.
  const custody = new BrokerWireAuthCustody()
  const project = (opts: { persona: boolean; cookie: string }) => {
    const outboundHeaders: Record<string, string> = { cookie: opts.cookie }
    if (opts.persona) outboundHeaders['x-api-key'] = OWNER_KEY
    const personaHandle = opts.persona ? 'owner_a' : null
    const provenance = buildWireCredentialProvenance({
      outboundHeaders,
      vaultHeaderNames: opts.persona ? ['x-api-key'] : [],
      ...{ vaultCookieNames: [], jarCookieNames: [], mergedCookieNames: [] },
      ...{ personaHandle, session: null, authMutated: false },
    })
    return projectHopWireAuth(
      custody,
      undefined,
      RUN,
      {
        s: {
          outboundHeaders,
          url: new URL('http://app-a.test/api/me'),
          prepared: {},
          wireCredentialProvenance: provenance,
          includePersona: opts.persona,
          personaHandle: personaHandle ?? undefined,
          personaHeaders: opts.persona ? { 'X-API-Key': OWNER_KEY } : undefined,
          vaultCookies: new Map(),
          companionHeaders: new Map(),
          hopCookieLineage: null,
        } as unknown as HopWireAuthInput['s'],
        req: {},
        request: { kind: 'read' },
        secrets: [{ value: OWNER_KEY, placeholder: '[redacted:owner_a]' }],
        rawResponseHeaders: {},
        nowMs: 1_700_000_000_000,
        tenant: opts.persona ? 'tenant-a' : null,
        headerProfile: undefined,
      },
      [],
    ).armIdentity
  }
  const pasted = attested(project({ persona: false, cookie: 'sid=pasted-77' }))
  assert.deepEqual(pasted.principal, { kind: 'caller_principal' })
  assert.deepEqual(
    pasted.atoms.map(a => ({ carrier: a.carrier, name: a.name, source: a.source.kind })),
    [{ carrier: 'cookie', name: 'sid', source: 'caller_supplied' }],
  )
  assert.deepEqual(project({ persona: true, cookie: 'sid=pasted-77' }), {
    kind: 'unattested',
    reason: 'ambiguous_source',
  })
})

test('the negotiation plane is minted from the post-profile wire headers', async t => {
  const seen: (string | undefined)[] = []
  const { send } = await brokerRig(
    t,
    (req, res) => {
      seen.push(req.headers.accept)
      ok(res)
    },
    { transportConfig: { headerProfile: { headers: new Map([['Accept', 'text/html']]) } } },
  )
  const plane = async (headers: Record<string, string> = {}) =>
    attested((await send('/api/public', { headers })).armIdentity).negotiation
  const profiled = await plane()
  assert.equal(seen[0], 'text/html', 'the profile gap fill rode the wire')
  assert.deepEqual(
    profiled.map(l => l.name),
    ['accept'],
  )
  assert.match(profiled[0]!.valueHmac, HEX64)
  const json = await plane({ Accept: 'application/json' })
  assert.equal(seen[1], 'application/json', 'the caller Accept wins over the profile gap fill')
  assert.notEqual(
    json[0]!.valueHmac,
    profiled[0]!.valueHmac,
    'text/html and application/json stay distinct',
  )
  assert.deepEqual(
    await plane({ Accept: 'text/html' }),
    profiled,
    'one value, one HMAC within the run',
  )
  const both = await plane({ 'Accept-Language': 'en' })
  assert.deepEqual(
    both.map(l => l.name),
    ['accept-language', 'accept'],
  )
  // A non-negotiation header never joins the plane.
  assert.deepEqual(
    (await plane({ 'x-trace': 'a' })).map(l => l.name),
    ['accept'],
  )
})

/** A codec-valid attested caller-principal identity (synthetic HMACs), distinct from {@link syntheticIdentity}. */
function callerArm(): Readonly<HostArmIdentity> {
  const h = (c: string) => c.repeat(64)
  return freezeHostArmIdentity({
    kind: 'attested',
    domain: h('d'),
    principal: { kind: 'caller_principal' },
    atoms: [
      {
        carrier: 'header',
        name: 'authorization',
        valueHmac: h('c'),
        source: { kind: 'caller_supplied', observedInRun: false },
      },
    ],
    negotiation: [],
  })
}

/** A codec-valid attested persona identity (synthetic HMACs). */
function syntheticIdentity(): Readonly<HostArmIdentity> {
  const h = (c: string) => c.repeat(64)
  return freezeHostArmIdentity({
    kind: 'attested',
    domain: h('d'),
    principal: { kind: 'persona', handle: 'owner_a', tenant: 'tenant-a', vaultAtomHmacs: [h('a')] },
    atoms: [
      {
        carrier: 'header',
        name: 'x-api-key',
        valueHmac: h('a'),
        source: { kind: 'persona_vault', persona: 'owner_a' },
      },
    ],
    negotiation: [{ name: 'accept', valueHmac: h('b') }],
  })
}

test('HostFactLog: armIdentity is sealed by the port codec and rebuilt only from host-signed entries', () => {
  const identity = syntheticIdentity()
  assert.equal(identity.kind, 'attested')
  const key = 'arm-identity-w1-signing-key'
  const log = new HostFactLog({ signingKey: key })
  const base = { method: 'GET', origin: 'http://app-a.test', status: 200 }
  log.recordExchange({ ...base, exchangeId: 'ex-a', pathAndQuery: '/a', armIdentity: identity })
  log.recordExchange({ ...base, exchangeId: 'ex-legacy', pathAndQuery: '/b' })
  // A malformed record never seals as an attestation.
  const bad = { ...identity, negotiation: [{ name: 'x-trace', valueHmac: 'b'.repeat(64) }] }
  const malformed = log.recordExchange({
    ...base,
    exchangeId: 'ex-bad',
    pathAndQuery: '/c',
    armIdentity: bad as unknown as Readonly<HostArmIdentity>,
  })
  assert.deepEqual(malformed.armIdentity, { kind: 'unattested', reason: 'malformed_record' })

  const transcript = log.toHostSignedTranscript()
  const signed = HostFactLog.fromTranscript(transcript, { signingKey: key })
  assert.deepEqual(
    signed.getExchange('ex-a')?.armIdentity,
    identity,
    'a host-signed entry keeps its identity',
  )
  // c60-cd586bcd7f: a keyless rebuild verifies nothing, so a non-empty `hostSignature` never attests an identity.
  assert.deepEqual(HostFactLog.fromTranscript(transcript).getExchange('ex-a')?.armIdentity, UNBOUND)
  // A keyed rebuild verifies each source signature itself: one that does not verify is refused whole.
  assert.throws(
    () => HostFactLog.fromTranscript(transcript, { signingKey: 'another-key' }),
    /forged hostSignature on ex-a/,
  )
  assert.equal(
    signed.getExchange('ex-legacy')?.armIdentity,
    undefined,
    'absent stays absent (legacy)',
  )

  // Forged: the signature stripped (an unsigned rebuilt entry) beside a claimed attested identity.
  const unsigned = {
    ...transcript,
    entries: (transcript.entries ?? []).map(e => {
      const { hostSignature: _sig, ...rest } = e
      return rest
    }),
  }
  const rebuilt = HostFactLog.fromTranscript(unsigned as typeof transcript)
  assert.deepEqual(rebuilt.getExchange('ex-a')?.armIdentity, {
    kind: 'unattested',
    reason: 'fact_log_unbound',
  })
  assert.equal(rebuilt.getExchange('ex-legacy')?.armIdentity, undefined)
})

/** The R3-05 W1 R2 rejecting FP pin's recorded exchanges and forged egress identities (tests/parity/corpus). */
interface UnsignedTranscriptPin {
  readonly id: string
  readonly expected: { readonly confirmed: boolean }
  readonly exchanges: readonly {
    readonly id: string
    readonly method: string
    readonly pathAndQuery: string
    readonly status: number
  }[]
  readonly armIdentityForgery: {
    readonly signedEntries: boolean
    readonly identities: Readonly<Record<string, unknown>>
    readonly expectedRebuilt: unknown
  }
}

test('R3-05 pin r305-arm-id-w1-r2-unsigned-transcript-fp: an unsigned rebuilt attested identity fails closed', () => {
  const pin = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-arm-id-w1-r2-unsigned-transcript-fp.json', import.meta.url),
      'utf8',
    ),
  ) as UnsignedTranscriptPin
  assert.equal(pin.expected.confirmed, false)
  assert.equal(pin.armIdentityForgery.signedEntries, false)
  const forged = pin.armIdentityForgery.identities
  const key = 'arm-identity-w1-r2-signing-key'
  const log = new HostFactLog({ signingKey: key })
  for (const ex of pin.exchanges) {
    const raw = forged[ex.id]
    const identity = raw === undefined ? undefined : freezeHostArmIdentity(raw)
    // Every forged identity is shape-valid: the codec alone attests it.
    if (identity !== undefined) assert.equal(identity.kind, 'attested', ex.id)
    log.recordExchange({
      exchangeId: ex.id,
      method: ex.method,
      origin: 'http://app-a.test',
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      ...(identity === undefined ? {} : { armIdentity: identity }),
    })
  }
  const transcript = log.toHostSignedTranscript()
  const ids = Object.keys(forged)
  assert.ok(ids.includes('prb') && ids.includes('before') && ids.includes('after'))

  // Clean twin: host-signed entries rebuild attested under the host key; the owner's before / after reads bind as one
  // principal.
  const signed = HostFactLog.fromTranscript(transcript, { signingKey: key })
  const signedId = (id: string) => signed.getExchange(id)?.armIdentity ?? null
  for (const id of ids) assert.equal(signedId(id)?.kind, 'attested', id)
  assert.equal(armIdentitiesAdmit(signedId('before'), signedId('after'), 'same_principal'), true)

  // Forgery: the same entries with every host signature stripped.
  const unsigned = {
    ...transcript,
    entries: (transcript.entries ?? []).map(e => {
      const { hostSignature: _sig, ...rest } = e
      return rest
    }),
  }
  const rebuilt = HostFactLog.fromTranscript(unsigned as typeof transcript)
  const rebuiltId = (id: string) => rebuilt.getExchange(id)?.armIdentity ?? null
  for (const id of ids)
    assert.deepEqual(rebuiltId(id), pin.armIdentityForgery.expectedRebuilt, `${id}: unattested`)
  assert.deepEqual(pin.armIdentityForgery.expectedRebuilt, {
    kind: 'unattested',
    reason: 'fact_log_unbound',
  })
  // No pairing admits an unbound identity, so no kernel binding can confirm on the forged relabel.
  for (const a of ids)
    for (const b of ids) {
      assert.equal(
        armIdentitiesAdmit(rebuiltId(a), rebuiltId(b), 'same_principal'),
        false,
        `${a}/${b}`,
      )
      assert.equal(
        armIdentitiesAdmit(rebuiltId(a), rebuiltId(b), 'same_or_credential_free'),
        false,
        `${a}/${b}`,
      )
    }
})

test('KIS: explicit null is unattested, extended-capsule facts carry identities, post-W1 capsules are stamped', () => {
  const identity = syntheticIdentity()
  for (const schema of [PRE_W1, POST_W1]) {
    assert.deepEqual(kisArmIdentityOf({ armIdentity: null }, schema), {
      armIdentity: { kind: 'unattested', reason: 'malformed_record' },
    })
    // A recorded legacy marker (new or retired spelling) is never a legacy record, whatever the schema.
    for (const forged of [
      { kind: 'legacy_pre_w1' },
      { kind: 'unattested', reason: 'legacy_snapshot' },
    ])
      assert.deepEqual(kisArmIdentityOf({ armIdentity: forged }, schema), {
        armIdentity: { kind: 'unattested', reason: 'malformed_record' },
      })
  }
  assert.deepEqual(
    kisArmIdentityOf({}, POST_W1),
    { armIdentity: UNBOUND },
    'post-W1 absent is unbound',
  )

  // rawLedgerFactOf (a causal ledger arm) and wireExchangeFactOf (a header-contract wire arm) keep the identity.
  const ledgerArm = {
    exchangeId: 'ex-l',
    seq: 1,
    origin: 'http://app-a.test',
    method: 'GET',
    pathAndQuery: '/api/doc/1',
    status: 200,
    armIdentity: identity,
  }
  const [ledgerFact] = capsuleFactViewOf(
    { causal: { ledger: [ledgerArm] } as unknown as KisCausalProofInput },
    POST_W1,
  )!
  assert.deepEqual(ledgerFact?.armIdentity, identity)
  const wireArm = (id: string, armIdentity?: unknown) => ({
    hostWitness: { signedExchangeId: id, verifiedBy: 'host' },
    seq: 1,
    origin: 'http://app-a.test',
    method: 'GET',
    path: '/api/doc/1',
    status: 200,
    principal: 'owner_a',
    ...(armIdentity !== undefined ? { armIdentity } : {}),
  })
  const wireFacts = capsuleFactViewOf(
    {
      headerContract: {
        mode: 'cors_credentialed_read',
        victimRead: wireArm('ex-v', identity),
        anonControl: wireArm('ex-c', null),
      } as unknown as KisHeaderContractInput,
    },
    POST_W1,
  )!
  assert.deepEqual(
    wireFacts.map(f => f.armIdentity),
    [identity, { kind: 'unattested', reason: 'malformed_record' }],
  )

  // Post-W1 stamp: a capsule stamped `armIdentitySchemaVersion` reads a stripped fact `unattested`; only an unstamped
  // (pre-W1) capsule reads it as the explicit `legacy_pre_w1` marker; an unknown stamp is refused whole.
  assert.equal(KIS_ARM_IDENTITY_SCHEMA_VERSION, 1)
  const fact = {
    exchangeId: 'ex-1',
    seq: 1,
    origin: 'http://app-a.test',
    method: 'GET',
    path: '/a',
    status: 200,
  }
  const capsule = (extra: Record<string, unknown>) =>
    JSON.stringify({
      schemaVersion: KIS_SCHEMA_VERSION,
      oracle: 'tenancy_canary',
      opId: null,
      outcome: 'rejected',
      reasonCode: null,
      failedStage: null,
      facts: [
        { ...fact, actorPersona: null, actorTenant: null },
        {
          ...fact,
          exchangeId: 'ex-2',
          actorPersona: null,
          actorTenant: null,
          armIdentity: identity,
        },
      ],
      personas: [],
      claims: { probe: 'ex-1', anonControls: [], controls: [], transcript: null },
      canaries: [],
      policyPremise: null,
      verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
      ...extra,
    })
  const read = (extra: Record<string, unknown>) =>
    readKernelInputSnapshot(capsule(extra), KIS_INLINE_ONLY)
  const stamped = read({ armIdentitySchemaVersion: KIS_ARM_IDENTITY_SCHEMA_VERSION })
  assert.ok(stamped.ok, JSON.stringify(stamped))
  assert.deepEqual(
    stamped.snapshot.facts.map(f => f.armIdentity),
    [{ kind: 'unattested', reason: 'fact_log_unbound' }, identity],
  )
  const legacy = read({})
  assert.ok(legacy.ok)
  assert.deepEqual(
    legacy.snapshot.facts.map(f => f.armIdentity),
    [{ kind: 'legacy_pre_w1' }, identity],
    'a pre-W1 capsule reads absent as the explicit legacy marker',
  )
  assert.deepEqual(read({ armIdentitySchemaVersion: 2 }), { ok: false, reason: 'invalid_capsule' })
})

test('systemic-26b15aeae5: an omitted header plane seals unrecorded; only a recorded {} is an observed empty plane', () => {
  const KEY = 'seal-key-header-plane-26b1'
  const entry = (
    id: string,
    seq: number,
    headers: Record<string, unknown>,
  ): HostTranscriptEntry => {
    const unsigned: Omit<HostTranscriptEntry, 'hostSignature'> = {
      exchangeId: id,
      seq,
      timestampMs: 1000 + seq,
      step: {
        id,
        arm: 'probe',
        method: 'GET',
        route: '/api/items/1',
        pathAndQuery: '/api/items/1',
        status: 200,
        actor: {
          handle: 'alice',
          role: 'member',
          tenant: 'tenant-a',
          auth: 'bearer',
          sameSite: null,
        },
        body: '{"id":1}',
        ...headers,
      },
    }
    return { ...unsigned, hostSignature: signHostRecord(unsigned, KEY) }
  }
  const log = HostFactLog.fromTranscript({
    entries: [
      entry('hdr-omitted', 1, {}),
      entry('hdr-null', 2, { requestHeaders: null, responseHeaders: null }),
      entry('hdr-empty', 3, { requestHeaders: {}, responseHeaders: {} }),
    ],
  })
  const sealed = sealHostFactEvidence(log, KEY)
  assert.equal(sealed.claimed.size, 0, 'every entry verifies under the key')
  const accept = (id: string) => {
    const ref = sealed.view.ref(id)
    assert.ok(!('suffix' in ref), `${id} is sealed`)
    return sealed.view.wireHeaders(ref, 'request', 'accept')
  }
  const UNRECORDED = { kind: 'unobserved', suffix: 'headers_unrecorded' }
  // Two arms with no recorded request headers never bind on "no Accept": the plane is unobserved, never `[]`.
  assert.deepEqual(accept('hdr-omitted'), UNRECORDED)
  assert.deepEqual(accept('hdr-null'), UNRECORDED)
  assert.deepEqual(accept('hdr-empty'), [])
  // The request plane's omission never turns the exchange into a truncated capture: body credit is unchanged.
  for (const id of ['hdr-omitted', 'hdr-null', 'hdr-empty'])
    assert.equal(assessHostFactCredit(sealed, id), true, id)
})

test('systemic-26b15aeae5: an in-process empty header plane survives the signed transcript round trip as observed', () => {
  const KEY = 'seal-key-header-roundtrip-26b1'
  const live = new HostFactLog({ signingKey: KEY, runId: 'run-hdr-26b1' })
  live.recordExchange({
    exchangeId: 'run-hdr-26b1:x1',
    seq: 1,
    method: 'GET',
    origin: 'http://127.0.0.1:1',
    pathAndQuery: '/api/items/1',
    status: 200,
    requestHeaders: {},
    rawRequestBody: null,
    responseHeaders: {},
    rawResponseBody: '{"id":1}',
    startedAt: 1_000_100,
    endedAt: 1_000_107,
    durationMs: 7,
    timestampMs: 1_000_100,
  })
  const [signed] = live.toHostSignedTranscript().entries ?? []
  assert.deepEqual(
    signed?.step.requestHeaders,
    {},
    'the observed empty request plane is projected, not omitted',
  )
  assert.deepEqual(
    signed?.step.responseHeaders,
    {},
    'the observed empty response plane is projected, not omitted',
  )
  const rebuilt = sealHostFactEvidence(
    HostFactLog.fromTranscript(live.toHostSignedTranscript()),
    KEY,
  )
  const ref = rebuilt.view.ref('run-hdr-26b1:x1')
  assert.ok(!('suffix' in ref))
  assert.deepEqual(rebuilt.view.wireHeaders(ref, 'request', 'accept'), [])
  assert.equal(assessHostFactCredit(rebuilt, 'run-hdr-26b1:x1'), true)
})

// ------------------------------------------------------------------------------------------------
// Round 3 Part A (systemic-7f3a7c1298 / c60-cd586bcd7f / c60-37d01e6e7f): unrecorded request planes stay `null`, keyed
// signed rebuild with no duplicate ids, and a version-gated `legacy_pre_w1` marker across every KIS capture family.
// ------------------------------------------------------------------------------------------------

test('systemic-7f3a7c1298: an unrecorded or non-string request header plane seals null and never signs as {}', () => {
  const key = 'arm-identity-w1-r3-planes-key'
  const log = new HostFactLog({ signingKey: key })
  const base = { method: 'GET', origin: 'http://app-a.test', status: 200, pathAndQuery: '/a' }
  const planes: Readonly<Record<string, unknown>> = {
    'ex-null': null,
    'ex-undefined': undefined,
    'ex-list': { accept: ['text/html', 'application/json'] },
    'ex-number': { 'x-count': 3 },
  }
  for (const [exchangeId, requestHeaders] of Object.entries(planes)) {
    const fact = log.recordExchange({
      ...base,
      exchangeId,
      requestHeaders: requestHeaders as Record<string, string> | null | undefined,
    })
    assert.equal(fact.requestHeaders, null, `${exchangeId}: the whole plane is unrecorded`)
  }
  const observed = log.recordExchange({ ...base, exchangeId: 'ex-empty', requestHeaders: {} })
  assert.deepEqual(observed.requestHeaders, {}, 'a recorded {} stays an observed empty plane')

  const transcript = log.toHostSignedTranscript()
  for (const entry of transcript.entries ?? []) {
    const signedPlane = entry.step.requestHeaders
    if (entry.exchangeId === 'ex-empty') assert.deepEqual(signedPlane, {})
    else assert.equal(signedPlane, undefined, `${entry.exchangeId}: never signed as an observed {}`)
  }
  const rebuilt = HostFactLog.fromTranscript(transcript, { signingKey: key })
  for (const id of Object.keys(planes))
    assert.equal(rebuilt.getExchange(id)?.requestHeaders, null, id)
  assert.deepEqual(rebuilt.getExchange('ex-empty')?.requestHeaders, {})
})

test('c60-cd586bcd7f: a keyless rebuild never attests; duplicate exchange ids and identity swaps are refused', () => {
  const identity = syntheticIdentity()
  const key = 'arm-identity-w1-r3-rebuild-key'
  const log = new HostFactLog({ signingKey: key })
  const base = { method: 'GET', origin: 'http://app-a.test', status: 200, pathAndQuery: '/a' }
  log.recordExchange({ ...base, exchangeId: 'ex-a', armIdentity: identity })
  assert.throws(
    () => log.recordExchange({ ...base, exchangeId: 'ex-a', armIdentity: callerArm() }),
    /exchange id collision ex-a \(armIdentity differ\)/,
    'a re-record never swaps the sealed identity of one exchange id',
  )
  const transcript = log.toHostSignedTranscript()
  const [signed] = transcript.entries ?? []
  assert.ok(signed?.hostSignature, 'the source entry is host-signed')

  // Keyless: a real signature, any non-empty string, or none at all never attests the recorded identity.
  for (const hostSignature of [signed.hostSignature, 'f'.repeat(64), 'not-hex']) {
    const forged = { ...transcript, entries: [{ ...signed, hostSignature }] }
    assert.deepEqual(
      HostFactLog.fromTranscript(forged).getExchange('ex-a')?.armIdentity,
      UNBOUND,
      String(hostSignature),
    )
  }
  assert.deepEqual(
    HostFactLog.fromTranscript(transcript, { signingKey: key }).getExchange('ex-a')?.armIdentity,
    identity,
    'only a keyed rebuild that verifies the source entry attests it',
  )

  // A forged first entry never shadows the verified second one on the same exchange id: the transcript is refused.
  const forgedFirst = {
    ...signed,
    hostSignature: 'f'.repeat(64),
    armIdentity: callerArm(),
  } as typeof signed
  const shadowed = { ...transcript, entries: [forgedFirst, signed] }
  assert.throws(() => HostFactLog.fromTranscript(shadowed), /duplicate exchange id ex-a/)
  assert.throws(
    () =>
      HostFactLog.fromTranscript({ ...transcript, entries: [signed, signed] }, { signingKey: key }),
    /duplicate exchange id ex-a/,
  )
})

test('systemic-7f3a7c1298: every KIS capture family is stamped; missing identity is unbound post-W1, legacy only pre-W1', () => {
  const identity = syntheticIdentity()
  const LEGACY = { kind: 'legacy_pre_w1' } as const
  const roundTrip = (capsule: object, edit: (json: Record<string, any>) => void) => {
    const json = JSON.parse(JSON.stringify(inlineKernelInputSnapshot(capsule as never))) as Record<
      string,
      any
    >
    edit(json)
    const r = readKernelInputSnapshot(JSON.stringify(json), KIS_INLINE_ONLY)
    assert.ok(r.ok, JSON.stringify(r))
    return r.snapshot
  }
  const stripFirst = (arms: Record<string, any>[]) => void delete arms[0]!.armIdentity
  const unstamp = (json: Record<string, any>) => void delete json.armIdentitySchemaVersion

  // causal: the ledger itself (the kernel input), not only the derived fact view.
  const pin = JSON.parse(
    readFileSync(new URL('./parity/corpus/r305-gap2a-h1-h2-fp.json', import.meta.url), 'utf8'),
  ) as { causalSealerPins: { id: string; request: KisCausalProofInput }[] }
  const tp = pin.causalSealerPins.find(p => p.id === 'gap2a-h1h2-control-first-session-plane-tp')!
  const request: KisCausalProofInput = {
    ...tp.request,
    ledger: tp.request.ledger.map((e, i) => (i === 1 ? { ...e, armIdentity: identity } : e)),
  } as KisCausalProofInput
  const causal = captureCausalProofSnapshot(request, createKernel().evaluateCausalProof(tp.request))
  assert.equal(causal.armIdentitySchemaVersion, KIS_ARM_IDENTITY_SCHEMA_VERSION)
  assert.deepEqual(causal.causal.ledger[0]?.armIdentity, UNBOUND, 'a live arm with none is unbound')
  assert.deepEqual(causal.causal.ledger[1]?.armIdentity, identity)
  const ledgerOf = (s: { causal?: KisCausalProofInput }) => s.causal!.ledger.map(e => e.armIdentity)
  const stamped = roundTrip(causal, j => stripFirst(j.causal.ledger))
  assert.deepEqual(ledgerOf(stamped).slice(0, 2), [UNBOUND, identity])
  assert.ok(ledgerOf(stamped).every(id => id !== undefined && id?.kind !== 'legacy_pre_w1'))
  assert.deepEqual(stamped.facts[0]?.armIdentity, UNBOUND, 'the fact view reads the same arm')
  const preW1 = roundTrip(causal, j => (stripFirst(j.causal.ledger), unstamp(j)))
  assert.deepEqual(ledgerOf(preW1).slice(0, 2), [LEGACY, identity])

  // scenario (refused-then-done): its raw round transcript.
  const arm = (exchangeId: string, extra: object = {}) => ({
    exchangeId,
    seq: 1,
    origin: 'http://app-a.test',
    method: 'POST',
    pathAndQuery: '/api/doc/1',
    status: 403,
    ...extra,
  })
  const scenario = captureScenarioSnapshot({
    family: 'same_tenant_refused_then_done',
    input: {
      transcript: [arm('ex-d'), arm('ex-r', { armIdentity: identity })],
      deniedId: 'ex-d',
      replayId: 'ex-r',
      effect: { kind: 'canary_readback', canary: 'cnry-r3a', readbackId: 'ex-r' },
      quiesce: { kind: 'unquiesced' },
    } as unknown as RefusedThenDoneInput,
    verdict: { confirmed: false, rejectedBy: 'r', reason: 'r', operationKey: null },
  })
  assert.equal(scenario.armIdentitySchemaVersion, KIS_ARM_IDENTITY_SCHEMA_VERSION)
  const transcriptOf = (s: { scenario?: KisScenarioCapsule }) =>
    s.scenario?.family === 'same_tenant_refused_then_done'
      ? s.scenario.input.transcript.map(e => e.armIdentity)
      : null
  assert.deepEqual(transcriptOf(scenario), [UNBOUND, identity])
  const scenarioStamped = roundTrip(scenario, j => stripFirst(j.scenario.input.transcript))
  assert.deepEqual(transcriptOf(scenarioStamped), [UNBOUND, identity])
  const scenarioPre = roundTrip(
    scenario,
    j => (stripFirst(j.scenario.input.transcript), unstamp(j)),
  )
  assert.deepEqual(transcriptOf(scenarioPre), [LEGACY, identity])

  // header_contract: every witnessed wire arm.
  const wire = (id: string, extra: object = {}) => ({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq: 1,
    origin: 'http://app-a.test',
    method: 'GET',
    path: '/api/doc/1',
    status: 200,
    principal: 'owner_a',
    ...extra,
  })
  const header = captureHeaderContractSnapshot(
    {
      mode: 'cors_credentialed_read',
      canaryOrigin: 'http://canary.test',
      victimRead: wire('ex-v'),
      anonControl: wire('ex-c', { armIdentity: identity }),
      browserExecWitness: null,
    } as unknown as HeaderContractInput,
    { confirmed: false, rejectedBy: 'r', reason: 'r' } as unknown as HeaderContractVerdict,
  )
  assert.equal(header.armIdentitySchemaVersion, KIS_ARM_IDENTITY_SCHEMA_VERSION)
  const corsArms = (s: { headerContract?: KisHeaderContractInput }) =>
    s.headerContract?.mode === 'cors_credentialed_read'
      ? [s.headerContract.victimRead.armIdentity, s.headerContract.anonControl.armIdentity]
      : null
  assert.deepEqual(corsArms(header), [UNBOUND, identity])
  assert.deepEqual(
    corsArms(roundTrip(header, j => void delete j.headerContract.victimRead.armIdentity)),
    [UNBOUND, identity],
  )
  const headerPre = roundTrip(
    header,
    j => (delete j.headerContract.victimRead.armIdentity, unstamp(j)),
  )
  assert.deepEqual(corsArms(headerPre), [LEGACY, identity])

  // exchange family (tenancy / RBAC facts): the facts ARE the kernel input.
  const exchange = withCapsuleArmIdentities({ facts: [{} as KisFact] }, { kind: 'post_w1' })
  assert.deepEqual(exchange.facts[0]?.armIdentity, UNBOUND)
  const exchangePre = withCapsuleArmIdentities({ facts: [{} as KisFact] }, { kind: 'pre_w1' })
  assert.deepEqual(exchangePre.facts[0]?.armIdentity, LEGACY)
})

test('c60-37d01e6e7f: the negotiation plane reads the transport-built header section; a refused section mints none', () => {
  const custody = new BrokerWireAuthCustody()
  const hop = (outboundHeaders: Record<string, string>, profile?: Record<string, string>) =>
    projectHopWireAuth(
      custody,
      undefined,
      RUN,
      {
        s: {
          outboundHeaders,
          url: new URL('http://app-a.test/api/public'),
          prepared: {},
          wireCredentialProvenance: buildWireCredentialProvenance({
            outboundHeaders,
            vaultHeaderNames: [],
            ...{ vaultCookieNames: [], jarCookieNames: [], mergedCookieNames: [] },
            ...{ personaHandle: null, session: null, authMutated: false },
          }),
          includePersona: false,
          vaultCookies: new Map(),
          companionHeaders: new Map(),
          hopCookieLineage: null,
        } as unknown as HopWireAuthInput['s'],
        req: {},
        request: { kind: 'read' },
        secrets: [],
        rawResponseHeaders: {},
        nowMs: 1_700_000_000_000,
        tenant: null,
        headerProfile:
          profile === undefined ? undefined : { headers: new Map(Object.entries(profile)) },
      },
      [],
    ).armIdentity
  const accept = custody.bind(RUN, 'application/json')
  // The transport lowercases names, keeps the caller's value, and fills only a gap the caller left open.
  const filled = attested(hop({ 'X-Other': '1' }, { Accept: 'application/json' }))
  assert.deepEqual(filled.negotiation, [{ name: 'accept', valueHmac: accept }])
  const caller = attested(hop({ ACCEPT: 'application/json' }, { Accept: 'text/html' }))
  assert.deepEqual(caller.negotiation, [{ name: 'accept', valueHmac: accept }])
  // A case-variant repeat or an invalid header name never rides the wire, so no identity is minted from it.
  const refusedSections: Record<string, string>[] = [
    { Accept: 'a', accept: 'b' },
    { 'bad name': 'x' },
  ]
  for (const refused of refusedSections)
    assert.deepEqual(
      hop(refused),
      { kind: 'unattested', reason: 'duplicate_carrier' },
      JSON.stringify(refused),
    )
})
