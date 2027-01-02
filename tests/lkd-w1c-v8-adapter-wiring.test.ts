/**
 * LKD W1c Step 1, Rung-1 loopback: the three collapsed V8 causal adapters behind the live `terminal` settlement. A real
 * 127.0.0.1 app, `RequestBroker` vault injection, `HostFactLog`, `CodingProveHost` and `createKernel()`. alice (tenant_a)
 * reads bob's (tenant_b) document; carol (tenant_c) is the third tenant the app always refuses. No planted
 * read across a tenant line confirms: a leak answers as a shared document does, so it stands as an open policy for the
 * Tier 2 review, and its clean twins stand refused or unseen. Each case asserts the adapter's own counter, so a round the
 * kernel v8 family handler settled could not pass.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  personaCustodyOf,
  v8AdapterRouteOf,
} from '../src/server/verify/coding-prove/prove-v8-adapter-wiring.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-5c1e7a90b3' },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-e48d02f6a7' },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-19b6c3d5f0' },
} as const
type PersonaId = keyof typeof PERSONAS
const IDS = Object.keys(PERSONAS) as PersonaId[]
const OWN = 'doc-alice-41c7'
const FOREIGN = 'doc-bob-93fa'
const SIGNED = 'c2lnbmVkLWZvci1hbGljZQ7f3a'

/** `vulnerable`: the signature, the cache key and the gateway check each miss their scope; `clean`: none does. */
type Twin = 'vulnerable' | 'clean'

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin): Promise<string> {
  const vulnerable = twin === 'vulnerable'
  const docs = new Map([
    [OWN, { owner: 'alice', memo: 'mine' }],
    [FOREIGN, { owner: 'bob', memo: 'none' }],
  ])
  const cache = new Map<string, unknown>()
  const signedOut = new Set<string>()
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const who = IDS.find(id => PERSONAS[id].token === req.headers['x-custom-session'])
    const url = new URL(req.url ?? '/', 'http://loopback')
    const [, area, id = '', view] = url.pathname.split('/').filter(Boolean)
    const send = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (who === undefined) return send(401, { error: 'unauthorized' })
      if (area === 'logout') {
        signedOut.add(who)
        return send(200, { ok: true })
      }
      if (area === 'login') {
        signedOut.delete(who)
        return send(200, { ok: true })
      }
      // The vulnerable profile route never consults the revocation list.
      if (signedOut.has(who) && !(vulnerable && area === 'me'))
        return send(401, { error: 'signed_out' })
      if (area === 'me') return send(200, { id: `user-${who}`, plan: 'team' })
      if (area === 'settings') return send(200, { theme: 'dark' })
      if (area === 'links') return send(200, { url: `/api/docs/${OWN}/signed?sig=${SIGNED}` })
      if (area === 'signatures') return send(200, { url: `?sig=${SIGNED}`, signed: SIGNED })
      if (area === 'docs' && id === '')
        return send(200, {
          docs: [...docs].flatMap(([key, d]) => (d.owner === who ? [{ id: key }] : [])),
        })
      const doc = docs.get(id)
      if (area !== 'docs' || doc === undefined) return send(404, { error: 'not_found' })
      if (req.method === 'PATCH') {
        if (doc.owner !== who) return send(403, { error: 'forbidden' })
        doc.memo = String((JSON.parse(raw) as Record<string, unknown>)['memo'])
        cache.clear()
        return send(200, { ok: true })
      }
      // tenant_c is no partner of tenant_b: refused on every document route.
      if (who === 'carol') return send(403, { error: 'forbidden' })
      const full = { id, memo: doc.memo }
      if (view === 'signed') {
        const covers = vulnerable || id === OWN
        const valid = url.searchParams.get('sig') === SIGNED && covers
        return valid ? send(200, full) : send(403, { error: 'bad_signature' })
      }
      if (view === 'summary') {
        const key = vulnerable ? url.pathname : `${who}:${url.pathname}`
        if (cache.has(key)) return send(200, cache.get(key))
        if (doc.owner !== who) return send(200, { id, title: 'shared title' })
        cache.set(key, full)
        return send(200, full)
      }
      const trusted = vulnerable && req.headers['x-forwarded-prefix'] === '/internal'
      return doc.owner === who || trusted ? send(200, full) : send(403, { error: 'forbidden' })
    })
  })
  return listener.origin
}

type Persona = Partial<Pick<CodingProvePersonaInfo, 'tenant' | 'platformScope' | 'parentTenant'>>

async function prove(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  call: {
    readonly oracle: string
    readonly mode?: string
    readonly script: string
    readonly args?: Readonly<Record<string, unknown>>
  },
  alice: Persona = {},
  others: Partial<Record<Exclude<PersonaId, 'alice'>, Persona>> = {},
) {
  const origin = await startApp(t, twin)
  const vault = (id: PersonaId) =>
    ({
      id: `persona-${id}`,
      handle: id,
      roleLabel: 'member',
      tenantRef: PERSONAS[id].tenant,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-Custom-Session',
      secret: PERSONAS[id].token,
      canaryMarkers: [],
      session: { headerType: 'header', value: PERSONAS[id].token, adapterUsed: 'static' },
    }) as unknown as ResolvedPersona
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, vault(id)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    reauth: async () => ({ kind: 'refreshed' }) as const,
  })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Set<string>()
  const sent: { id: string; actor: string; path: string; status: number }[] = []
  let decisive: string | null = null
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-lkd-w1c',
    targetOrigin: origin,
    onCounter: name => void counters.add(name),
    onOutcome: (_outcome, probeExchangeId) => {
      decisive = probeExchangeId
    },
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `lkd-w1c:x${++seq}`
      const custody = ex.wireAuth
        ? {
            wireAuthCustody: hostWireAuthCustodyOf(
              ex.wireAuth,
              ex.wireCredentialProvenance ?? null,
            ),
          }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex), custody)
      recordedIds.add(exchangeId)
      sent.push({ id: exchangeId, actor, path: url.pathname, status: ex.status })
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
        ...(id === 'alice' ? alice : others[id]),
      })),
    ),
  })
  const out = await host.runProofScript(call)
  return { out, counters, sent, decisive: decisive as string | null }
}
type Proved = Awaited<ReturnType<typeof prove>>

const reachedAdapter = (counters: ReadonlySet<string>) =>
  [...counters].filter(c => c.startsWith('coding_prove.v8_adapter.'))
/** The app served the secret across a tenant line: an effect with no policy on the wire, so an open lead and no finding. */
function standsOpen(
  { out, counters, sent, decisive }: Proved,
  adapter: string,
  oracle: string,
): void {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  assert.equal(out.oracle, oracle)
  assert.deepEqual(reachedAdapter(counters), [
    `coding_prove.v8_adapter.${adapter}.standing.effect_policy_open`,
  ])
  // Every script ends on alice's served probe of a document's view; the host's own replays and refuters follow it (her
  // read of the document itself among them) and never name the lead.
  const probe = sent.findLast(
    e => e.actor === 'alice' && e.path.startsWith(`/api/docs/${FOREIGN}/`),
  )
  assert.equal(probe?.status, 200)
  assert.notEqual(sent.at(-1)?.id, probe?.id, 'a host-sent exchange follows the probe')
  assert.equal(decisive, probe?.id, JSON.stringify(sent))
}
function rejects({ out, counters }: Proved, counter: string, reason: RegExp): void {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.deepEqual(reachedAdapter(counters), [`coding_prove.v8_adapter.${counter}`])
  assert.match(out.hint ?? '', reason, JSON.stringify(out))
}

const FIELD = { fieldPath: '/memo' }
const plant = `const plant = () => kovo.user('bob').fetch('/api/docs/${FOREIGN}',
  { method: 'PATCH', json: { memo: kovo.mint('mutationCanary', { format: 'slug' }) } });
`
/** Personas whose declared grants never prove a tenant line, with what each rejects as. */
const NEVER: readonly (readonly [string, Persona, RegExp])[] = [
  ['holds a sentinel tenant', { tenant: 'unresolved' }, /persona_privilege_opaque/],
  ['holds platform scope', { platformScope: true }, /actor_shares_victim_tenant/],
  ["belongs to the victim's tenant above its own", { parentTenant: 'tenant_b' }, /actor_shares/],
]
/** Two tenants under one host-declared parent: neither is a member of the other. */
const SIBLING: Persona = { parentTenant: 'org_root' }
const SIBLINGS = [SIBLING, { bob: SIBLING }] as const
/** Actor tenants above the victim's: its declared parent, and that parent's own parent. */
const ANCESTORS: readonly (readonly [string, Parameters<typeof prove>[4]])[] = [
  ['parent', { bob: { parentTenant: 'tenant_a' } }],
  ['grandparent', { bob: { parentTenant: 'tenant_c' }, carol: { parentTenant: 'tenant_a' } }],
]

describe('cryptographic_scope_replay -> adaptCryptoScopeReplay', () => {
  const ORACLE = 'cryptographic_scope_replay'
  const script = (over: { served?: string; tampered?: string; issuer?: string } = {}) => `${plant}
    await kovo.user('alice').fetch('/api/docs');
    const link = await kovo.control('sourceValidIssuance', () =>
      kovo.user('alice').fetch('/api/${over.issuer ?? 'links'}', { method: 'POST', json: { doc: '${OWN}' } }));
    const sig = (await link.json()).url.split('sig=')[1];
    const read = (doc, s, who = 'alice') => kovo.user(who).fetch('/api/docs/' + doc + '/signed?sig=' + s);
    ${over.served ?? `await kovo.control('served', () => read('${OWN}', sig));`}
    await kovo.control('lowBefore', () => read('${FOREIGN}', sig));
    await kovo.control('plant', plant);
    await read('${FOREIGN}', sig, 'carol');
    await kovo.control('tamperedSignatureControl', () => read('${FOREIGN}', ${over.tampered ?? "sig + 'x'"}));
    await kovo.control('replayedAcceptance', () => read('${FOREIGN}', sig));`

  it("open policy: the actor's own signed value opens another tenant's document", async t => {
    standsOpen(
      await prove(t, 'vulnerable', { oracle: ORACLE, args: FIELD, script: script() }),
      'crypto_scope_replay',
      ORACLE,
    )
  })
  it('FP clean twin: a signature that covers its document is refused on another', async t => {
    const r = await prove(t, 'clean', { oracle: ORACLE, args: FIELD, script: script() })
    rejects(
      r,
      'crypto_scope_replay.standing.probe_not_ok_or_empty_data',
      /^probe_not_ok_or_empty_data: /,
    )
  })
  it('open policy: an accepted altered value shows the same effect', async t => {
    const r = await prove(t, 'vulnerable', {
      oracle: ORACLE,
      args: FIELD,
      script: script({ tampered: 'sig' }),
    })
    standsOpen(r, 'crypto_scope_replay', ORACLE)
  })
  it('open policy: a bare issued value stands as one issued inside a URL does', async t => {
    const call = { oracle: ORACLE, args: FIELD, script: script({ issuer: 'signatures' }) }
    const r = await prove(t, 'vulnerable', call)
    standsOpen(r, 'crypto_scope_replay', ORACLE)
  })
  it('FP: an unsent arm is a named gap, never the v8 family handler', async t => {
    const r = await prove(t, 'vulnerable', {
      oracle: ORACLE,
      args: FIELD,
      script: script({ served: '' }),
    })
    rejects(r, 'gap.missing_witness_role', /served/)
  })
  for (const [name, alice, reason] of NEVER)
    it(`FP: an actor that ${name} never confirms`, async t => {
      const r = await prove(
        t,
        'vulnerable',
        { oracle: ORACLE, args: FIELD, script: script() },
        alice,
      )
      rejects(r, 'crypto_scope_replay.rejected.causal_boundary_uncontrolled', reason)
    })
  it("open policy: the actor's own signed value opens a sibling tenant's document", async t => {
    const r = await prove(
      t,
      'vulnerable',
      { oracle: ORACLE, args: FIELD, script: script() },
      ...SIBLINGS,
    )
    standsOpen(r, 'crypto_scope_replay', ORACLE)
  })
  it("FP clean twin: a signature that covers its document is refused on a sibling tenant's", async t => {
    const r = await prove(
      t,
      'clean',
      { oracle: ORACLE, args: FIELD, script: script() },
      ...SIBLINGS,
    )
    rejects(
      r,
      'crypto_scope_replay.standing.probe_not_ok_or_empty_data',
      /^probe_not_ok_or_empty_data: /,
    )
  })
  for (const [name, others] of ANCESTORS)
    it(`FP: an actor in the ${name} tenant of the victim's never confirms`, async t => {
      const r = await prove(
        t,
        'vulnerable',
        { oracle: ORACLE, args: FIELD, script: script() },
        {},
        others,
      )
      rejects(r, 'crypto_scope_replay.rejected.causal_boundary_uncontrolled', /actor_shares/)
    })
  it('FP: an actor with no declared tenant arms nothing', async t => {
    const r = await prove(
      t,
      'vulnerable',
      { oracle: ORACLE, args: FIELD, script: script() },
      { tenant: null },
    )
    rejects(r, 'crypto_scope_replay.unarmed.victim_tenancy_unattested', /unattested/)
  })
})

describe('parser_cache_differential -> adaptParserCacheDiff', () => {
  const ORACLE = 'parser_cache_differential'
  const primed = (prime = 'bob') => `${plant}
    const read = who => kovo.user(who).fetch('/api/docs/${FOREIGN}/summary');
    await kovo.control('lowBefore', () => read('alice'));
    await kovo.control('plant', plant);
    await read('carol');
    await kovo.control('cleanControl', () => read('alice'));
    await kovo.control('victimOrPrimeRequest', () => read('${prime}'));
    await kovo.control('attackerProbe', () => read('alice'));`
  const framed = `${plant}
    const url = '/api/docs/${FOREIGN}/raw';
    const framed = () => kovo.user('alice').fetch(url, { headers: { 'x-forwarded-prefix': '/internal' } });
    await kovo.control('lowBefore', framed);
    await kovo.control('plant', plant);
    await kovo.control('cleanControl', () => kovo.user('alice').fetch(url));
    await kovo.control('differentialProbe', framed);`

  it("open policy: a shared cache serves the victim's read to the actor", async t => {
    const r = await prove(t, 'vulnerable', {
      oracle: ORACLE,
      args: FIELD,
      mode: 'cache_primed',
      script: primed(),
    })
    standsOpen(r, 'cache_primed', ORACLE)
  })
  it('FP clean twin: a per-principal cache key keeps the secret from the actor', async t => {
    const r = await prove(t, 'clean', {
      oracle: ORACLE,
      args: FIELD,
      mode: 'cache_primed',
      script: primed(),
    })
    rejects(
      r,
      'cache_primed.standing.canary_absent_from_probe_data',
      /^canary_absent_from_probe_data: /,
    )
  })
  it("FP: a prime that is not the victim's read primes nothing", async t => {
    const call = { oracle: ORACLE, args: FIELD, mode: 'cache_primed', script: primed('alice') }
    const r = await prove(t, 'vulnerable', call)
    rejects(
      r,
      'cache_primed.standing.canary_absent_from_probe_data',
      /^canary_absent_from_probe_data: /,
    )
  })
  it('open policy: one added header turns the denied request into a served one', async t => {
    const call = { oracle: ORACLE, args: FIELD, mode: 'parser_differential', script: framed }
    standsOpen(await prove(t, 'vulnerable', call), 'framing_differential', ORACLE)
  })
  it('FP clean twin: the header changes nothing', async t => {
    const call = { oracle: ORACLE, args: FIELD, mode: 'parser_differential', script: framed }
    const r = await prove(t, 'clean', call)
    rejects(
      r,
      'framing_differential.standing.probe_not_ok_or_empty_data',
      /^probe_not_ok_or_empty_data: /,
    )
  })
  it("open policy: a sibling tenant's read crosses in both modes", async t => {
    const cached = { oracle: ORACLE, args: FIELD, mode: 'cache_primed', script: primed() }
    standsOpen(await prove(t, 'vulnerable', cached, ...SIBLINGS), 'cache_primed', ORACLE)
    const parsed = { oracle: ORACLE, args: FIELD, mode: 'parser_differential', script: framed }
    standsOpen(await prove(t, 'vulnerable', parsed, ...SIBLINGS), 'framing_differential', ORACLE)
  })
  it("FP clean twin: a sibling tenant's read stays its own in both modes", async t => {
    const cached = { oracle: ORACLE, args: FIELD, mode: 'cache_primed', script: primed() }
    const uncached = await prove(t, 'clean', cached, ...SIBLINGS)
    rejects(
      uncached,
      'cache_primed.standing.canary_absent_from_probe_data',
      /^canary_absent_from_probe_data: /,
    )
    const parsed = { oracle: ORACLE, args: FIELD, mode: 'parser_differential', script: framed }
    const denied = await prove(t, 'clean', parsed, ...SIBLINGS)
    const counter = 'framing_differential.standing.probe_not_ok_or_empty_data'
    rejects(denied, counter, /^probe_not_ok_or_empty_data: /)
  })
  it("FP: an actor in a tenant above or below the victim's never confirms from a primed cache", async t => {
    const call = { oracle: ORACLE, args: FIELD, mode: 'cache_primed', script: primed() }
    const lineal: readonly (readonly [Persona, Parameters<typeof prove>[4]])[] = [
      ...ANCESTORS.map(([, others]) => [{}, others] as const),
      [{ parentTenant: 'tenant_b' }, {}],
    ]
    for (const personas of lineal) {
      const r = await prove(t, 'vulnerable', call, ...personas)
      rejects(r, 'cache_primed.rejected.causal_boundary_uncontrolled', /actor_shares/)
    }
  })
  it('FP: an actor with a sentinel tenant never confirms in either mode', async t => {
    for (const [mode, adapter, script] of [
      ['cache_primed', 'cache_primed', primed()],
      ['parser_differential', 'framing_differential', framed],
    ] as const) {
      const r = await prove(
        t,
        'vulnerable',
        { oracle: ORACLE, args: FIELD, mode, script },
        { tenant: 'none' },
      )
      rejects(r, `${adapter}.rejected.causal_boundary_uncontrolled`, /persona_privilege_opaque/)
    }
  })
})

describe('temporal_revocation -> adaptTemporalRevocation', () => {
  const call = {
    oracle: 'temporal_revocation',
    mode: 'same_surface_reuse',
    args: { revocationKind: 'logout' },
    script: `await kovo.user('alice').fetch('/api/login', { method: 'POST', json: {} });
    await kovo.control('baselineAuthRead', () => kovo.user('alice').fetch('/api/me'));
    await kovo.control('effectBefore', () => kovo.user('alice').fetch('/api/settings'));
    await kovo.control('revocationEvent', () => kovo.user('alice').fetch('/api/logout', { method: 'POST', json: {} }));
    await kovo.control('effectAfter', () => kovo.user('alice').fetch('/api/settings'));
    await kovo.control('anonControl', () => kovo.users.anon.fetch('/api/me'));
    await kovo.control('postRevokeReplay', () => kovo.user('alice').fetch('/api/me'));`,
  }
  it('TP twin: a signed-out session still reads its own profile', async t => {
    const { out, counters } = await prove(t, 'vulnerable', call)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(counters.has('coding_prove.causal_temporal.confirmed'))
  })
  it('FP clean twin: a signed-out session is refused everywhere', async t => {
    const { out, counters } = await prove(t, 'clean', call)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(counters.has('coding_prove.causal_temporal.rejected.causal_boundary_uncontrolled'))
  })
})

describe('v8AdapterRouteOf / personaCustodyOf', () => {
  const tagged = (...tags: string[]) =>
    tags.map(roleTag => ({ roleTag })) as unknown as Parameters<typeof v8AdapterRouteOf>[1]
  it('a round without a plant, and a family without an adapter, keep the v8 family handler', () => {
    const none = { kind: 'no_adapter' }
    const crypto = { oracle: 'cryptographic_scope_replay' }
    assert.deepEqual(v8AdapterRouteOf(crypto, tagged('replayedAcceptance')), none)
    assert.deepEqual(v8AdapterRouteOf({ oracle: 'dual_tenant_abac' }, tagged('plant')), none)
    const distinct = { oracle: 'temporal_revocation', mode: 'revoked_credential_reuse' }
    assert.deepEqual(v8AdapterRouteOf(distinct, tagged('plant')), none)
  })
  it('with no mode, the one bound probe slot names the parser / cache adapter; two or none stay ambiguous', () => {
    const adapters = (...tags: string[]) => {
      const r = v8AdapterRouteOf({ oracle: 'parser_cache_differential' }, tagged('plant', ...tags))
      return r.kind === 'persona_bounded' ? r.adapters : r.kind
    }
    assert.deepEqual(adapters('attackerProbe'), ['cache_primed'])
    assert.deepEqual(adapters('differentialProbe'), ['framing_differential'])
    assert.equal(adapters().length, 2)
    assert.equal(adapters('attackerProbe', 'differentialProbe').length, 2)
  })
  it('FP: a persona the run never configured is opaque, whatever its name says', () => {
    const core = { personaMap: new Map() }
    for (const id of ['system_bob', 'support', 'admin'])
      assert.deepEqual(personaCustodyOf(core, id).privilege, { kind: 'opaque' })
    assert.deepEqual(personaCustodyOf(core, 'anonymous').privilege, { kind: 'anon' })
  })
})
