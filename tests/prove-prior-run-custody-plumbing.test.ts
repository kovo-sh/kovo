/**
 * PGI Wave 0 (rung 1, < 2s, $0): prior-run custody plumbing from the broker to every run-wide kernel input.
 *
 *   - the broker stamps every wire credential atom `pre_run_vault` only when its exact value is the persona vault's own
 *     value on that carrier name (a jar cookie, a caller header, a superseded or duplicate same-name pair, a query
 *     atom and an unstamped plane stay `in_run_jar`), over a real loopback `RequestBroker` hop too;
 *   - `hostWireAuthCustodyOf` binds a persona hop to exactly its `pre_run_vault` atoms and strips the stamp;
 *   - `provePriorRunGrants` (unfiltered: every sibling / anonymous fact) and `proveCausalRunLedger` carry each fact's
 *     `wireAuthCustody` plane and `attestedAuthHeaders`, and the grant's `credentialFingerprint` stays the broker one;
 *   - the per-persona `PreRunVaultCustody` and `ProberIdentityAttestation` ports (never a run-wide digest) fail closed
 *     when unbound, and their E1 / E2 seam counters fire.
 * Defensive QA verification only: in-memory fact logs and a 127.0.0.1 loopback listener.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, test } from 'node:test'
import {
  deriveVaultProberIdentities,
  personaCustodyIdentifiers,
} from '../src/server/boundary/auth/vault-auth-custody-facts.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerWireAuthCustody,
  hostWireAuthCustodyOf,
  projectWireAuthCustody,
  vaultCredentialValuesOf,
  WIRE_AUTH_ATOMS_PROJECTED_EVENT,
  type WireAuthCustody,
  type WireAuthCustodyInput,
} from '../src/server/boundary/transport/wire-auth-atoms.ts'
import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import { headerCI } from '../src/server/core/http/header-read.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  noteRunGrantIsolationCustody,
  runGrantIsolationCustodyOf,
  PRE_RUN_VAULT_ATOMS_ATTESTED,
  preRunVaultCustodyOf,
  PRIOR_RUN_WIRE_AUTH_PROJECTED,
  PROBER_IDENTITY_ATTESTED,
  PROBER_IDENTITY_UNATTESTED,
  proberIdentityAttestationOf,
} from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import {
  proveCausalRunLedger,
  provePriorRunGrants,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { recordFactCredentialCustody } from '../src/server/verify/fact-credential-custody.ts'
import {
  bindProberIdentityPort,
  proberIdentityPortOf,
} from '../src/server/verify/fact-log-prober-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app-a.prior-custody.example'
const RUN = 'run-pgi-w0-custody'
const VAULT_A = 'Bearer vault-a-7c2e91f04b'
const VAULT_B = 'Bearer vault-b-3a8d6e21c5'
const SID_A = 'sid-a-5f0e9c2d71'

const noVault = { kind: 'no_vault_credential' } as const

const baseInput = (over: Partial<WireAuthCustodyInput>): WireAuthCustodyInput => ({
  outboundHeaders: {},
  attestedHeaderNames: [],
  url: new URL(`${ORIGIN}/api/items`),
  secrets: [],
  rawResponseHeaders: {},
  nowMs: 1_800_000_000_000,
  jar: { kind: 'other' },
  callerAuthHeaderNames: [],
  authMutated: false,
  hostCookieSlotSwapped: false,
  vault: noVault,
  ...over,
})

function provenance(
  personaHandle: string | null,
  vaultHeaderNames: string[],
  vaultCookieNames: string[],
): WireCredentialProvenance {
  return {
    authenticated: personaHandle !== null,
    source: personaHandle ? 'persona_vault' : 'none',
    sources: personaHandle ? ['persona_vault'] : [],
    personaHandle,
    session: null,
    headerNames: [...vaultHeaderNames],
    cookieNames: [...vaultCookieNames],
    vaultCookieNames,
    jarCookieNames: [],
    vaultHeaderNames,
    callerAuthHeaderNames: [],
    authMutated: false,
  }
}

const stampsOf = (w: WireAuthCustody) =>
  w.wireCredentialAtoms.map(a => `${a.carrier}:${a.name}:${a.vaultOrigin}`)

describe('broker per-atom vaultOrigin stamp (PGI M2)', () => {
  it('stamps only the exact vault values pre_run_vault; jar, caller, duplicate and query atoms stay in_run_jar', () => {
    const custody = new BrokerWireAuthCustody()
    const events: Array<Record<string, unknown> | undefined> = []
    const store = {
      insertSecondOrderCanary: () => {
        throw new Error('unused')
      },
      event: (_r: string | null, kind: string, _m: string, detail?: Record<string, unknown>) =>
        void (kind === WIRE_AUTH_ATOMS_PROJECTED_EVENT && events.push(detail)),
    }
    const prov = provenance('alice', ['authorization'], ['sid'])
    const vault = vaultCredentialValuesOf({
      includePersona: true,
      personaHandle: 'alice',
      personaHeaderValue: name => headerCI({ Authorization: VAULT_A, 'X-Routing': 'eu' }, name),
      vaultCookies: new Map([
        ['sid', SID_A],
        ['superseded', 'old-vault-value'],
      ]),
      provenance: prov,
    })
    assert.equal(vault.kind, 'persona_vault')
    const out = projectWireAuthCustody(
      custody,
      store,
      RUN,
      baseInput({
        outboundHeaders: {
          authorization: VAULT_A,
          'x-api-key': 'caller-key-1d9f',
          // `sid` twice: the second same-name pair is not the vault value; `jar_pref` came from the session jar.
          cookie: `sid=${SID_A}; jar_pref=dark; sid=leaked-9e1b`,
        },
        attestedHeaderNames: ['authorization', 'x-api-key'],
        url: new URL(`${ORIGIN}/api/items?key=host-secret-77`),
        secrets: [{ value: 'host-secret-77', placeholder: '[k]' }],
        vault,
      }),
    )
    assert.deepEqual(stampsOf(out).sort(), [
      'cookie:jar_pref:in_run_jar',
      'cookie:sid:in_run_jar',
      'cookie:sid:pre_run_vault',
      'header:authorization:pre_run_vault',
      'header:x-api-key:in_run_jar',
      'query:key:in_run_jar',
    ])
    const vaultSid = out.wireCredentialAtoms.find(
      a => a.name === 'sid' && a.vaultOrigin === 'pre_run_vault',
    )
    assert.equal(
      vaultSid?.valueHmac,
      custody.bind(RUN, SID_A),
      'stamped under the one run HMAC key',
    )
    assert.equal(events[0]?.preRunVaultAtoms, 2)
    assert.equal(JSON.stringify(out).includes(SID_A), false, 'no credential value leaves custody')
  })

  it('a hop without persona inclusion, or with no vault carrier, has no vault values', () => {
    const prov = provenance('alice', ['authorization'], [])
    const base = {
      personaHandle: 'alice',
      personaHeaderValue: (name: string) => headerCI({ authorization: VAULT_A }, name),
      vaultCookies: new Map<string, string>(),
    }
    assert.deepEqual(
      vaultCredentialValuesOf({ ...base, includePersona: false, provenance: prov }),
      noVault,
    )
    assert.deepEqual(
      vaultCredentialValuesOf({
        ...base,
        includePersona: true,
        provenance: provenance('alice', [], []),
      }),
      noVault,
    )
  })

  it('hostWireAuthCustodyOf binds exactly the pre_run_vault atoms and strips the stamp', () => {
    const custody = new BrokerWireAuthCustody()
    const prov = provenance('alice', ['authorization'], ['sid'])
    const wireAuth = projectWireAuthCustody(
      custody,
      undefined,
      RUN,
      baseInput({
        outboundHeaders: { authorization: VAULT_A, cookie: `sid=jar-rotated-41aa` },
        attestedHeaderNames: ['authorization'],
        vault: {
          kind: 'persona_vault',
          personaHandle: 'alice',
          headers: new Map([['authorization', VAULT_A]]),
          cookies: new Map([['sid', SID_A]]),
        },
      }),
    )
    const host = hostWireAuthCustodyOf(wireAuth, prov)
    assert.deepEqual(host.hostPersonaBinding, {
      kind: 'persona',
      personaHandle: 'alice',
      atomHmacs: [custody.bind(RUN, VAULT_A)],
    })
    for (const atom of host.wireCredentialAtoms) {
      assert.deepEqual(Object.keys(atom).sort(), ['carrier', 'jwsCustody', 'name', 'valueHmac'])
      assert.equal(atom.jwsCustody, 'non_jws', 'an opaque token and a session id are no JWS')
    }
    const jarOnly = projectWireAuthCustody(
      custody,
      undefined,
      RUN,
      baseInput({ outboundHeaders: { cookie: `sid=${SID_A}` } }),
    )
    assert.deepEqual(hostWireAuthCustodyOf(jarOnly, prov).hostPersonaBinding, { kind: 'unbound' })
  })
})

test('a real loopback broker hop stamps its vault header pre_run_vault and its jar cookie in_run_jar', async t => {
  const token = 'tok-alice-vault-2b7e5d'
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const authed = req.headers['x-custom-session'] === token
    res.writeHead(authed ? 200 : 401, {
      'content-type': 'application/json',
      'set-cookie': 'jar_sid=srv-minted-6c1f; Path=/',
    })
    res.end(JSON.stringify({ ok: authed }))
  })
  const origin = listener.origin
  const alice = {
    id: 'persona-alice',
    handle: 'alice',
    roleLabel: 'member:tenant_a',
    tenantRef: 'tenant_a',
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: token,
    canaryMarkers: [],
    session: { headerType: 'header', value: token, adapterUsed: 'static' },
  } as ResolvedPersona
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([['alice', alice]]),
    secrets: [{ value: token, placeholder: '[redacted:alice]' }],
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const send = () =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: 'GET',
        pathAndQuery: '/api/me',
        headers: {},
        persona: 'alice',
      },
      grant,
      new AbortController().signal,
    )
  await send()
  const second = await send()
  assert.equal(second.status, 200)
  assert.ok(second.wireAuth)
  const stamps = stampsOf(second.wireAuth)
  assert.ok(stamps.includes('header:x-custom-session:pre_run_vault'), stamps.join(','))
  const jar = stamps.filter(s => s.startsWith('cookie:jar_sid:'))
  assert.deepEqual(
    jar,
    ['cookie:jar_sid:in_run_jar'],
    'a server-minted jar cookie is never vault custody',
  )
  const host = hostWireAuthCustodyOf(second.wireAuth, second.wireCredentialProvenance ?? null)
  assert.equal(host.hostPersonaBinding.kind, 'persona')
  assert.equal(
    host.hostPersonaBinding.kind === 'persona' && host.hostPersonaBinding.atomHmacs.length,
    1,
  )
})

/** A run fact log: alice and bob vault hops, an anonymous hop, plus the settling round's own hop. */
function runLog() {
  const custody = new BrokerWireAuthCustody()
  const factLog = new HostFactLog({})
  const hop = (
    exchangeId: string,
    persona: string | null,
    authorization: string | null,
    path: string,
  ) => {
    const prov = persona ? provenance(persona, ['authorization'], []) : null
    const wireAuth = projectWireAuthCustody(
      custody,
      undefined,
      RUN,
      baseInput({
        outboundHeaders: authorization ? { authorization } : {},
        attestedHeaderNames: authorization ? ['authorization'] : [],
        vault:
          persona && authorization
            ? {
                kind: 'persona_vault',
                personaHandle: persona,
                headers: new Map([['authorization', authorization]]),
                cookies: new Map(),
              }
            : noVault,
      }),
    )
    const fact = factLog.recordExchange({
      exchangeId,
      method: 'GET',
      origin: ORIGIN,
      pathAndQuery: path,
      status: 200,
      actor: persona,
      actorTenant: persona ? `tenant_${persona}` : null,
      ...(prov ? { wireCredentialProvenance: prov } : {}),
      wireAuthCustody: hostWireAuthCustodyOf(wireAuth, prov),
    })
    recordFactCredentialCustody(
      fact,
      persona
        ? { kind: 'attested', fingerprint: `fp-${persona}`, vaultHeaderNames: ['authorization'] }
        : { kind: 'anonymous' },
    )
    return fact
  }
  hop('a1', 'alice', VAULT_A, '/api/items/1')
  hop('b1', 'bob', VAULT_B, '/api/items')
  hop('anon', null, null, '/api/public')
  hop('round', 'alice', VAULT_A, '/api/items/2')
  return { custody, factLog }
}

describe('prior-run projection carries the broker custody plane (unfiltered)', () => {
  it('every non-round fact becomes a grant with its wireAuthCustody plane and attested header names', () => {
    const { custody, factLog } = runLog()
    const counts = new Map<string, number>()
    const { priorRunGrants } = provePriorRunGrants(
      { kind: 'recorded', factLog, recordedIds: new Set() },
      [{ exchangeId: 'round' }],
      {
        personaInfoOf: p => ({ tenant: `tenant_${p}`, role: 'member' }),
        onCounter: (name, delta = 1) => counts.set(name, (counts.get(name) ?? 0) + delta),
      },
    )
    assert.deepEqual(
      priorRunGrants.map(g => g.exchangeId),
      ['a1', 'b1', 'anon'],
      'no host filter by persona, tenant or anonymity',
    )
    const byId = new Map(priorRunGrants.map(g => [g.exchangeId, g]))
    const bob = byId.get('b1')!
    assert.equal(bob.wireAuthCustody?.kind, 'projected')
    assert.deepEqual(
      bob.wireAuthCustody?.kind === 'projected' && bob.wireAuthCustody.custody.hostPersonaBinding,
      { kind: 'persona', personaHandle: 'bob', atomHmacs: [custody.bind(RUN, VAULT_B)] },
    )
    assert.deepEqual(bob.attestedAuthHeaders, ['authorization'])
    assert.equal(
      bob.credentialFingerprint,
      'fp-bob',
      'the broker fingerprint, never a host atom digest',
    )
    const anon = byId.get('anon')!
    assert.equal(anon.wireAuthCustody?.kind, 'projected')
    assert.equal(anon.attestedAuthHeaders, undefined, 'no recorded provenance: no attested names')
    assert.equal(anon.credentialFingerprint, null)
    assert.equal(counts.get(PRIOR_RUN_WIRE_AUTH_PROJECTED), 3)
  })

  it('the causal run ledger prior inputs carry the same custody plane', () => {
    const { factLog } = runLog()
    const round = factLog.getExchange('round')!
    const roundEx = {
      exchangeId: 'round',
      method: 'GET',
      origin: ORIGIN,
      path: '/api/items/2',
    } as RecordedProveExchange
    const run = proveCausalRunLedger(
      { kind: 'recorded', factLog, recordedIds: new Set(['round']) },
      [roundEx],
      [{ exchangeId: 'round', seq: round.seq, method: 'GET' }],
      {
        personaInfoOf: p => ({ tenant: `tenant_${p}`, role: 'member' }),
        onCounter: () => undefined,
      },
    )
    assert.equal(run.kind, 'run_window')
    if (run.kind !== 'run_window') return
    // c60-f2d4b85f59: each prior input carries the host-resolved tenant / role of the persona it rode (none when anon).
    assert.deepEqual(
      run.priorRunExchanges.map(x => [x.exchangeId, x.wireAuthCustody?.kind, x.tenant, x.role]),
      [
        ['a1', 'projected', 'tenant_alice', 'member'],
        ['b1', 'projected', 'tenant_bob', 'member'],
        ['anon', 'projected', null, null],
      ],
    )
    assert.deepEqual(run.priorRunExchanges[0]?.attestedAuthHeaders, ['authorization'])
  })
})

describe('per-persona pre_run_vault custody and prober identity ports', () => {
  it('collects each persona vault binding run-wide and fails closed when unbound or empty', () => {
    const { custody, factLog } = runLog()
    const vault = preRunVaultCustodyOf(factLog)
    assert.equal(vault.kind, 'attested')
    assert.deepEqual(vault.kind === 'attested' && Object.fromEntries(vault.atomsByPersona), {
      alice: [custody.bind(RUN, VAULT_A)],
      bob: [custody.bind(RUN, VAULT_B)],
    })
    assert.deepEqual(preRunVaultCustodyOf(undefined), {
      kind: 'unattested',
      reason: 'fact_log_unbound',
    })
    assert.equal(preRunVaultCustodyOf(new HostFactLog({})).kind, 'unattested')
  })

  it('binds per-persona identities write-once and attests only the probe persona own values', () => {
    const jwt = (sub: string) =>
      [{ alg: 'HS256' }, { sub }, 'sig']
        .map(p => Buffer.from(JSON.stringify(p)).toString('base64url'))
        .join('.')
    const persona = (over: Partial<ResolvedPersona>) =>
      ({
        id: 'p',
        handle: 'h',
        roleLabel: 'member',
        originAllowlist: [],
        authKind: 'bearer',
        headerName: null,
        secret: '',
        canaryMarkers: [],
        ...over,
      }) as ResolvedPersona
    const identities = deriveVaultProberIdentities(
      new Map([
        [
          'alice',
          persona({
            loginConfig: { adapter: 'json', email: 'alice@org-a.test' },
            secret: `Bearer ${jwt('u-17')}`,
          }),
        ],
        ['opaque', persona({ secret: 'opaque-cookie-value' })],
      ]),
    )
    assert.deepEqual(Object.fromEntries(identities), { alice: ['alice@org-a.test', 'u-17'] })
    assert.deepEqual(personaCustodyIdentifiers(undefined), [])

    const factLog = new HostFactLog({})
    assert.deepEqual(proberIdentityAttestationOf(factLog, 'alice'), {
      kind: 'unattested',
      persona: 'alice',
    })
    assert.equal(bindProberIdentityPort(factLog, identities), true)
    assert.equal(bindProberIdentityPort(factLog, new Map([['alice', ['forged']]])), false)
    const alice = proberIdentityAttestationOf(factLog, 'alice')
    assert.equal(alice.kind, 'attested')
    assert.deepEqual(alice.kind === 'attested' && [...alice.identities], [
      'alice@org-a.test',
      'u-17',
    ])
    assert.deepEqual(proberIdentityAttestationOf(factLog, 'opaque'), {
      kind: 'unattested',
      persona: 'opaque',
    })
    assert.equal(proberIdentityPortOf(undefined).kind, 'unbound')
  })

  it('bumps the E1 / E2 seam counters for one settling probe', () => {
    const { factLog } = runLog()
    bindProberIdentityPort(factLog, new Map([['alice', ['alice@org-a.test']]]))
    const counts = new Map<string, number>()
    const bump = (name: string, delta = 1) => counts.set(name, (counts.get(name) ?? 0) + delta)
    noteRunGrantIsolationCustody(runGrantIsolationCustodyOf(factLog, 'alice'), bump)
    noteRunGrantIsolationCustody(runGrantIsolationCustodyOf(factLog, 'bob'), bump)
    assert.equal(counts.get(PRE_RUN_VAULT_ATOMS_ATTESTED), 4)
    assert.equal(counts.get(PROBER_IDENTITY_ATTESTED), 1)
    assert.equal(counts.get(PROBER_IDENTITY_UNATTESTED), 1)
  })
})
