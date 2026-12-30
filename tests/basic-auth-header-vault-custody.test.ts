/**
 * PULSE2B3-P0 (rung 1, < 2s, $0): host-vault custody of `authKind: 'header'` personas (HTTP `Basic` and static API-key
 * headers) with no login config.
 *
 *   - TP: over a real 127.0.0.1 `RequestBroker` hop, the vault-sent `Authorization: Basic ...` and `X-API-Key: ...`
 *     credentials bind `hostPersonaBinding` (round custody `vault_bound`, `pre_run_vault` attested per persona), and the
 *     Basic persona's RFC 7617 user-id, decoded on the host from vault custody, attests its prober identity.
 *   - FP clean twin: an opaque API key attests no identity (never a host-invented fingerprint); a vault secret in a
 *     script-supplied header is refused before the wire; a forged key and a cross-persona value never bind; a Basic
 *     value the vault does not send on `Authorization`, or a malformed / non-canonical one, attests nothing; the Basic
 *     password never reaches an identity string.
 * Defensive QA verification only: synthetic personas and a loopback listener.
 */
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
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
} from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  preRunVaultCustodyOf,
  proberIdentityAttestationOf,
} from '../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { roundCredentialCustodyOf } from '../src/server/verify/coding-prove/prove-round-credential-custody.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const OWNER_PASSWORD = 'pw-owner-a-9d41c7'
const basic = (user: string, password: string) =>
  `Basic ${Buffer.from(`${user}:${password}`, 'utf8').toString('base64')}`
const OWNER_BASIC = basic('owner_a', OWNER_PASSWORD)
const PEER_KEY = 'key-peer-b-4e8a02f1'
/** Synthetic key that no persona's vault holds. */
const FORGED_KEY = 'key-forged-7c15d9e3'

function persona(over: Partial<ResolvedPersona>): ResolvedPersona {
  return {
    id: `persona-${over.handle ?? 'x'}`,
    handle: 'x',
    roleLabel: 'member',
    originAllowlist: [],
    authKind: 'header',
    headerName: 'Authorization',
    loginConfig: null,
    secret: '',
    canaryMarkers: [],
    ...over,
  }
}

test('vault-sent Basic and API-key headers bind host custody; only the Basic user-id attests identity', async t => {
  let wireHits = 0
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    wireHits += 1
    const authed =
      req.headers.authorization === OWNER_BASIC || req.headers['x-api-key'] === PEER_KEY
    res.writeHead(authed ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: authed }))
  })
  const origin = listener.origin
  const owner = persona({ handle: 'owner_a', originAllowlist: [origin], secret: OWNER_BASIC })
  const peer = persona({
    handle: 'peer_b',
    originAllowlist: [origin],
    headerName: 'X-API-Key',
    secret: PEER_KEY,
  })
  const personas = new Map([
    ['owner_a', owner],
    ['peer_b', peer],
  ])
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas,
    secrets: [
      { value: OWNER_BASIC, placeholder: '[redacted:owner_a]' },
      { value: PEER_KEY, placeholder: '[redacted:peer_b]' },
    ],
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog({})
  const send = async (
    exchangeId: string,
    as: string | undefined,
    headers: Record<string, string>,
  ) => {
    const res = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: 'GET',
        pathAndQuery: '/api/me',
        headers,
        ...(as ? { persona: as } : {}),
      },
      grant,
      new AbortController().signal,
    )
    assert.ok(res.wireAuth, exchangeId)
    const prov = res.wireCredentialProvenance ?? null
    return factLog.recordExchange({
      exchangeId,
      method: 'GET',
      origin,
      pathAndQuery: '/api/me',
      status: res.status,
      actor: as ?? null,
      actorTenant: null,
      ...(prov ? { wireCredentialProvenance: prov } : {}),
      wireAuthCustody: hostWireAuthCustodyOf(res.wireAuth, prov),
    })
  }

  const ownerFact = await send('o1', 'owner_a', {})
  const peerFact = await send('p1', 'peer_b', {})
  // FP twin: a script-supplied `Authorization`, or a persona's vault secret in any script-supplied header, is refused
  // before the wire; a custom key header with a non-vault value rides as a caller header and never binds a persona.
  await assert.rejects(send('f1', undefined, { authorization: OWNER_BASIC }), {
    reasonCode: 'forbidden_header',
  })
  await assert.rejects(send('f2', undefined, { 'x-api-key': PEER_KEY }), {
    reasonCode: 'forbidden_header',
  })
  assert.equal(wireHits, 2, 'only the two persona hops reached the wire')
  const forgedKey = await send('f3', undefined, { 'x-api-key': FORGED_KEY })
  assert.equal(wireHits, 3)
  assert.equal(forgedKey.status, 401)
  assert.equal(ownerFact.status, 200)
  assert.equal(peerFact.status, 200)

  for (const [fact, handle] of [
    [ownerFact, 'owner_a'],
    [peerFact, 'peer_b'],
  ] as const) {
    const binding = fact.wireAuthCustody?.hostPersonaBinding
    assert.equal(binding?.kind, 'persona', handle)
    assert.equal(binding?.kind === 'persona' && binding.personaHandle, handle)
    assert.equal(
      roundCredentialCustodyOf(fact, { credentialFingerprint: null }).kind,
      'vault_bound',
    )
  }
  assert.deepEqual(forgedKey.wireAuthCustody?.hostPersonaBinding, { kind: 'unbound' })
  assert.equal(
    roundCredentialCustodyOf(forgedKey, { credentialFingerprint: null }).kind,
    'unattested',
  )
  const vault = preRunVaultCustodyOf(factLog)
  assert.equal(vault.kind, 'attested')
  assert.deepEqual(vault.kind === 'attested' && [...vault.atomsByPersona.keys()].sort(), [
    'owner_a',
    'peer_b',
  ])

  const identities = deriveVaultProberIdentities(personas)
  assert.deepEqual(Object.fromEntries(identities), { owner_a: ['owner_a'] })
  assert.ok(!JSON.stringify([...identities]).includes(OWNER_PASSWORD))
  bindProberIdentityPort(factLog, identities)
  const ownerId = proberIdentityAttestationOf(factLog, 'owner_a')
  assert.deepEqual(ownerId.kind === 'attested' && [...ownerId.identities], ['owner_a'])
  // An opaque API key names no principal: the identity stays unattested (fail closed), never a key fingerprint.
  assert.deepEqual(proberIdentityAttestationOf(factLog, 'peer_b'), {
    kind: 'unattested',
    persona: 'peer_b',
  })
})

describe('header persona vault custody fails closed (clean twin)', () => {
  it('a cross-persona credential value on a persona hop never binds that persona', () => {
    const custody = new BrokerWireAuthCustody()
    const prov = {
      personaHandle: 'owner_a',
      vaultHeaderNames: ['authorization'],
      vaultCookieNames: [],
    }
    const wireAuth = projectWireAuthCustody(custody, undefined, 'run-basic-header', {
      outboundHeaders: { authorization: basic('peer_b', 'pw-peer-b-1') },
      attestedHeaderNames: ['authorization'],
      url: new URL('https://app-a.example/api/me'),
      secrets: [],
      rawResponseHeaders: {},
      nowMs: 1_800_000_000_000,
      jar: { kind: 'other' },
      callerAuthHeaderNames: [],
      authMutated: false,
      hostCookieSlotSwapped: false,
      vault: {
        kind: 'persona_vault',
        personaHandle: 'owner_a',
        headers: new Map([['authorization', OWNER_BASIC]]),
        cookies: new Map(),
      },
    })
    assert.deepEqual(hostWireAuthCustodyOf(wireAuth, prov).hostPersonaBinding, { kind: 'unbound' })
  })

  it('attests a Basic user-id only from a canonical value the vault sends on Authorization', () => {
    const notAuthorization = persona({ headerName: 'X-API-Key', secret: OWNER_BASIC })
    const bearerWrapped = persona({ authKind: 'bearer', headerName: null, secret: OWNER_BASIC })
    const extraHeader = persona({
      headerName: 'X-API-Key',
      secret: PEER_KEY,
      extraHeaders: custodyHeaderMap({ Authorization: basic('owner_c', 'pw-c') }),
    })
    const loginSession = persona({
      authKind: 'login',
      headerName: null,
      session: {
        headerType: 'header',
        headerName: 'authorization',
        value: basic('owner_d', 'pw-d'),
        adapterUsed: 'json',
      },
    })
    assert.deepEqual(personaCustodyIdentifiers(notAuthorization), [])
    assert.deepEqual(personaCustodyIdentifiers(bearerWrapped), [])
    assert.deepEqual(personaCustodyIdentifiers(extraHeader), ['owner_c'])
    assert.deepEqual(personaCustodyIdentifiers(loginSession), ['owner_d'])
    for (const secret of [
      'Basic',
      'Basic !!not-base64!!',
      `Basic ${Buffer.from('no-colon').toString('base64')}`,
      `Basic ${Buffer.from(':pw-empty-user').toString('base64')}`,
      'Basic b3duZXJfYTpwdx==', // non-canonical padding bits of `owner_a:pw`
      `Basic ${Buffer.from([0x6f, 0xff, 0x3a, 0x70]).toString('base64')}`,
      PEER_KEY,
    ])
      assert.deepEqual(personaCustodyIdentifiers(persona({ secret })), [], secret)
    const ids = personaCustodyIdentifiers(persona({ secret: basic('owner_a', 'pw:with:colons') }))
    assert.deepEqual(ids, ['owner_a'])
    assert.ok(ids.every(id => !id.includes('pw')))
  })
})
