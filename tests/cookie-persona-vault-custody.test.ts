/**
 * PULSE3-P0 (rung 1, < 2s, $0): host-vault custody of `authKind: 'cookie'` personas (imported / pre-warmed cookie jars)
 * with `loginConfig: null`.
 *
 *   - TP: over a real 127.0.0.1 `RequestBroker` hop, the vault-sent `Cookie` binds `hostPersonaBinding` (round custody
 *     `vault_bound`, `pre_run_vault` attested per persona), and the RFC 7519 `sub` of the persona's vault session cookie,
 *     decoded on the host from vault custody, attests its prober identity (`identitiesByPersona`).
 *   - FP clean twin: an opaque session cookie attests no identity (never a host-invented fingerprint); a script-supplied
 *     (forged) cookie never binds; a cross-persona (swapped) cookie value on a persona hop never binds that persona; a
 *     JWT cookie the vault does not send (non-cookie header, extra header shadowed by the primary) attests nothing.
 * Defensive QA verification only: synthetic personas and a loopback listener.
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

const b64url = (v: unknown) => Buffer.from(JSON.stringify(v), 'utf8').toString('base64url')
const jwt = (claims: Record<string, unknown>) =>
  `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url(claims)}.c2lnLW9ubHktZm9yLXNoYXBl`
const OWNER_COOKIE = `sid=${jwt({ sub: 'user-owner-a-7c1' })}; theme=dark`
const PEER_COOKIE = 'sid=opaque-peer-b-5f20d9e1'

function persona(over: Partial<ResolvedPersona>): ResolvedPersona {
  return {
    id: `persona-${over.handle ?? 'x'}`,
    handle: 'x',
    roleLabel: 'member',
    originAllowlist: [],
    authKind: 'cookie',
    headerName: null,
    loginConfig: null,
    secret: '',
    canaryMarkers: [],
    ...over,
  }
}

test('vault-sent cookie jars bind host custody; only a vault JWT cookie sub attests identity', async t => {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const cookie = req.headers.cookie ?? ''
    const authed = cookie.includes('sid=')
    res.writeHead(authed ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: authed }))
  })
  const origin = listener.origin
  const owner = persona({ handle: 'owner_a', originAllowlist: [origin], secret: OWNER_COOKIE })
  const peer = persona({ handle: 'peer_b', originAllowlist: [origin], secret: PEER_COOKIE })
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
      { value: OWNER_COOKIE, placeholder: '[redacted:owner_a]' },
      { value: PEER_COOKIE, placeholder: '[redacted:peer_b]' },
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
      { origin, method: 'GET', pathAndQuery: '/api/me', headers, ...(as ? { persona: as } : {}) },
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
  // FP twin: a script-supplied cookie is refused at admission or rides unbound; it never binds a persona.
  const forged = await send('f1', undefined, { cookie: OWNER_COOKIE }).catch(
    (err: { reasonCode?: string }) => err,
  )
  if ('reasonCode' in forged) assert.equal(forged.reasonCode, 'forbidden_header')
  else {
    assert.deepEqual(forged.wireAuthCustody?.hostPersonaBinding, { kind: 'unbound' })
    assert.notEqual(
      roundCredentialCustodyOf(forged, { credentialFingerprint: null }).kind,
      'vault_bound',
    )
  }
  const vault = preRunVaultCustodyOf(factLog)
  assert.equal(vault.kind, 'attested')
  assert.deepEqual(vault.kind === 'attested' && [...vault.atomsByPersona.keys()].sort(), [
    'owner_a',
    'peer_b',
  ])

  const identities = deriveVaultProberIdentities(personas)
  assert.deepEqual(Object.fromEntries(identities), { owner_a: ['user-owner-a-7c1'] })
  bindProberIdentityPort(factLog, identities)
  const ownerId = proberIdentityAttestationOf(factLog, 'owner_a')
  assert.deepEqual(ownerId.kind === 'attested' && [...ownerId.identities], ['user-owner-a-7c1'])
  // An opaque session cookie names no principal: the identity stays unattested (fail closed), never a fingerprint.
  assert.deepEqual(proberIdentityAttestationOf(factLog, 'peer_b'), {
    kind: 'unattested',
    persona: 'peer_b',
  })
})

describe('cookie persona vault custody fails closed (clean twin)', () => {
  it('a swapped cross-persona cookie value on a persona hop never binds that persona', () => {
    const custody = new BrokerWireAuthCustody()
    const prov = { personaHandle: 'owner_a', vaultHeaderNames: [], vaultCookieNames: ['sid'] }
    const wireAuth = projectWireAuthCustody(custody, undefined, 'run-cookie-persona', {
      outboundHeaders: { cookie: PEER_COOKIE },
      attestedHeaderNames: ['cookie'],
      url: new URL('https://app-a.example/api/me'),
      secrets: [],
      rawResponseHeaders: {},
      nowMs: 1_800_000_000_000,
      vault: {
        kind: 'persona_vault',
        personaHandle: 'owner_a',
        headers: new Map(),
        cookies: new Map([['sid', OWNER_COOKIE.split(';')[0]!.slice('sid='.length)]]),
      },
    })
    assert.deepEqual(hostWireAuthCustodyOf(wireAuth, prov).hostPersonaBinding, { kind: 'unbound' })
  })

  it('attests a cookie JWT sub only from a cookie the vault itself sends', () => {
    const subCookie = (sub: string) => `sid=${jwt({ sub })}`
    // An extra `Cookie` header is shadowed by the primary credential frame: only the primary jar is on the wire.
    assert.deepEqual(
      personaCustodyIdentifiers(
        persona({ secret: PEER_COOKIE, extraHeaders: { Cookie: subCookie('u2') } }),
      ),
      [],
    )
    // Forged / empty / malformed cookies attest nothing.
    for (const secret of [
      '',
      'sid=',
      '=nameless',
      `sid=${jwt({ sub: '' })}`,
      `sid=${jwt({ user: 'no-sub' })}`,
      'sid=not.a.jwt',
      PEER_COOKIE,
    ])
      assert.deepEqual(personaCustodyIdentifiers(persona({ secret })), [], secret)
    // A login persona's minted cookie session (flat value + bundle jar) attests its own JWT sub.
    const loginCookie = persona({
      authKind: 'login',
      loginConfig: null,
      session: {
        headerType: 'cookie',
        value: `a=1; ${subCookie('u3')}`,
        adapterUsed: 'json',
        bundle: {
          cookies: [
            {
              name: 'jar',
              value: jwt({ sub: 'u4' }),
              domain: 'app-a.example',
              path: '/',
              httpOnly: true,
              secure: true,
              sameSite: 'Lax',
            },
          ],
        } as never,
      },
    })
    assert.deepEqual(personaCustodyIdentifiers(loginCookie), ['u3', 'u4'])
    // Each persona attests only its OWN vault jar: identities never cross personas.
    const ids = deriveVaultProberIdentities(
      new Map([
        ['owner_a', persona({ handle: 'owner_a', secret: subCookie('ua') })],
        ['peer_b', persona({ handle: 'peer_b', secret: subCookie('ub') })],
      ]),
    )
    assert.deepEqual(Object.fromEntries(ids), { owner_a: ['ua'], peer_b: ['ub'] })
  })
})
