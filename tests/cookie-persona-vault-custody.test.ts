/**
 * PULSE3-P0 (rung 1, < 2s, $0): host-vault custody of `authKind: 'cookie'` personas (imported / pre-warmed cookie jars)
 * with `loginConfig: null`.
 *
 *   - TP: over a real 127.0.0.1 `RequestBroker` hop, the vault-sent `Cookie` binds `hostPersonaBinding` (round custody
 *     `vault_bound`, `pre_run_vault` attested per persona), and the RFC 7519 `sub` of the persona's vault session cookie,
 *     decoded on the host from vault custody, attests its prober identity (`identitiesByPersona`).
 *   - FP clean twin: an opaque session cookie attests no identity (never a host-invented fingerprint); a script-supplied
 *     (forged) cookie is refused; a cross-persona (swapped) cookie value on a persona hop never binds that persona; a
 *     JWT cookie the vault does not send (an extra header shadowed by the primary) attests nothing.
 *   - S3b: an opaque cookie-jar persona whose vault record declares a `principalIdentifier` (`.principal` sidecar) attests
 *     it once its vault jar binds the hop; undeclared, a login persona, or no vault credential attests nothing, and a
 *     credential rotation drops the declaration.
 * Defensive QA verification only: synthetic personas and a loopback listener.
 */
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, test } from 'node:test'
import {
  deriveVaultProberIdentities,
  personaCustodyIdentifiers,
} from '../src/server/boundary/auth/vault-auth-custody-facts.ts'
import { cliPersonaCreateInput, loadPersonaFile } from '../scripts/lib/cli-persona-file.ts'
import { createPersona } from '../src/domain.ts'
import {
  createProjectPersona,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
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
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { openPrimedStore } from './helpers/store-template.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const b64url = (v: unknown) => Buffer.from(JSON.stringify(v), 'utf8').toString('base64url')
const jwt = (claims: Record<string, unknown>) =>
  `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url(claims)}.c2lnLW9ubHktZm9yLXNoYXBl`
const OWNER_COOKIE = `sid=${jwt({ sub: 'user-owner-a-7c1' })}; theme=dark`
const PEER_COOKIE = 'sid=opaque-peer-b-5f20d9e1'
const MEMBER_COOKIE = 'session_id=opaque-member-c-90ab17'
const MEMBER_PRINCIPAL = 'user-member-c-31'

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
    const authed = cookie.includes('sid=') || cookie.includes('session_id=')
    res.writeHead(authed ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: authed }))
  })
  const origin = listener.origin
  const owner = persona({ handle: 'owner_a', originAllowlist: [origin], secret: OWNER_COOKIE })
  const peer = persona({ handle: 'peer_b', originAllowlist: [origin], secret: PEER_COOKIE })
  const member = persona({
    handle: 'member_c',
    originAllowlist: [origin],
    secret: MEMBER_COOKIE,
    principalIdentifier: MEMBER_PRINCIPAL,
  })
  const personas = new Map([
    ['owner_a', owner],
    ['peer_b', peer],
    ['member_c', member],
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
      { value: MEMBER_COOKIE, placeholder: '[redacted:member_c]' },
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
  const memberFact = await send('m1', 'member_c', {})
  assert.equal(ownerFact.status, 200)
  assert.equal(peerFact.status, 200)
  assert.equal(memberFact.status, 200)
  for (const [fact, handle] of [
    [ownerFact, 'owner_a'],
    [peerFact, 'peer_b'],
    [memberFact, 'member_c'],
  ] as const) {
    const binding = fact.wireAuthCustody?.hostPersonaBinding
    assert.equal(binding?.kind, 'persona', handle)
    assert.equal(binding?.kind === 'persona' && binding.personaHandle, handle)
    assert.equal(
      roundCredentialCustodyOf(fact, { credentialFingerprint: null }).kind,
      'vault_bound',
    )
  }
  // FP twin: a script-supplied (forged) `Cookie` is refused at admission; it never reaches the wire as a persona jar.
  for (const forged of [OWNER_COOKIE, MEMBER_COOKIE])
    await assert.rejects(send('f1', undefined, { cookie: forged }), {
      reasonCode: 'forbidden_header',
    })
  const vault = preRunVaultCustodyOf(factLog)
  assert.equal(vault.kind, 'attested')
  assert.deepEqual(vault.kind === 'attested' && [...vault.atomsByPersona.keys()].sort(), [
    'member_c',
    'owner_a',
    'peer_b',
  ])

  const identities = deriveVaultProberIdentities(personas)
  assert.deepEqual(Object.fromEntries(identities), {
    owner_a: ['user-owner-a-7c1'],
    member_c: [MEMBER_PRINCIPAL],
  })
  bindProberIdentityPort(factLog, identities)
  const ownerId = proberIdentityAttestationOf(factLog, 'owner_a')
  assert.deepEqual(ownerId.kind === 'attested' && [...ownerId.identities], ['user-owner-a-7c1'])
  // S3b TP: the vault-declared principal of an opaque cookie jar attests once that jar binds the hop.
  const memberId = proberIdentityAttestationOf(factLog, 'member_c')
  assert.deepEqual(memberId.kind === 'attested' && [...memberId.identities], [MEMBER_PRINCIPAL])
  // An opaque session cookie names no principal: the identity stays unattested (fail closed), never a fingerprint.
  assert.deepEqual(proberIdentityAttestationOf(factLog, 'peer_b'), {
    kind: 'unattested',
    persona: 'peer_b',
  })
})

test('a renewed vault session keeps its own custody kind until a followed sign-out redirect ends it', async t => {
  let issued = 0
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const signOut = req.url === '/sign-out'
    res.writeHead(signOut ? 302 : 200, {
      'content-type': 'application/json',
      'set-cookie': signOut
        ? 'sid=; Path=/; Max-Age=0'
        : `sid=renewed-${(issued += 1)}-c4d8; Path=/`,
      ...(signOut ? { location: '/welcome' } : {}),
    })
    res.end('{"ok":true}')
  })
  const { origin } = listener
  const peer = persona({ handle: 'peer_b', originAllowlist: [origin], secret: PEER_COOKIE })
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([['peer_b', peer]]),
    secrets: [{ value: PEER_COOKIE, placeholder: '[redacted:peer_b]' }],
  }
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog({})
  const read = async (pathAndQuery: string, followRedirects = false) => {
    const res = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        ...{ origin, method: 'GET', pathAndQuery, headers: {}, persona: 'peer_b' },
        ...{ runId: 'run-renewed-sign-out', followRedirects },
      },
      grant,
      new AbortController().signal,
    )
    assert.ok(res.wireAuth)
    const wireAuthCustody = hostWireAuthCustodyOf(
      res.wireAuth,
      res.wireCredentialProvenance ?? null,
    )
    const exchangeId = `x${issued}-${pathAndQuery}`
    factLog.recordExchange({
      ...{ exchangeId, method: 'GET', origin, pathAndQuery, status: res.status },
      ...{ actor: 'peer_b', actorTenant: null, wireAuthCustody },
    })
    return {
      binding: wireAuthCustody.hostPersonaBinding,
      redirects: res.redirectPaths?.length ?? 0,
    }
  }
  const first = (await read('/api/me')).binding
  assert.equal(first.kind, 'persona')
  for (let i = 0; i < 2; i += 1) {
    const { binding } = await read('/api/me')
    assert.equal(binding.kind, 'renewed_persona')
    assert.deepEqual(
      binding.kind === 'renewed_persona' && [binding.personaHandle, binding.rootHmacs],
      ['peer_b', first.kind === 'persona' && first.atomHmacs],
    )
  }
  // Rules that need the literal vault value still see that value alone.
  const vault = preRunVaultCustodyOf(factLog)
  assert.deepEqual(
    vault.kind === 'attested' && vault.atomsByPersona.get('peer_b'),
    first.kind === 'persona' && first.atomHmacs,
  )
  const signOut = await read('/sign-out', true)
  assert.ok(signOut.redirects > 0, 'the broker followed the redirect')
  // The landing page answered the dead vault cookie with a new one: a visitor's, not the persona's.
  assert.equal((await read('/api/me')).binding.kind, 'unbound')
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
      jar: { kind: 'other' },
      callerAuthHeaderNames: [],
      authMutated: false,
      hostCookieSlotSwapped: false,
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
        persona({
          secret: PEER_COOKIE,
          extraHeaders: custodyHeaderMap({ Cookie: subCookie('u2') }),
        }),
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

describe('vault-declared principal of an opaque cookie persona (S3b)', () => {
  it('attests a cookie persona only while its vault itself sends a cookie jar', () => {
    const declared = { principalIdentifier: MEMBER_PRINCIPAL }
    assert.deepEqual(personaCustodyIdentifiers(persona({ secret: MEMBER_COOKIE, ...declared })), [
      MEMBER_PRINCIPAL,
    ])
    // Clean twin 1: the same opaque jar without a declaration fails closed (never an id minted from opaque bytes).
    assert.deepEqual(personaCustodyIdentifiers(persona({ secret: MEMBER_COOKIE })), [])
    // No vault credential on the wire (a `Cookie` extra header is not a header persona's credential): nothing.
    for (const p of [
      persona({ secret: '', ...declared }),
      persona({ secret: 'sid=', ...declared }),
      persona({ authKind: 'bearer', secret: '', ...declared }),
      persona({
        authKind: 'header',
        headerName: 'X-Api-Key',
        secret: '',
        extraHeaders: custodyHeaderMap({ Cookie: MEMBER_COOKIE }),
        ...declared,
      }),
    ])
      assert.deepEqual(personaCustodyIdentifiers(p), [], p.authKind)
    // Clean twin 2: a declaration never crosses personas, even when another persona holds the same jar.
    const ids = deriveVaultProberIdentities(
      new Map([
        ['member_c', persona({ handle: 'member_c', secret: MEMBER_COOKIE, ...declared })],
        ['peer_b', persona({ handle: 'peer_b', secret: MEMBER_COOKIE })],
      ]),
    )
    assert.deepEqual(Object.fromEntries(ids), { member_c: [MEMBER_PRINCIPAL] })
  })

  it('the vault create schema admits a declaration on static personas only', () => {
    const base = {
      requestId: randomUUID(),
      projectId: randomUUID(),
      handle: 'member_c',
      roleLabel: 'member',
      originAllowlist: ['https://app-a.example'],
      secret: MEMBER_COOKIE,
    }
    const ok = createPersona.parse({ ...base, authKind: 'cookie', principalIdentifier: ' u-1 ' })
    assert.equal(ok.principalIdentifier, 'u-1')
    for (const bad of [
      {
        ...base,
        authKind: 'login',
        loginConfig: { adapter: 'imported' },
        principalIdentifier: 'u-1',
      },
      { ...base, authKind: 'cookie', principalIdentifier: '   ' },
    ])
      assert.equal(createPersona.safeParse(bad).success, false, JSON.stringify(bad.authKind))
  })

  it('a `--persona <handle>:<json>` file declares it on static personas only (fail closed otherwise)', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-cookie-principal-cli-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const file = (name: string, body: Record<string, unknown>) => {
      const path = join(dir, name)
      writeFileSync(path, JSON.stringify(body), { mode: 0o600 })
      return path
    }
    const origin = 'https://app-a.example'
    const ok = loadPersonaFile(
      `member_c:${file('ok.json', { authKind: 'cookie', secret: MEMBER_COOKIE, principalIdentifier: MEMBER_PRINCIPAL })}`,
      [origin],
    )
    const input = cliPersonaCreateInput(ok, randomUUID())
    assert.equal(input.principalIdentifier, MEMBER_PRINCIPAL)
    for (const [name, body] of [
      [
        'login.json',
        {
          authKind: 'login',
          secret: 'pw',
          loginConfig: { adapter: 'imported' },
          principalIdentifier: 'u',
        },
      ],
      ['empty.json', { authKind: 'cookie', secret: MEMBER_COOKIE, principalIdentifier: ' ' }],
      ['number.json', { authKind: 'cookie', secret: MEMBER_COOKIE, principalIdentifier: 31 }],
    ] as const)
      assert.throws(
        () => loadPersonaFile(`member_c:${file(name, body)}`, [origin]),
        /principalIdentifier/,
        name,
      )
  })

  it('round-trips through the vault sidecar; a credential rotation drops the declaration', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-cookie-principal-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = openPrimedStore(dir)
    t.after(() => storage.close())
    const origin = 'https://app-a.example'
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'Opaque cookie principal',
      seeds: [origin],
      environment: 'public',
    })
    const create = (handle: string, extra: { principalIdentifier?: string }) =>
      createProjectPersona(
        storage,
        createPersona.parse({
          requestId: randomUUID(),
          projectId,
          handle,
          roleLabel: 'member',
          originAllowlist: [origin],
          authKind: 'cookie',
          secret: MEMBER_COOKIE,
          ...extra,
        }),
      ).id
    const declaredId = create('member_c', { principalIdentifier: MEMBER_PRINCIPAL })
    const undeclaredId = create('peer_b', {})
    const resolved = resolveRunPersonas(storage, projectId, [declaredId, undeclaredId])
    assert.equal(resolved.get('member_c')?.loginConfig, null)
    assert.deepEqual(Object.fromEntries(deriveVaultProberIdentities(resolved)), {
      member_c: [MEMBER_PRINCIPAL],
    })
    updateProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      personaId: declaredId,
      roleLabel: 'member',
      originAllowlist: [origin],
      authKind: 'cookie',
      secret: 'session_id=opaque-rotated-77',
    } as never)
    const rotated = resolveRunPersonas(storage, projectId, [declaredId])
    assert.equal(rotated.get('member_c')?.principalIdentifier, undefined)
    assert.deepEqual(personaCustodyIdentifiers(rotated.get('member_c')), [])
  })
})
