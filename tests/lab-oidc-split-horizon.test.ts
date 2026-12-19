/**
 * c57 M2 split-horizon resolver: one `LabExtResolverMap` drives Chromium's reach of `mock-idp:8080` (loopback-proxy
 * virtual upstreams, `virtualUpstreams()`, wired into the Mode 2 cross-site proxy; no `--host-resolver-rules`), the host
 * Node transport (`PersonaAuthManager` egress), and sandbox `--add-host` entries, so the OIDC `iss` the container
 * back-channel sees over the AF_UNIX relay is byte-identical to what host clients see over `mock-idp:8080`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { AuthAdapter, AuthAdapterRegistry } from '../src/server/boundary/auth/spi.ts'
import { createCustodyVault } from '../src/server/boundary/custody/spi.ts'
import type { CustodyVault } from '../src/server/boundary/custody/spi.ts'
import type { BoundaryStore } from '../src/server/core/ports/boundary-storage.ts'
import { LabExtResolverMap } from '../src/server/runtime/lab/lab-ext-resolver.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import type { LabExternalEndpoints } from '../src/server/runtime/lab/lab-external-host.ts'
import { withLabExtHostEntries } from '../src/server/runtime/sandbox/worker-backend-docker.ts'

const ISSUER = 'http://mock-idp:8080'
const EXT_ORIGIN = 'http://kovo-ext:8081'
const REDIRECT_URI = `${EXT_ORIGIN}/callback`
const LIMITS = { timeoutMs: 2_000, maxResponseBytes: 1024 * 1024 }

let dir: string
let host: LabExternalServicesHost
let endpoints: LabExternalEndpoints
let map: LabExtResolverMap

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'kovo-split-'))
  const runtime = {
    statePath: join(dir, 'ext.json'),
    socketDir: dir,
    loopback: 'enabled' as const,
    nowMs: Date.now,
  }
  host = await LabExternalServicesHost.create(
    { issuer: ISSUER, tokenLifetimeSec: 300, captureBudgetBytes: 256 * 1024 },
    runtime,
  )
  host.oidc.upsertSubject('alice@lab.test', { email: 'alice@lab.test', email_verified: true })
  host.oidc.upsertClient({
    clientId: 'lab-app',
    clientSecret: 'lab-secret',
    redirectUris: [REDIRECT_URI],
  })
  endpoints = await host.start()
  map = LabExtResolverMap.fromEndpoints(endpoints, [
    { service: 'oidc', origin: ISSUER },
    { service: 'http', origin: EXT_ORIGIN },
  ])
})

after(async () => {
  await host.close()
  rmSync(dir, { recursive: true, force: true })
})

/** Container back-channel: raw HTTP over the relayed AF_UNIX socket with the canonical Host header. */
function viaSocket(path: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      { socketPath: endpoints.oidc.socketPath, path, headers: { host: 'mock-idp:8080' } },
      res => {
        const chunks: Buffer[] = []
        res.on('data', (c: Buffer) => chunks.push(c))
        res.on('end', () => resolve(Buffer.concat(chunks)))
        res.on('error', reject)
      },
    )
    req.on('error', reject)
    req.end()
  })
}

describe('LabExtResolverMap renders one mapping for every client', () => {
  test('Chromium virtual upstreams, sandbox add-host entries, and the Node transport agree on alias -> 127.0.0.1', () => {
    const idpPort = endpoints.oidc.loopback?.port
    const extPort = endpoints.http.loopback?.port
    assert.deepEqual(
      [...map.virtualUpstreams()],
      [
        ['http://mock-idp:8080', { host: '127.0.0.1', port: idpPort, allowConnect: false }],
        ['http://kovo-ext:8081', { host: '127.0.0.1', port: extPort, allowConnect: false }],
      ],
    )
    const chromium = [...map.virtualUpstreams()].map(
      ([key, upstream]) => `${new URL(key).hostname}=${upstream.host}`,
    )
    const addHost = map.sandboxAddHostArgs()
    assert.deepEqual(addHost, [
      '--add-host',
      'mock-idp:127.0.0.1',
      '--add-host',
      'kovo-ext:127.0.0.1',
    ])
    const sandbox = addHost.filter((_, i) => i % 2 === 1).map(entry => entry.replace(':', '='))
    const node = map.bindings().map(b => `${b.alias}=${b.address}`)
    assert.deepEqual(chromium, node)
    assert.deepEqual(sandbox, node)
    assert.ok(map.handles(new URL(`${ISSUER}/x`)))
    assert.ok(!map.handles(new URL('http://example.com:8080/')))
  })

  test('non-allowlisted hostnames, service mismatches, and disabled loopback fail closed', async () => {
    const build =
      (service: 'oidc' | 'http' | 'smtp', origin: string, eps = endpoints) =>
      () =>
        LabExtResolverMap.fromEndpoints(eps, [{ service, origin }])
    assert.throws(
      build('oidc', 'http://idp.example.com:8080'),
      /not an allowlisted lab external alias/,
    )
    assert.throws(build('oidc', 'http://metadata:80'), /not an allowlisted lab external alias/)
    assert.throws(build('oidc', 'http://kovo-ext:8080'), /belongs to http, not oidc/)
    assert.throws(build('oidc', 'https://mock-idp:8443'), /credential-free http: origin/)
    assert.throws(
      build('oidc', ISSUER, { ...endpoints, oidc: { ...endpoints.oidc, loopback: null } }),
      /loopback disabled/,
    )
    assert.throws(
      () =>
        LabExtResolverMap.fromEndpoints(endpoints, [
          { service: 'oidc', origin: ISSUER },
          { service: 'oidc', origin: ISSUER },
        ]),
      /bound twice/,
    )
    await assert.rejects(
      map.fetch(new URL('http://mock-idp:9999/'), {}, LIMITS),
      /not a bound lab HTTP alias/,
    )
    await assert.rejects(
      map.fetch(new URL('http://example.com:8080/'), {}, LIMITS),
      /not a bound lab HTTP alias/,
    )
  })

  test('sandbox create args keep --network none and gain only the alias entries', () => {
    const base = [
      'container',
      'create',
      '--network',
      'none',
      '--user',
      '10001:10001',
      '--cap-drop',
      'ALL',
      'img',
    ]
    assert.deepEqual(withLabExtHostEntries(base, map), [
      'container',
      'create',
      '--network',
      'none',
      '--add-host',
      'mock-idp:127.0.0.1',
      '--add-host',
      'kovo-ext:127.0.0.1',
      '--user',
      '10001:10001',
      '--cap-drop',
      'ALL',
      'img',
    ])
    assert.throws(
      () => withLabExtHostEntries(['container', 'create', '--network', 'host', 'img'], map),
      /network none/,
    )
    assert.throws(() => withLabExtHostEntries(['container', 'create', 'img'], map), /network none/)
    assert.throws(
      () => withLabExtHostEntries([...base.slice(0, -1), '--add-host', 'x:10.0.0.1', 'img'], map),
      /network none/,
    )
  })
})

test('Node transport discovery is byte-identical to the container back-channel issuer', async () => {
  const backChannel = await viaSocket('/.well-known/openid-configuration')
  const res = await map.fetch(new URL(`${ISSUER}/.well-known/openid-configuration`), {}, LIMITS)
  assert.equal(res.status, 200)
  const hostSide = Buffer.from(await res.arrayBuffer())
  assert.ok(
    hostSide.equals(backChannel),
    'discovery bytes differ between back-channel and host transport',
  )
  assert.equal((JSON.parse(hostSide.toString('utf8')) as { issuer: string }).issuer, ISSUER)
  await assert.rejects(
    map.fetch(new URL(`${ISSUER}/jwks.json`), {}, { ...LIMITS, maxResponseBytes: 16 }),
    /exceeded 16 bytes/,
  )
})

test('PersonaAuthManager completes an OIDC code exchange through mock-idp without host /etc/hosts', async () => {
  const etcHostsBefore = readFileSync('/etc/hosts', 'utf8')
  const persona = {
    id: 'p1',
    handle: 'alice',
    authKind: 'login',
    secretPath: join(dir, 'secret'),
    sessionPath: null,
    loginConfig: { adapter: 'json', loginUrl: `${EXT_ORIGIN}/login` },
    originAllowlist: [EXT_ORIGIN],
  }
  const custody: CustodyVault = createCustodyVault({
    resolvePersonas: (() =>
      new Map([[persona.id, persona]])) as unknown as CustodyVault['resolvePersonas'],
    readLoginCredentials: (() => ({
      email: 'alice@lab.test',
      password: 'unused',
    })) as unknown as CustodyVault['readLoginCredentials'],
  })
  let idTokenIss: unknown = null
  const oidcAdapter: AuthAdapter = {
    id: 'json',
    description: 'test OIDC authorization-code adapter',
    requestKind: 'credential',
    async authenticate(request, ctx) {
      const discovery = (await (
        await ctx.egress.fetch(`${ISSUER}/.well-known/openid-configuration`)
      ).json()) as {
        issuer: string
        authorization_endpoint: string
        token_endpoint: string
      }
      const authorize = new URL(discovery.authorization_endpoint)
      authorize.search = new URLSearchParams({
        client_id: 'lab-app',
        redirect_uri: REDIRECT_URI,
        response_type: 'code',
        scope: 'openid email',
        login_hint: request.email,
        state: 's1',
        nonce: 'n1',
      }).toString()
      const consent = await ctx.egress.fetch(authorize.toString(), { redirect: 'manual' })
      assert.equal(consent.status, 302)
      const code = new URL(consent.headers.get('location') ?? '').searchParams.get('code') ?? ''
      const token = await ctx.egress.fetch(discovery.token_endpoint, {
        method: 'POST',
        redirect: 'manual',
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          redirect_uri: REDIRECT_URI,
          client_id: 'lab-app',
          client_secret: 'lab-secret',
        }),
      })
      assert.equal(token.status, 200)
      const { id_token: idToken } = (await token.json()) as { id_token: string }
      const payload = JSON.parse(
        Buffer.from(idToken.split('.')[1] ?? '', 'base64url').toString('utf8'),
      ) as Record<string, unknown>
      idTokenIss = payload['iss']
      assert.equal(discovery.issuer, payload['iss'])
      return {
        personaId: request.persona.id,
        handle: request.persona.handle,
        adapterUsed: 'json',
        headerType: 'bearer',
      }
    },
  }
  const registry: AuthAdapterRegistry = {
    get: id => (id === 'json' ? oidcAdapter : undefined),
    has: id => id === 'json',
    ids: () => ['json'],
    with: () => {
      throw new Error('fixed test registry')
    },
  }
  const store = { project: () => ({ id: 'proj', tenantId: null }) } as unknown as BoundaryStore
  const manager = new PersonaAuthManager({
    authAdapters: registry,
    custodyVault: custody,
    labHosts: map,
  })
  const result = await manager.authenticatePersona(
    store,
    'proj',
    persona.id,
    undefined,
    undefined,
    { persist: false },
  )
  assert.equal(result.adapterUsed, 'json')
  assert.equal(idTokenIss, ISSUER)
  // A raw subject `login_hint` still logs in, but the issuance ledger stamps it unattested (`legacy_hint`).
  const issued = host.oidc.snapshotIssuanceLedger().records.filter(r => r.sub === 'alice@lab.test')
  assert.deepEqual(
    issued.map(r => [r.kind, r.consent]),
    [
      ['code', 'legacy_hint'],
      ['access_token', 'legacy_hint'],
      ['id_token', 'legacy_hint'],
    ],
  )
  assert.equal(readFileSync('/etc/hosts', 'utf8'), etcHostsBefore)
})
