/**
 * c57 M2 split-horizon resolver: one `LabExtResolverMap` drives Chromium's reach of `mock-idp:8080` (loopback-proxy
 * virtual upstreams, `virtualUpstreams()`, wired into the Mode 2 cross-site proxy; no `--host-resolver-rules`), the host
 * Node transport (`PersonaAuthManager` egress), and sandbox `--add-host` entries, so the OIDC `iss` the container
 * back-channel sees over the AF_UNIX relay is byte-identical to what host clients see over `mock-idp:8080`.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { AuthAdapter, AuthAdapterRegistry } from '../src/server/boundary/auth/spi.ts'
import { createCustodyVault } from '../src/server/boundary/custody/spi.ts'
import type { CustodyVault } from '../src/server/boundary/custody/spi.ts'
import type { BoundaryStore } from '../src/server/core/ports/boundary-storage.ts'
import { bindLiveSeamCrossSiteOrigin } from '../src/server/engine/live-seam-browser.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { runLabExtResolverMap } from '../src/server/orchestration/run-session.ts'
import { idpIssuanceLedgerPlane } from '../src/server/runtime/lab/ext-oidc-issuance-ledger.ts'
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
        pageGets: [],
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

describe('LabRunner -> LiveRunSession -> bindLiveSeamCrossSiteOrigin resolver wiring', () => {
  const serverHandles = (): number =>
    process.getActiveResourcesInfo().filter(kind => kind === 'TCPServerWrap' || kind === 'PipeWrap')
      .length

  async function startRunHost(): Promise<{
    runDir: string
    runHost: LabExternalServicesHost
    runEndpoints: LabExternalEndpoints
  }> {
    const runDir = mkdtempSync(join(tmpdir(), 'kovo-split-run-'))
    const runHost = await LabExternalServicesHost.create(
      { issuer: ISSUER, tokenLifetimeSec: 300, captureBudgetBytes: 256 * 1024 },
      {
        statePath: join(runDir, 'ext.json'),
        socketDir: runDir,
        loopback: 'enabled',
        nowMs: Date.now,
      },
    )
    return { runDir, runHost, runEndpoints: await runHost.start() }
  }

  const refused = (port: number): Promise<string> =>
    new Promise(resolve => {
      const socket = connect({ host: '127.0.0.1', port })
      socket.once('connect', () => {
        socket.destroy()
        resolve('connected')
      })
      socket.once('error', (err: NodeJS.ErrnoException) => resolve(err.code ?? 'error'))
    })

  test('a bound run map reaches the cross-site opener; stop closes the ext host with no leaked listener', async () => {
    const handlesBefore = serverHandles()
    const { runDir, runHost, runEndpoints } = await startRunHost()
    const runner = new LabRunner({ docker: async () => '', stateDir: join(runDir, 'state') })
    try {
      let closes = 0
      const bound = await runner.bindExternalServices(
        'run-ext-a',
        {
          endpoints: runEndpoints,
          canonical: [
            { service: 'oidc', origin: ISSUER },
            { service: 'http', origin: EXT_ORIGIN },
          ],
          planeCaptures: {
            smtp: runHost.smtp,
            http: runHost.http,
            sensors: runHost.sensors,
            oidc: idpIssuanceLedgerPlane(runHost.oidc),
          },
          attachSensors: targets =>
            runHost.attachEbpfSensors({
              ...targets,
              socketPath: join(runDir, 'kovo-sensor-bpf.sock'),
              signal: AbortSignal.abort(),
            }),
          close: async () => {
            closes += 1
            await runHost.close()
          },
        },
        { kind: 'lab' },
        new AbortController().signal,
      )
      // No lab booted under the run: the eBPF sensor reports an unmapped cgroup, never a fabricated watch.
      const ebpf = runHost.ebpfSensorStatus()
      assert.equal(ebpf.kind === 'unavailable' ? ebpf.reason : ebpf.kind, 'cgroup_unmapped')
      const idpPort = runEndpoints.oidc.loopback?.port ?? 0
      const extPort = runEndpoints.http.loopback?.port ?? 0
      const expected = [
        ['http://mock-idp:8080', { host: '127.0.0.1', port: idpPort, allowConnect: false }],
        ['http://kovo-ext:8081', { host: '127.0.0.1', port: extPort, allowConnect: false }],
      ]
      // LabRunner -> LiveRunSession: the exact projection `openRunSession` stamps as `session.labExtResolverMap`.
      const sessionMap = runLabExtResolverMap(runner, 'run-ext-a')
      assert.equal(sessionMap, bound)
      assert.deepEqual([...sessionMap.virtualUpstreams()], expected)
      assert.deepEqual([...runLabExtResolverMap(runner, 'run-other').virtualUpstreams()], [])
      assert.deepEqual([...runLabExtResolverMap(undefined, 'run-ext-a').virtualUpstreams()], [])

      // LiveRunSession -> bindLiveSeamCrossSiteOrigin: the opener forwards the map as the virtual origin's upstreams.
      const seen: unknown[] = []
      const browser = {
        openCrossSiteOrigin: async (req: { upstreams: unknown }) => {
          seen.push(req.upstreams)
          return { kind: 'unavailable' }
        },
      } as unknown as ScopedBrowser
      const grant = { canRead: () => true } as unknown as Grant
      const opener = bindLiveSeamCrossSiteOrigin(
        browser,
        grant,
        ['http://app.lab.test'],
        sessionMap.virtualUpstreams(),
      )
      assert.ok(opener)
      await opener({ targetOrigin: 'http://app.lab.test' } as Parameters<typeof opener>[0])
      assert.deepEqual([...(seen[0] as Map<string, unknown>)], expected)
      assert.equal(
        serverHandles(),
        handlesBefore + 6,
        'oidc + smtp + http: one AF_UNIX + one loopback listener each',
      )

      await runner.stopLabTarget('run-ext-a')
      assert.equal(closes, 1)
      assert.deepEqual([...runner.extResolverFor('run-ext-a').virtualUpstreams()], [])
      for (const endpoint of [runEndpoints.oidc, runEndpoints.smtp, runEndpoints.http])
        assert.equal(existsSync(endpoint.socketPath), false, `${endpoint.socketPath} removed`)
      assert.equal(await refused(idpPort), 'ECONNREFUSED')
      assert.equal(await refused(extPort), 'ECONNREFUSED')
      assert.equal(serverHandles(), handlesBefore, 'no leaked server handles')
      await runner.stopAll()
      assert.equal(closes, 1, 'a released run is never closed twice')
    } finally {
      await runner.stopAll() // releases the run's host if an assertion fired before the stop
      rmSync(runDir, { recursive: true, force: true })
    }
  })

  test('a refused canonical origin closes the handed-in host and binds nothing', async () => {
    const handlesBefore = serverHandles()
    const { runDir, runHost, runEndpoints } = await startRunHost()
    const runner = new LabRunner({ docker: async () => '', stateDir: join(runDir, 'state') })
    try {
      await assert.rejects(
        runner.bindExternalServices(
          'run-ext-b',
          {
            endpoints: runEndpoints,
            canonical: [{ service: 'oidc', origin: 'http://idp.example.com:8080' }],
            planeCaptures: {
              smtp: runHost.smtp,
              http: runHost.http,
              sensors: runHost.sensors,
              oidc: idpIssuanceLedgerPlane(runHost.oidc),
            },
            attachSensors: () =>
              Promise.reject(new Error('a refused binding never attaches sensors')),
            close: () => runHost.close(),
          },
          { kind: 'lab' },
          new AbortController().signal,
        ),
        /not an allowlisted lab external alias/,
      )
      assert.deepEqual([...runner.extResolverFor('run-ext-b').virtualUpstreams()], [])
      assert.equal(existsSync(runEndpoints.oidc.socketPath), false)
      assert.equal(serverHandles(), handlesBefore, 'no leaked server handles')
    } finally {
      rmSync(runDir, { recursive: true, force: true })
    }
  })
})
