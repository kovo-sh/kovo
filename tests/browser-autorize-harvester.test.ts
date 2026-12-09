/**
 * Browser harvester loopback tests: `safe_interactive` WireTap policy (framework RPC POSTs admitted, DELETE and
 * session-destructive operations hard-aborted), structural frame / JS-chunk capture, run-scoped baseline persona
 * jars, persona header hydration, sanitized harvest seeds, and the stratified multi-persona harvest.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  classifyBrowserHttpRequest,
  harvestDestructiveReason,
  isReadOnlyProtocolPost,
  isSessionDestructiveText,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { interceptBrowserRequest } from '../src/server/boundary/browser/wire-tap.ts'
import type {
  WireTapCapturedFrame,
  WireTapContext,
  WireTapDeps,
  WireTapJsChunk,
  WireTapRoute,
  WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { BrowserLaunchUnavailableError } from '../src/server/boundary/browser/scoped-browser-launch-guards.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { BrowserWirePlaceholderVault } from '../src/server/boundary/browser/scoped-browser-wire-vault.ts'
import { hydrateContextSession } from '../src/server/boundary/browser/scoped-browser-context-capture.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
  PlaywrightContext,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { RequestBroker, resolveJarKey } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerExchangeResult,
  Grant,
  PublicAddress,
  RawHttpResponse,
  RequestBroker as RequestBrokerType,
} from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  AUTORIZE_HARVEST_COUNTERS,
  runAutorizeHarvest,
  sameOriginHarvestPath,
} from '../src/server/discovery/explorer/autorize-harvester.ts'

const APP = 'https://app.harvest.example'
const deps: WireTapDeps = {
  classify: classifyBrowserHttpRequest,
  resolvePersona: resolvePersonaForBrowserRequest,
}
const ACTION_ID = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'

function classify(
  method: string,
  path: string,
  opts: { tier?: number; body?: string; harvest?: boolean; headers?: Record<string, string> } = {},
) {
  return classifyBrowserHttpRequest({
    method,
    url: `${APP}${path}`,
    body: opts.body ?? null,
    tier: opts.tier ?? 2,
    canRead: origin => origin === APP,
    allowLocalLab: false,
    scopePolicy: undefined,
    ...(opts.headers ? { headers: opts.headers } : {}),
    ...(opts.harvest ? { harvestMode: 'safe_interactive' as const } : {}),
  })
}

describe('safe_interactive browser request policy', () => {
  test('admits server-action Flight array POSTs, tRPC POSTs and benign PUT/PATCH at Tier 2', () => {
    const flight = classify('POST', '/settings', {
      harvest: true,
      body: JSON.stringify(['draft', { n: 1 }]),
      headers: { 'next-action': ACTION_ID },
    })
    assert.equal(flight.allowed, true)
    assert.equal(
      classify('POST', '/api/trpc/project.create?batch=1', {
        harvest: true,
        body: '{"0":{"json":{"name":"x"}}}',
      }).allowed,
      true,
    )
    assert.equal(
      classify('PUT', '/api/drafts/1', { harvest: true, body: '{"title":"x"}' }).allowed,
      true,
    )
    assert.equal(
      classify('PATCH', '/api/drafts/1', { harvest: true, body: '{"title":"x"}' }).allowed,
      true,
    )
  })

  test('hard-aborts DELETE and session-destructive routes / operations even at Tier 3', () => {
    assert.equal(
      classify('DELETE', '/api/drafts/1', { harvest: true, tier: 3 }).reason,
      'harvest_delete_blocked',
    )
    assert.equal(
      classify('POST', '/api/logout', { harvest: true }).reason,
      'harvest_session_destructive',
    )
    assert.equal(
      classify('GET', '/auth/sign-out', { harvest: true }).reason,
      'harvest_session_destructive',
    )
    assert.equal(
      classify('POST', '/api/account/delete-account', { harvest: true }).reason,
      'harvest_session_destructive',
    )
    const gql = JSON.stringify({ query: 'mutation { deleteAccount(id: 1) { ok } }' })
    assert.equal(
      classify('POST', '/graphql', { harvest: true, body: gql }).reason,
      'harvest_session_destructive',
    )
    const rpc = JSON.stringify({ jsonrpc: '2.0', method: 'user.changePassword', params: {} })
    assert.equal(
      classify('POST', '/rpc', { harvest: true, body: rpc }).reason,
      'harvest_session_destructive',
    )
  })

  test('read_only mode and Tier 1 keep the legacy decisions', () => {
    assert.equal(classify('PUT', '/api/drafts/1', { body: '{}' }).reason, 'tier_too_low')
    assert.equal(
      classify('PUT', '/api/drafts/1', { harvest: true, tier: 1, body: '{}' }).reason,
      'tier_too_low',
    )
    assert.equal(
      classify('POST', '/api/logout', { tier: 2 }).allowed,
      true,
      'destructive guard is harvest-only (legacy unchanged)',
    )
    assert.equal(classify('DELETE', '/api/x', { tier: 3 }).allowed, true)
  })

  test('JSON-RPC batch arrays classify read-only (Operation IR) only when every envelope is read-only', () => {
    const url = new URL('https://app.example/rpc')
    const rpc = (methods: string[]) =>
      JSON.stringify(methods.map((method, id) => ({ jsonrpc: '2.0', id, method, params: {} })))
    assert.equal(isReadOnlyProtocolPost({ url, body: rpc(['user.get', 'project.list']) }), true)
    assert.equal(isReadOnlyProtocolPost({ url, body: rpc(['user.get', 'project.create']) }), false)
    assert.equal(isReadOnlyProtocolPost({ url, body: JSON.stringify(['arg-one', 2]) }), false)
  })

  test('session-destructive predicate covers each family and spares benign text', () => {
    for (const text of [
      'Log out',
      'signout',
      'delete_account',
      'deactivate-org',
      'reset-mfa',
      'revoke all',
      'cancel subscription',
      'transfer ownership',
    ])
      assert.equal(isSessionDestructiveText(text), true, text)
    for (const text of ['Create project', 'Settings', '/api/drafts', 'Invite teammate'])
      assert.equal(isSessionDestructiveText(text), false, text)
    assert.equal(
      harvestDestructiveReason({ method: 'GET', url: new URL(`${APP}/a/%6cogout`) }),
      'harvest_session_destructive',
    )
  })
})

// ---------------------------------------------------------------------------------------------

function fakeRoute(init: {
  url: string
  method?: string
  headers?: Record<string, string>
  body?: string | null
  resourceType?: string
}) {
  const out: { fulfilled: boolean; aborted: string | null } = { fulfilled: false, aborted: null }
  const route: WireTapRoute = {
    request: () => ({
      url: () => init.url,
      method: () => init.method ?? 'GET',
      headers: () => init.headers ?? {},
      postData: () => init.body ?? null,
      resourceType: () => init.resourceType ?? 'fetch',
    }),
    abort: async code => {
      out.aborted = code ?? 'aborted'
    },
    fulfill: async () => {
      out.fulfilled = true
    },
  }
  return { route, out }
}

function makeTapSite(opts: { harvest?: boolean; responseMedia?: string; responseBody?: string }) {
  const calls: Array<{
    method: string
    pathAndQuery: string
    headers: Record<string, string>
    body?: string
  }> = []
  const frames: WireTapCapturedFrame[] = []
  const chunks: WireTapJsChunk[] = []
  const broker = {
    executeHttp: async (req: {
      method: string
      pathAndQuery: string
      headers: Record<string, string>
      body?: string
    }) => {
      calls.push({
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        headers: req.headers,
        ...(req.body ? { body: req.body } : {}),
      })
      const mediaType = opts.responseMedia ?? 'text/x-component'
      return {
        status: 200,
        respHeaders: { 'content-type': mediaType },
        mediaType,
        body: opts.responseBody ?? '0:["$@1",["kovo",null]]',
      } as unknown as BrokerExchangeResult
    },
    sessionCookiesForBrowser: () => [],
  } as unknown as RequestBrokerType
  const grant = {
    canRead: (origin: string) => origin === APP,
    audit: () => undefined,
    scopePolicy: undefined,
  } as unknown as Grant
  const site: WireTapSite = {
    broker,
    grant,
    tier: 2,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona: 'owner',
    brokerScope: {},
    secrets: [],
    timeoutMs: 5_000,
    signal: AbortSignal.timeout(5_000),
    xhrBodyBudget: { chars: 0 },
    ...(opts.harvest ? { harvestMode: 'safe_interactive' as const } : {}),
    frameBudget: { chars: 0 },
    onCapturedFrame: frame => {
      frames.push(frame)
    },
    onJsChunk: chunk => {
      chunks.push(chunk)
    },
    onDenied: () => undefined,
    onRecord: () => undefined,
  }
  return { site, calls, frames, chunks }
}

const noopContext: WireTapContext = {
  addInitScript: async () => undefined,
  route: async () => undefined,
}

describe('WireTap safe_interactive capture', () => {
  test('forwards a server-action POST and hands the sink request body, non-credential headers and Flight response', async () => {
    const { site, calls, frames } = makeTapSite({ harvest: true })
    const body = JSON.stringify(['kovo_hrv_01', { teamId: 7 }])
    const { route, out } = fakeRoute({
      url: `${APP}/projects`,
      method: 'POST',
      body,
      headers: {
        'next-action': ACTION_ID,
        'x-team-id': 'team_7',
        rsc: '1',
        cookie: 'sid=secret-cookie',
        authorization: 'Bearer zzz',
        'x-api-key': 'kovo_ph_hdr_deadbeef',
      },
    })
    await interceptBrowserRequest(route, noopContext, deps, site)
    assert.equal(out.aborted, null)
    assert.equal(out.fulfilled, true)
    assert.equal(calls.length, 1)
    assert.equal(calls[0]!.body, body)
    assert.equal(
      calls[0]!.headers['x-api-key'],
      undefined,
      'host placeholders never reach the broker',
    )
    assert.equal(frames.length, 1)
    const frame = frames[0]!
    assert.equal(frame.requestBody, body)
    assert.equal(frame.requestHeaders['next-action'], ACTION_ID)
    assert.equal(frame.requestHeaders['x-team-id'], 'team_7')
    assert.equal(frame.requestHeaders.rsc, '1')
    assert.equal(frame.requestHeaders.cookie, undefined)
    assert.equal(frame.requestHeaders.authorization, undefined)
    assert.equal(frame.mediaType, 'text/x-component')
    assert.ok(frame.responseBody?.includes('kovo'))
    assert.equal(frame.frameworkRpc, true)
    assert.equal(frame.persona, 'owner')
  })

  test('forwards a tRPC POST', async () => {
    const { site, calls } = makeTapSite({
      harvest: true,
      responseMedia: 'application/json',
      responseBody: '[{"result":{}}]',
    })
    const { route, out } = fakeRoute({
      url: `${APP}/api/trpc/project.create`,
      method: 'POST',
      body: '{"json":{"name":"kovo_hrv_02"}}',
      headers: { 'x-trpc-source': 'react' },
    })
    await interceptBrowserRequest(route, noopContext, deps, site)
    assert.equal(out.aborted, null)
    assert.equal(calls.length, 1)
  })

  test('aborts DELETE and logout / account-delete routes without touching the broker', async () => {
    const { site, calls, frames } = makeTapSite({ harvest: true })
    for (const init of [
      { url: `${APP}/api/projects/1`, method: 'DELETE' },
      { url: `${APP}/api/logout`, method: 'POST', body: '{}' },
      { url: `${APP}/api/logout`, method: 'GET', resourceType: 'document' },
      { url: `${APP}/settings/delete-account`, method: 'POST', body: '{}' },
    ]) {
      const { route, out } = fakeRoute(init)
      await interceptBrowserRequest(route, noopContext, deps, site)
      assert.equal(out.aborted, 'blockedbyclient', `${init.method} ${init.url}`)
    }
    assert.equal(calls.length, 0)
    assert.equal(frames.length, 0)
  })

  test('forwards same-grant script chunks to the chunk sink', async () => {
    const { site, chunks, frames } = makeTapSite({
      harvest: true,
      responseMedia: 'application/javascript',
      responseBody: 'self.__chunk=1',
    })
    const { route } = fakeRoute({
      url: `${APP}/_next/static/chunks/app-page.js`,
      resourceType: 'script',
    })
    await interceptBrowserRequest(route, noopContext, deps, site)
    assert.equal(chunks.length, 1)
    assert.equal(chunks[0]!.body, 'self.__chunk=1')
    assert.equal(frames.length, 0)
  })
})

// ---------------------------------------------------------------------------------------------

const JAR_ORIGIN = 'https://app.jar.example'
const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

function cookiePersona(handle: string): ResolvedPersona {
  return {
    id: `id-${handle}`,
    handle,
    roleLabel: handle,
    originAllowlist: [JAR_ORIGIN],
    authKind: 'cookie',
    headerName: null,
    secret: `sid=${handle}-session-token-0001`,
    canaryMarkers: [],
  }
}

describe('run-scoped baseline persona SessionJar', () => {
  test('resolveJarKey promotes baseline persona jars and keeps verification / labeled / isolated jars siloed', () => {
    const a = resolveJarKey({ runId: 'run-1', assignmentId: 'threat_model', persona: 'owner' })
    const b = resolveJarKey({
      runId: 'run-1',
      assignmentId: 'investigation-repl-0',
      persona: 'owner',
    })
    assert.equal(a.runScoped, true)
    assert.equal(a.jarKey, b.jarKey)
    assert.notEqual(
      resolveJarKey({ runId: 'run-2', assignmentId: 'threat_model', persona: 'owner' }).jarKey,
      a.jarKey,
    )
    assert.equal(
      resolveJarKey({
        runId: 'run-1',
        assignmentId: 'x',
        persona: 'owner',
        sessionGroupRole: 'probe',
      }).runScoped,
      false,
    )
    assert.equal(
      resolveJarKey({ runId: 'run-1', assignmentId: 'x', persona: 'owner', session: 'ctrl_clean' })
        .runScoped,
      false,
    )
    assert.equal(
      resolveJarKey({
        runId: 'run-1',
        assignmentId: 'x',
        persona: 'owner',
        jarIsolation: 'isolated',
      }).runScoped,
      false,
    )
    assert.equal(resolveJarKey({ runId: 'run-1', assignmentId: 'x' }).runScoped, false)
  })

  test('cookies / CSRF rotated in threat_model stay live for investigation in the same run only', async () => {
    const seen: Array<{ path: string; cookie: string }> = []
    let rotation = 0
    const transport = async (
      url: URL,
      _addr: PublicAddress,
      _signal: AbortSignal,
      options?: { headers?: Record<string, string> },
    ): Promise<RawHttpResponse> => {
      const headers = Object.fromEntries(
        Object.entries(options?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
      )
      seen.push({ path: url.pathname, cookie: headers.cookie ?? '' })
      if (url.pathname === '/bootstrap') {
        rotation += 1
        return {
          status: 200,
          headers: {
            'content-type': 'text/html',
            'set-cookie': [`XSRF-TOKEN=xsrf_rot_${rotation}; Path=/`],
          },
          body: 'ok',
          bodyBytes: 2,
        }
      }
      return {
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: '{"ok":true}',
        bodyBytes: 11,
      }
    }
    const broker = new RequestBroker({ resolve: async () => [publicAddr], transport })
    const grant: Grant = {
      origin: JAR_ORIGIN,
      tier: 2,
      maxRpsPerOrigin: 50,
      personas: new Map([['owner', cookiePersona('owner')]]),
      canRead: o => o === JAR_ORIGIN,
      audit: () => {},
    }
    const signal = AbortSignal.timeout(30_000)
    const harvestReq = {
      origin: JAR_ORIGIN,
      method: 'GET' as const,
      pathAndQuery: '/bootstrap',
      persona: 'owner',
      runId: 'run-jar',
      assignmentId: 'threat_model',
      jarIsolation: 'run_scoped' as const,
    }
    await broker.executeHttp(harvestReq, grant, signal)

    const mirrored = broker.sessionCookiesForBrowser(
      { persona: 'owner', runId: 'run-jar', assignmentId: 'investigation' },
      JAR_ORIGIN,
    )
    assert.deepEqual(
      mirrored.map(c => `${c.name}=${c.value}`),
      ['XSRF-TOKEN=xsrf_rot_1'],
    )
    // A later plain persona read from another assignment of the same run (no session label, no csrfBind).
    await broker.executeHttp(
      {
        origin: JAR_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/me',
        persona: 'owner',
        runId: 'run-jar',
        assignmentId: 'investigation-repl-1',
      },
      grant,
      signal,
    )
    assert.ok(seen.at(-1)!.cookie.includes('XSRF-TOKEN=xsrf_rot_1'))
    assert.ok(broker.runScopedJarHits >= 1)

    assert.deepEqual(
      broker.sessionCookiesForBrowser(
        { persona: 'owner', runId: 'run-other', assignmentId: 'investigation' },
        JAR_ORIGIN,
      ),
      [],
    )
    assert.deepEqual(
      broker.sessionCookiesForBrowser(
        { persona: 'owner', runId: 'run-jar', assignmentId: 'verify', sessionGroupRole: 'probe' },
        JAR_ORIGIN,
      ),
      [],
    )
    await broker.executeHttp(
      {
        origin: JAR_ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/iso',
        persona: 'owner',
        runId: 'run-jar',
        assignmentId: 'clone',
        jarIsolation: 'isolated',
      } as never,
      grant,
      signal,
    )
    assert.equal(
      seen.at(-1)!.cookie.includes('XSRF-TOKEN'),
      false,
      'explicit isolated clone never sees the run jar',
    )
  })
})

describe('persona header hydration', () => {
  test('tenant headers hydrate plain, credential custom headers as origin-scoped placeholders', async () => {
    const vault = new BrowserWirePlaceholderVault()
    let extra: Record<string, string> = {}
    const context = {
      setExtraHTTPHeaders: async (h: Record<string, string>) => {
        extra = h
      },
    } as unknown as PlaywrightContext
    await hydrateContextSession(
      context,
      {
        headers: {
          Authorization: 'Bearer real-token-123',
          'X-Team-Id': 'team_7',
          'x-api-key': 'real-api-key-456',
          Cookie: 'nope=1',
        },
      },
      APP,
      vault,
      [APP],
    )
    assert.match(extra.Authorization ?? '', /^Bearer kovo_ph_auth_/)
    assert.equal(extra['x-team-id'], 'team_7')
    assert.match(extra['x-api-key'] ?? '', /^kovo_ph_hdr_/)
    assert.equal(extra.cookie, undefined)
    const onOrigin = vault.substituteWireHeaders(new URL(`${APP}/x`), {
      'x-api-key': extra['x-api-key']!,
    })
    assert.equal(onOrigin['x-api-key'], 'real-api-key-456')
    const offOrigin = vault.substituteWireHeaders(new URL('https://evil.example/x'), {
      'x-api-key': extra['x-api-key']!,
    })
    assert.equal(offOrigin['x-api-key'], undefined)
    const wrongName = vault.substituteWireHeaders(new URL(`${APP}/x`), {
      'x-other': extra['x-api-key']!,
    })
    assert.equal(wrongName['x-other'], undefined)
  })
})

// ---------------------------------------------------------------------------------------------

describe('harvest seeds and the stratified harvest', () => {
  test('fallback seed paths are sanitized and de-duplicated behind the root', async () => {
    const visited: string[] = []
    await runAutorizeHarvest(
      {
        origin: APP,
        runId: 'run-seeds',
        grant: {
          origin: APP,
          tier: 1,
          maxRpsPerOrigin: 10,
          canRead: (o: string) => o === APP,
          audit: () => {},
        } as Grant,
        signal: AbortSignal.timeout(5_000),
        seedPaths: [
          '/dashboard',
          '/dashboard',
          'https://evil.example/x',
          '/static/app.js',
          '/settings/team',
        ],
        personas: [{ persona: 'owner', stratum: 'primary' }],
      },
      {
        visitPages: async reqs =>
          reqs.map(req => {
            visited.push(req.pathAndQuery)
            return {
              links: [],
              forms: [],
              exchanges: [],
              status: 200,
            } as unknown as BrowserVisitResult
          }),
      },
    )
    assert.deepEqual(visited, ['/', '/dashboard', '/settings/team'])
    assert.equal(sameOriginHarvestPath('https://evil.example/x', APP), null)
  })

  test('runAutorizeHarvest crawls the primary persona and bootstraps the peer read-only', async () => {
    const requests: BrowserVisitRequest[] = []
    const counters: Record<string, number> = {}
    const framesByPersona: Record<string, number> = {}
    const visitPages = async (
      reqs: readonly BrowserVisitRequest[],
    ): Promise<BrowserVisitResult[]> => {
      return reqs.map(req => {
        requests.push(req)
        req.onCapturedFrame?.({
          method: 'POST',
          url: `${APP}${req.pathAndQuery}`,
          origin: APP,
          resourceType: 'fetch',
          persona: req.persona ?? null,
          requestHeaders: {},
          requestBody: '[]',
          requestBodyTruncated: false,
          status: 200,
          mediaType: 'text/x-component',
          responseHeaders: {},
          responseBody: '0:[]',
          responseBodyTruncated: false,
          frameworkRpc: true,
          capturedAt: new Date(0).toISOString(),
        })
        const links =
          req.pathAndQuery === '/'
            ? [`${APP}/projects`, `${APP}/logo.png`, 'https://cdn.example/x']
            : []
        return {
          origin: APP,
          finalUrl: `${APP}${req.pathAndQuery}`,
          title: '',
          status: 200,
          domSnippet: '',
          links,
          forms: [],
          xhrRequests: [],
          blockedOrigins: [],
          consoleMessages: [],
          postMessageListeners: {
            count: 0,
            hasOnMessage: false,
            handlers: [],
            observedEvents: 0,
            canaryHandledWithoutOriginCheck: false,
          },
          cookieNames: [],
          localStorageKeys: [],
          sessionStorageKeys: [],
          canaryCheck: { token: null, triggered: false, detail: null },
          domSinkTraces: [],
          exchangeIds: [],
          exchanges: [],
          durationMs: 1,
        } satisfies BrowserVisitResult
      })
    }
    const grant = {
      origin: APP,
      tier: 2,
      maxRpsPerOrigin: 10,
      canRead: (o: string) => o === APP,
      audit: () => {},
    } as Grant
    const result = await runAutorizeHarvest(
      {
        origin: APP,
        runId: 'run-h',
        assignmentId: 'threat_model',
        grant,
        signal: AbortSignal.timeout(5_000),
        seedPaths: ['/settings'],
        personas: [
          { persona: 'peer', stratum: 'peer_tenant' },
          { persona: 'owner', stratum: 'primary' },
        ],
      },
      {
        visitPages,
        onCounter: (name, delta) => {
          counters[name] = (counters[name] ?? 0) + delta
        },
        onCapturedFrame: (_f, ctx) => {
          framesByPersona[ctx.persona ?? ''] = (framesByPersona[ctx.persona ?? ''] ?? 0) + 1
        },
      },
    )
    const owner = result.personas.find(p => p.persona === 'owner')!
    const peer = result.personas.find(p => p.persona === 'peer')!
    assert.equal(result.personas[0]!.persona, 'owner', 'primary persona runs first')
    assert.equal(owner.harvestMode, 'safe_interactive')
    assert.deepEqual([...owner.visitedPaths].sort(), ['/', '/projects', '/settings'])
    assert.equal(peer.harvestMode, 'read_only')
    assert.deepEqual(
      [...peer.visitedPaths].sort(),
      ['/', '/projects', '/settings'],
      'peer pairs the owner-reached states',
    )
    for (const req of requests.filter(r => r.persona === 'peer')) {
      assert.equal(req.readOnlyMode, true)
    }
    assert.equal(result.counters[AUTORIZE_HARVEST_COUNTERS.personasCrawled], 2)
    assert.equal(result.counters[AUTORIZE_HARVEST_COUNTERS.ownerStatesVisited], 3)
    assert.equal(result.counters[AUTORIZE_HARVEST_COUNTERS.wireFramesCaptured], 6)
    assert.equal(counters[AUTORIZE_HARVEST_COUNTERS.wireFramesCaptured], 6)
    assert.deepEqual(framesByPersona, { owner: 3, peer: 3 })
  })

  test('Tier 1 grants degrade the primary pass to read_only', async () => {
    const seenModes: Array<string | undefined> = []
    const grant = {
      origin: APP,
      tier: 1,
      maxRpsPerOrigin: 10,
      canRead: (o: string) => o === APP,
      audit: () => {},
    } as Grant
    await runAutorizeHarvest(
      {
        origin: APP,
        runId: 'run-t1',
        grant,
        signal: AbortSignal.timeout(5_000),
        personas: [{ persona: 'owner', stratum: 'primary' }],
        pageBudget: { primary: 1 },
      },
      {
        visitPages: async reqs => {
          seenModes.push(...reqs.map(r => r.harvestMode))
          return []
        },
      },
    )
    assert.deepEqual(seenModes, ['read_only'])
  })

  test('a missing-executable browser launch error stops on the first visit and surfaces the reason', async () => {
    let calls = 0
    const grant = {
      origin: APP,
      tier: 2,
      maxRpsPerOrigin: 10,
      canRead: (o: string) => o === APP,
      audit: () => {},
    } as Grant
    const result = await runAutorizeHarvest(
      {
        origin: APP,
        runId: 'run-launch',
        grant,
        signal: AbortSignal.timeout(5_000),
        seedPaths: ['/dashboard', '/settings', '/projects', '/team'],
        personas: [
          { persona: 'owner', stratum: 'primary' },
          { persona: 'admin', stratum: 'primary' },
          { persona: 'peer', stratum: 'peer_tenant' },
          { persona: 'anon', stratum: 'anonymous' },
        ],
      },
      {
        visitPages: async () => {
          calls += 1
          throw new BrowserLaunchUnavailableError(
            "browserType.launch: Executable doesn't exist at /ms-playwright/chromium_headless_shell-1200/chrome-headless-shell\n" +
              '╔════ Looks like Playwright was just installed ════╗',
          )
        },
      },
    )
    assert.equal(calls, 1, 'no retry across seeds or personas after a fatal launch error')
    assert.equal(result.counters[AUTORIZE_HARVEST_COUNTERS.visitFailures], 1)
    assert.equal(result.stoppedReason, 'browser_unavailable')
    assert.equal(result.personas.length, 1)
    assert.ok(result.lastFailureReason, 'lastFailureReason populated')
    assert.match(result.lastFailureReason, /Executable doesn't exist/)
    assert.ok(result.lastFailureReason.length <= 200)
    assert.doesNotMatch(
      result.lastFailureReason,
      /Playwright was just installed/,
      'first line only',
    )
  })

  test('fatal-launch detection is typed: an ENOENT errno fails fast, untyped launch-looking text does not', async () => {
    const grant = {
      origin: APP,
      tier: 2,
      maxRpsPerOrigin: 10,
      canRead: (o: string) => o === APP,
      audit: () => {},
    } as Grant
    const harvest = async (makeErr: () => Error) => {
      let calls = 0
      const result = await runAutorizeHarvest(
        {
          origin: APP,
          runId: 'run-typed-launch',
          grant,
          signal: AbortSignal.timeout(5_000),
          seedPaths: ['/dashboard', '/settings'],
          personas: [{ persona: 'owner', stratum: 'primary' }],
        },
        {
          visitPages: async () => {
            calls += 1
            throw makeErr()
          },
        },
      )
      return { calls, result }
    }
    const enoent = await harvest(() =>
      Object.assign(new Error('spawn chrome failed'), { code: 'ENOENT' }),
    )
    assert.equal(enoent.calls, 1)
    assert.equal(enoent.result.stoppedReason, 'browser_unavailable')
    const untyped = await harvest(() => new Error("Executable doesn't exist: Failed to launch"))
    assert.equal(untyped.calls, 3, 'message text alone never classifies a launch failure')
    assert.equal(untyped.result.stoppedReason, 'exhausted')
  })

  test('the browser pool wraps launch failures in BrowserLaunchUnavailableError, preserving message, code, and cause', async () => {
    const original = Object.assign(new Error('spawn headless_shell ENOENT'), { code: 'ENOENT' })
    const pool = new ScopedBrowser({} as RequestBrokerType, {
      launchBrowser: async () => {
        throw original
      },
    })
    const err = await (pool as unknown as { ensurePoolBrowser(): Promise<unknown> })
      .ensurePoolBrowser()
      .then(
        () => assert.fail('launch should reject'),
        (e: unknown) => e,
      )
    assert.ok(err instanceof BrowserLaunchUnavailableError)
    assert.equal(err.message, original.message)
    assert.equal(err.code, 'ENOENT')
    assert.equal(err.cause, original)
    assert.equal(BrowserLaunchUnavailableError.wrap(err), err, 'wrap is idempotent')
  })

  test('transient visit errors keep crawling but still record a redacted failure reason', async () => {
    let calls = 0
    const grant = {
      origin: APP,
      tier: 2,
      maxRpsPerOrigin: 10,
      canRead: (o: string) => o === APP,
      audit: () => {},
    } as Grant
    const result = await runAutorizeHarvest(
      {
        origin: APP,
        runId: 'run-transient',
        grant,
        signal: AbortSignal.timeout(5_000),
        seedPaths: ['/dashboard', '/settings'],
        personas: [{ persona: 'owner', stratum: 'primary' }],
      },
      {
        visitPages: async () => {
          calls += 1
          throw new Error(
            'page.goto: net::ERR_CONNECTION_RESET Bearer abc.def.ghi ?sid=s3cr3tvalue',
          )
        },
      },
    )
    assert.equal(calls, 3, 'every seed is still attempted')
    assert.equal(result.stoppedReason, 'exhausted')
    assert.match(result.lastFailureReason ?? '', /ERR_CONNECTION_RESET/)
    assert.doesNotMatch(result.lastFailureReason ?? '', /abc\.def\.ghi|s3cr3tvalue/)
  })
})
