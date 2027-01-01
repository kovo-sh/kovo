/**
 * Security remediation regression suite for Adversarial Audit #730:
 *   - C3: `provider.ts` SSRF & DNS rebinding protection via `EgressGateway.egressFetchStream`,
 *         `domain.ts` `providerUrl` non-public IP/metadata refusal, and `KOVO_OFFLINE=1` /
 *         `KOVO_ALLOW_LOCAL_MODEL=1` loopback gating.
 *   - C5: `createLoopbackProxy` per-instance & per-context `Proxy-Authorization` (`407`),
 *         `ScopedBrowser` per-visit proxy isolation (no cross-tenant unioning),
 *         and `persona-auth.ts` authenticated loopback proxy + SSRF-validated host pinning.
 *   - H7: `model-settings.ts` M-15 `.pin` hardening (HMAC-verified ledger survives `.pin` deletion +
 *         SQLite tampering, legacy endpoint/protocol change refusal, `lstatSync` symlink refusal).
 *   - H8: `EgressSanitizer` / `derived-custody.ts` / `redact.ts` 6–7 char sealed-capability scrubbing,
 *         expanded sensitive headers & encodings (hex, double-URL, `\uXXXX`, cookie value-only),
 *         and ReDoS + binary-search oracle hardening for `capability.seal` regexes.
 *   - H9: `createLoopbackProxy` `allowConnectPort` / `scopePolicy`, bodies streamed whole,
 *         origin-filtered cookie hydration, isolated `visitPage` `ScopePolicy` enforcement, and
 *         `installWebSocketGuard` `allowConnectPort` + `scopePolicy` enforcement.
 *   - H10-egress: `resolveAndValidateHost` intersects `allowedOrigins` AND `allowOrigin` (never OR).
 */
import { asAuthBrowserDriver, inFormField } from './helpers/auth-browser-driver-fake.ts'
import { admitAnyForward, noLabTarget } from './helpers/admit-any-forward.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import {
  chmodSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer as createHttpServer, request as nodeHttpRequest } from 'node:http'
import type { RequestListener } from 'node:http'
import { connect as netConnect, createServer as createTcpServer } from 'node:net'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { eq } from 'drizzle-orm'

import { providerSettings } from '../src/domain.ts'
import { custodyCookieOfRecord } from '../src/server/boundary/custody/session-snapshot-codec.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import {
  DerivedCapabilityVault,
  DerivedCustodyError,
  vaultScrubDescriptors,
} from '../src/server/boundary/custody/derived.ts'
import { CANONICAL_TARGET_DIAL } from '../src/server/core/ports/universe-dial.ts'
import { EgressDeniedError, createLoopbackProxy, resolveAndValidateHost } from '../src/server/boundary/egress/gateway.ts'
import { createEgressSanitizer } from '../src/server/boundary/egress/sanitizer.ts'
import {
  checkModelConnection,
  privateModelProfiles,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { buildChromiumLaunchArgs } from '../src/server/boundary/browser/launch.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { defaultExplicitProviderTimeouts, provider, testProvider } from '../src/server/runtime/llm/provider.ts'
import { buildSecretEncodingVariants } from '../src/server/redact.ts'
import { modelProfiles, modelProviders } from '../src/server/storage/schema.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'
import {
  ScopedBrowser,
  filterCookiesForOrigin,
  installScopedBrowserEgressGuards,
} from '../src/server/boundary/browser/scoped-browser.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { UNRECORDED_WS_TAP } from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'
import { WsConnectPermits } from '../src/server/boundary/browser/ws-connect-permits.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { settledWaitFor } from './helpers/settled-locator-wait.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { isErr, ok } from '../src/server/core/fx/result.ts'
import type { ConnectionFailure } from '../src/server/runtime/llm/provider-core-pool.ts'

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async function startLocalHttpServer(
  t: TestContext,
  handler: RequestListener,
): Promise<{ origin: string; port: number }> {
  const server = createHttpServer(handler)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => {
    server.closeAllConnections?.()
    server.close(() => r())
  }))
  const port = (server.address() as AddressInfo).port
  return { origin: `http://127.0.0.1:${port}`, port }
}

function sendProxyHttpRequest(
  proxyPort: number,
  targetUrl: string,
  headers: Record<string, string> = {},
  method = 'GET',
): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; body: string; destroyed?: boolean }> {
  return new Promise((resolvePromise, reject) => {
    const req = nodeHttpRequest({
      host: '127.0.0.1',
      port: proxyPort,
      path: targetUrl,
      method,
      headers,
    }, res => {
      const chunks: Buffer[] = []
      res.on('data', chunk => chunks.push(Buffer.from(chunk)))
      res.on('end', () => {
        resolvePromise({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        })
      })
      res.on('close', () => {
        if (!res.complete) {
          resolvePromise({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
            destroyed: true,
          })
        }
      })
    })
    req.once('error', err => {
      // Mid-stream socket destroy on oversize chunked response surfaces as ECONNRESET/socket hang up
      if ((err as NodeJS.ErrnoException).code === 'ECONNRESET') {
        resolvePromise({ status: 0, headers: {}, body: '', destroyed: true })
      } else {
        reject(err)
      }
    })
    req.end()
  })
}

function sendProxyConnect(
  proxyPort: number,
  authority: string,
  proxyAuthHeader?: string,
  payloadAfterConnect?: string,
): Promise<{ statusLine: string; headers: Record<string, string>; body: string }> {
  return new Promise((resolvePromise, reject) => {
    const socket = netConnect({ host: '127.0.0.1', port: proxyPort }, () => {
      const authLine = proxyAuthHeader ? `Proxy-Authorization: ${proxyAuthHeader}\r\n` : ''
      socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${authLine}\r\n`)
    })
    let raw = ''
    let headersParsed = false
    let statusLine = ''
    const headers: Record<string, string> = {}
    let body = ''
    let sentPayload = false

    socket.setTimeout(3_000, () => {
      socket.destroy()
      resolvePromise({ statusLine, headers, body })
    })
    socket.on('data', chunk => {
      const text = chunk.toString('utf8')
      if (!headersParsed) {
        raw += text
        const idx = raw.indexOf('\r\n\r\n')
        if (idx >= 0) {
          headersParsed = true
          const head = raw.slice(0, idx)
          const rest = raw.slice(idx + 4)
          const lines = head.split('\r\n')
          statusLine = lines[0] ?? ''
          for (const line of lines.slice(1)) {
            const colon = line.indexOf(':')
            if (colon > 0) {
              headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim()
            }
          }
          body += rest
          if (statusLine.includes('200') && payloadAfterConnect && !sentPayload) {
            sentPayload = true
            socket.write(payloadAfterConnect)
          } else if (!statusLine.includes('200')) {
            socket.end()
          }
        }
      } else {
        body += text
      }
    })
    socket.once('end', () => resolvePromise({ statusLine, headers, body }))
    socket.once('close', () => resolvePromise({ statusLine, headers, body }))
    socket.once('error', reject)
  })
}

function basicAuthHeader(username: string, password: string): string {
  return `Basic ${Buffer.from(`${username}:${password}`, 'utf8').toString('base64')}`
}

function sseResponseBody(text = 'ready'): string {
  const argsJson = JSON.stringify({ status: text })
  const events = [
    { type: 'response.created', response: { id: 'resp_audit', status: 'in_progress' } },
    { type: 'response.output_item.added', output_index: 0, item: { type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'kovo_connection', arguments: '' } },
    { type: 'response.function_call_arguments.delta', output_index: 0, delta: argsJson },
    { type: 'response.function_call_arguments.done', output_index: 0, arguments: argsJson },
    { type: 'response.output_item.done', output_index: 0, item: { type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'kovo_connection', arguments: argsJson, status: 'completed' } },
    {
      type: 'response.completed',
      response: {
        id: 'resp_audit',
        status: 'completed',
        output: [{ type: 'function_call', id: 'fc_1', call_id: 'call_1', name: 'kovo_connection', arguments: argsJson, status: 'completed' }],
        usage: { input_tokens: 10, output_tokens: 5 },
      },
    },
  ]
  return events.map(ev => `event: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`).join('')
}

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

/** Real `RequestBroker` over a stub outer-edge transport that answers every hop with a 200 HTML document. */
function makeHtmlBroker(): RequestBroker {
  const transport = async (): Promise<RawHttpResponse> => {
    const body = '<html><body>ok</body></html>'
    return { status: 200, headers: { 'content-type': 'text/html' }, body, bodyBytes: Buffer.byteLength(body) }
  }
  return new RequestBroker({ resolve: async () => [publicAddr], transport })
}

// ---------------------------------------------------------------------------
// 1. C3: provider.ts SSRF, DNS Rebinding, Loopback Gating & domain.ts Validation
// ---------------------------------------------------------------------------

describe('C3: provider.ts SSRF, DNS rebinding, and domain.ts endpoint hardening', () => {
  test('domain.ts providerUrl rejects RFC1918, ULA, IPv6 private/link-local, metadata, and https loopback', () => {
    const blockedUrls = [
      'https://10.0.0.1/v1',
      'https://172.16.0.5/v1',
      'https://192.168.1.10/v1',
      'https://169.254.169.254/latest/meta-data',
      'https://100.100.100.200/v1',
      'https://0.0.0.0/v1',
      'https://127.0.0.1:8443/v1',
      'https://localhost/v1',
      'https://[::1]/v1',
      'https://[fc00::1]/v1',
      'https://[fd00:ec2::254]/v1',
      'https://[fe80::1]/v1',
      'https://[::ffff:169.254.169.254]/v1',
      'https://metadata.google.internal/v1',
      'http://10.0.0.1:8080/v1',
      'http://169.254.169.254:80/v1',
      'http://127.0.0.1/v1',
    ]
    for (const endpoint of blockedUrls) {
      const res = providerSettings.safeParse({
        endpoint,
        model: 'test-model',
        protocol: 'responses',
        key: 'sk-test-valid-key-1234',
      })
      assert.equal(res.success, false, `providerSettings must reject SSRF endpoint: ${endpoint}`)
    }

    const okPublic = providerSettings.safeParse({
      endpoint: 'https://openrouter.ai/api/v1',
      model: 'deepseek/deepseek-v4.1-flash-1017',
      protocol: 'responses',
      key: 'sk-test-valid-key-1234',
    })
    assert.equal(okPublic.success, true)
  })

  test('provider.ts blocks 127.0.0.1 by default, allows only with KOVO_ALLOW_LOCAL_MODEL=1 or mock fetch, and blocks RFC1918/ULA/metadata/DNS-rebinding', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: undefined, KOVO_OFFLINE: undefined })
    let localModelEnv: Disposable | undefined
    t.after(() => {
      localModelEnv?.[Symbol.dispose]()
      env[Symbol.dispose]()
    })

    let hits = 0
    const mockServer = await startLocalHttpServer(t, (req, res) => {
      hits += 1
      req.resume()
      if (req.url === '/redirect/responses') {
        res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' })
        res.end()
        return
      }
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end(sseResponseBody('ready'))
    })

    const refusedBy = async (
      tested: ReturnType<typeof testProvider>,
      expected: (failure: ConnectionFailure) => boolean,
      message = 'the connection test refuses it',
    ): Promise<void> => {
      const result = await tested
      assert.ok(isErr(result), message)
      assert.ok(expected(result.error), `${message}: ${result.error.kind}`)
    }

    // 1) Without KOVO_ALLOW_LOCAL_MODEL=1 or KOVO_OFFLINE=1, loopback provider endpoint MUST be blocked!
    await refusedBy(
      testProvider({
        endpoint: `${mockServer.origin}/v1`,
        model: 'local-mock',
        protocol: 'responses',
        key: 'sk-local-test-1234',
      }),
      err => err.kind === 'egress_denied' && err.denial instanceof EgressDeniedError && /egress|loopback|plaintext http/i.test(err.denial.message),
    )
    assert.equal(hits, 0, 'local server must never be dialed when KOVO_ALLOW_LOCAL_MODEL is unset')

    // 2) Mock fetch seam still works without env opt-in (preserves unit test mocks)
    const mockFetchRes = await testProvider(
      {
        endpoint: 'https://mock-provider.example/v1',
        model: 'mock-model',
        protocol: 'responses',
        key: 'sk-mock-test-1234',
      },
      undefined,
      {
        fetch: async () => new Response(sseResponseBody('ready'), {
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
        }),
      },
    )
    assert.deepEqual(mockFetchRes, ok(undefined))

    // 3) With KOVO_ALLOW_LOCAL_MODEL=1, 127.0.0.1 loopback streams cleanly via EgressGateway.egressFetchStream
    localModelEnv = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
    const localOk = await testProvider({
      endpoint: `${mockServer.origin}/v1`,
      model: 'local-mock',
      protocol: 'responses',
      key: 'sk-local-test-1234',
    })
    assert.deepEqual(localOk, ok(undefined))
    assert.equal(hits, 1)

    // 4) Redirects to cloud metadata MUST be refused even with KOVO_ALLOW_LOCAL_MODEL=1
    await refusedBy(
      testProvider({
        endpoint: `${mockServer.origin}/redirect`,
        model: 'local-mock',
        protocol: 'responses',
        key: 'sk-local-test-1234',
      }),
      err => err.kind === 'egress_denied' && err.denial.code === 'redirect_blocked',
    )

    // 4b) A provider error that merely mentions a redirect is a provider failure, never an egress denial
    await refusedBy(
      testProvider(
        { endpoint: 'https://mock-provider.example/v1', model: 'mock-model', protocol: 'responses', key: 'sk-mock-test-1234' },
        undefined,
        {
          fetch: async () => new Response(JSON.stringify({ error: { message: 'invalid redirect setting' } }), {
            status: 400,
            headers: { 'content-type': 'application/json' },
          }),
        },
      ),
      err => err.kind === 'no_reply',
    )

    // 5) RFC1918, IPv6 ULA, and cloud metadata DNS answers MUST STILL be blocked EVEN with KOVO_ALLOW_LOCAL_MODEL=1
    for (const badIp of ['10.0.0.5', '172.16.0.9', '192.168.1.50', 'fc00::1', 'fe80::1', '169.254.169.254', 'fd00:ec2::254']) {
      await refusedBy(
        testProvider(
          {
            endpoint: 'https://rebind-llm.example/v1',
            model: 'evil-model',
            protocol: 'responses',
            key: 'sk-rebind-test-1234',
          },
          undefined,
          { resolveHost: async () => [badIp] },
        ),
        err => err.kind === 'egress_denied' && err.denial instanceof EgressDeniedError && /SSRF|never permitted|metadata|non-public|private/i.test(err.denial.message),
        `provider must block DNS resolution to ${badIp}`,
      )
    }

    // 6) Single-resolution DNS pinning: provider resolves once (second rebind to 169.254.169.254 is never consulted)
    let resolveCount = 0
    const { models, model } = provider(
      {
        endpoint: `http://localhost:${mockServer.port}/v1`,
        model: 'pin-model',
        protocol: 'responses',
        key: 'sk-pin-test-1234',
      },
      'connection',
      { timeouts: defaultExplicitProviderTimeouts },
      {
        resolveHost: async () => {
          resolveCount += 1
          return resolveCount === 1 ? ['127.0.0.1'] : ['169.254.169.254']
        },
      },
    )
    const stream = models.stream(model, {
      systemPrompt: 'test',
      messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }],
      tools: [],
    })
    for await (const _ev of stream) { /* consume */ }
    await stream.result()
    assert.equal(resolveCount, 1, 'provider DNS must be resolved exactly once (immune to rebinding)')
  })
})

// ---------------------------------------------------------------------------
// 2. C5 & H9 & H10-egress: Loopback Proxy Auth, Isolation, Limits, HTTP/2 Decompression, AND Scope
// ---------------------------------------------------------------------------

describe('C5, H9, H10-egress: EgressGateway proxy auth, limits, HTTP/2 decompression & origin intersection', () => {
  test('H10-egress: resolveAndValidateHost intersects allowedOrigins AND allowOrigin (never OR)', async () => {
    // Origin is NOT in allowedOrigins, even though allowOrigin returns true -> MUST deny
    await assert.rejects(
      resolveAndValidateHost('https://evil.example/api', {
        allowedOrigins: ['https://good.example'],
        allowOrigin: () => true,
        resolveHost: async () => ['93.184.216.34'],
      }),
      (err: unknown) => err instanceof EgressDeniedError && err.code === 'scope_denied',
    )

    // Origin IS in allowedOrigins, but allowOrigin returns false -> MUST deny
    await assert.rejects(
      resolveAndValidateHost('https://good.example/api', {
        allowedOrigins: ['https://good.example'],
        allowOrigin: () => ({ allowed: false, reason: 'denied by dynamic predicate' }),
        resolveHost: async () => ['93.184.216.34'],
      }),
      (err: unknown) => err instanceof EgressDeniedError && err.code === 'scope_denied',
    )

    // Both allow -> succeeds
    const ok = await resolveAndValidateHost('https://good.example/api', {
      allowedOrigins: ['https://good.example'],
      allowOrigin: origin => origin === 'https://good.example',
      resolveHost: async () => ['93.184.216.34'],
    })
    assert.equal(ok.url.origin, 'https://good.example')
  })

  test('C5 & H9: createLoopbackProxy requires Proxy-Authorization (407), enforces allowConnectPort and scopePolicy, and streams bodies whole', async t => {
    const target = await startLocalHttpServer(t, (req, res) => {
      if (req.url === '/oversize-cl') {
        const body = 'X'.repeat(4096)
        res.writeHead(200, { 'content-type': 'text/plain', 'content-length': String(body.length) })
        res.end(body)
        return
      }
      if (req.url === '/oversize-chunked') {
        res.writeHead(200, { 'content-type': 'text/plain', 'transfer-encoding': 'chunked' })
        res.write('A'.repeat(1024))
        res.write('B'.repeat(2048))
        res.end()
        return
      }
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end('ok-small')
    })

    const tcpEcho = createTcpServer(sock => {
      sock.once('data', d => sock.end(`ECHO:${d.toString('utf8')}`))
    })
    tcpEcho.listen(0, '127.0.0.1')
    await once(tcpEcho, 'listening')
    t.after(() => new Promise<void>(r => tcpEcho.close(() => r())))
    const tcpPort = (tcpEcho.address() as AddressInfo).port

    const scopePolicy: ScopePolicy = {
      mode: 'staging_isolated',
      targetOrigins: [`http://app.local:${target.port}`, `https://app.local:${tcpPort}`],
      routeDenylist: ['/admin'],
    }

    const proxy = await createLoopbackProxy({
      targetDial: CANONICAL_TARGET_DIAL,
      admitForward: admitAnyForward,
      labTargetOrigin: noLabTarget,
      allowLocalLab: true,
      scopePolicy,
      allowConnectPort: port => port === tcpPort,
      resolveHost: async () => ['127.0.0.1'],
    })
    t.after(() => proxy.close())

    // 1) Missing or invalid Proxy-Authorization -> 407 Proxy Authentication Required
    const noAuthHttp = await sendProxyHttpRequest(proxy.port, `http://app.local:${target.port}/ok`)
    assert.equal(noAuthHttp.status, 407)
    assert.equal(noAuthHttp.headers['x-kovo-egress-denied'], 'proxy_auth_required')

    const badAuthHttp = await sendProxyHttpRequest(proxy.port, `http://app.local:${target.port}/ok`, {
      'proxy-authorization': basicAuthHeader('wrong-user', 'wrong-pass'),
    })
    assert.equal(badAuthHttp.status, 407)

    const noAuthConnect = await sendProxyConnect(proxy.port, `app.local:${tcpPort}`)
    assert.match(noAuthConnect.statusLine, /^HTTP\/1\.1 407 /)
    assert.equal(noAuthConnect.headers['x-kovo-egress-denied'], 'proxy_auth_required')

    const authHeaders = { 'proxy-authorization': proxy.authorizationHeader }

    // 2) ScopePolicy staging_denylist (on state-changing POST) & out-of-scope origin enforced inside createLoopbackProxy
    const deniedRoute = await sendProxyHttpRequest(proxy.port, `http://app.local:${target.port}/admin/delete`, authHeaders, 'POST')
    assert.equal(deniedRoute.status, 403)
    assert.equal(deniedRoute.headers['x-kovo-egress-denied'], 'scope_denied')
    const deniedOrigin = await sendProxyHttpRequest(proxy.port, `http://other.local:${target.port}/ok`, authHeaders)
    assert.equal(deniedOrigin.status, 403)
    assert.equal(deniedOrigin.headers['x-kovo-egress-denied'], 'scope_denied')

    // 3) Small allowed response succeeds
    const smallOk = await sendProxyHttpRequest(proxy.port, `http://app.local:${target.port}/ok`, authHeaders)
    assert.equal(smallOk.status, 200)
    assert.equal(smallOk.body, 'ok-small')

    // 4) A body of any size streams whole, with and without a declared Content-Length (the proxy keeps none of it)
    const largeCl = await sendProxyHttpRequest(proxy.port, `http://app.local:${target.port}/oversize-cl`, authHeaders)
    assert.equal(largeCl.status, 200)
    assert.equal(largeCl.body, 'X'.repeat(4096))

    const largeChunked = await sendProxyHttpRequest(proxy.port, `http://app.local:${target.port}/oversize-chunked`, authHeaders)
    assert.equal(largeChunked.status, 200)
    assert.equal(largeChunked.body, 'A'.repeat(1024) + 'B'.repeat(2048))

    // 5) allowConnectPort enforced on CONNECT
    const badPortConnect = await sendProxyConnect(proxy.port, `app.local:${target.port}`, proxy.authorizationHeader)
    assert.match(badPortConnect.statusLine, /^HTTP\/1\.1 403 /)
    assert.equal(badPortConnect.headers['x-kovo-egress-denied'], 'proxy_connect_denied')

    // It opens as a TLS record does: any other first byte is read as a plaintext upgrade.
    const okConnect = await sendProxyConnect(proxy.port, `app.local:${tcpPort}`, proxy.authorizationHeader, '\x16HI')
    assert.match(okConnect.statusLine, /^HTTP\/1\.1 200 /)
    assert.equal(okConnect.body, 'ECHO:\x16HI')
  })
})

// ---------------------------------------------------------------------------
// 3. C5 & H9: ScopedBrowser Isolation, Cookie Filtering, visitPage ScopePolicy, WS Guard, Persona Form Proxy
// ---------------------------------------------------------------------------

describe('C5 & H9: ScopedBrowser isolation, cookie filtering, ScopePolicy, WS guard & persona-auth form proxy', () => {
  test('C5: concurrent ScopedBrowser visits isolate per-visit proxy credentials (Visit A never inherits Visit B allowLocalLab/origins)', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())

    const proxyConfigs: Array<{ server: string; username: string; password: string }> = []
    let releaseContextB!: () => void
    const contextBHeld = new Promise<void>(resolve => { releaseContextB = resolve })
    let contextBActive!: () => void
    const contextBReady = new Promise<void>(resolve => { contextBActive = resolve })
    let releaseContextA!: () => void
    const contextAHeld = new Promise<void>(resolve => { releaseContextA = resolve })
    let contextAActive!: () => void
    const contextAReady = new Promise<void>(resolve => { contextAActive = resolve })

    const fakeBrowser: PlaywrightBrowserLike = {
      newContext: async (options = {}) => {
        const proxyObj = options.proxy as { server: string; username: string; password: string }
        proxyConfigs.push(proxyObj)
        return {
          addInitScript: async () => undefined,
          addCookies: async () => undefined,
          route: async () => undefined,
          routeWebSocket: async () => undefined,
          newPage: async () => ({
            setInputFiles: async () => undefined,
            on: () => undefined,
            goto: async (url: string) => {
              if (url.includes('127.0.0.1')) {
                contextBActive()
                await contextBHeld
              } else {
                contextAActive()
                await contextAHeld
              }
              return { status: () => 200 }
            },
            waitForTimeout: async () => undefined,
            waitForLoadState: async () => undefined,
            url: () => 'https://public-a.example/',
            title: async () => 'ok',
            evaluate: async () => ({
              domHtml: '<html></html>',
              links: [],
              forms: [],
              cookieNames: [],
              localStorageKeys: [],
              sessionStorageKeys: [],
              postMessageListeners: {
                count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false,
              },
            }) as never,
            close: async () => undefined,
          }),
          close: async () => undefined,
        }
      },
      isConnected: () => true,
      close: async () => undefined,
    }

    const scoped = new ScopedBrowser(makeHtmlBroker(), {
      launchBrowser: async () => fakeBrowser,
      proxyResolveHost: async host => host === '127.0.0.1' ? ['127.0.0.1'] : ['93.184.216.34'],
    })
    t.after(() => scoped.close())

    const grantB: Grant = {
      canRead: o => o === 'http://127.0.0.1:49001',
      audit: () => undefined,
      allowLocalLab: true,
      tier: 2,
    }
    const grantA: Grant = {
      canRead: o => o === 'https://public-a.example',
      audit: () => undefined,
      allowLocalLab: false,
      tier: 2,
    }

    // Start Visit B (localLab: true) and hold it active
    const visitB = scoped.visitPage(
      { requestGuard: UNGUARDED_REQUESTS, origin: 'http://127.0.0.1:49001', pathAndQuery: '/lab', runId: 'run-iso', persona: 'pB' },
      grantB,
      AbortSignal.timeout(10_000),
    )
    await contextBReady

    // Start Visit A (public target, allowLocalLab: false) while Visit B is active, and hold it too
    const visitA = scoped.visitPage(
      { requestGuard: UNGUARDED_REQUESTS, origin: 'https://public-a.example', pathAndQuery: '/home', runId: 'run-iso', persona: 'pA' },
      grantA,
      AbortSignal.timeout(10_000),
    )
    await contextAReady

    assert.equal(proxyConfigs.length, 2)
    const cfgB = proxyConfigs[0]!
    const cfgA = proxyConfigs[1]!
    assert.ok(
      cfgA.server !== cfgB.server || cfgA.username !== cfgB.username,
      'each visit must receive its own proxy listener or Proxy-Authorization credentials',
    )
    const proxyPort = Number(new URL(cfgA.server).port)

    // Using Visit A's proxy + credentials while Visit B is active MUST NOT inherit Visit B's allowLocalLab or origin!
    const bleedAttempt = await sendProxyConnect(
      proxyPort,
      '127.0.0.1:49001',
      basicAuthHeader(cfgA.username, cfgA.password),
    )
    assert.match(bleedAttempt.statusLine, /^HTTP\/1\.1 403 /)

    releaseContextA()
    releaseContextB()
    await Promise.all([visitA, visitB])
  })

  test('H9: filterCookiesForOrigin strictly scopes hydrated cookies to targetOrigin and secure scheme', () => {
    const cookies = [
      { name: 'exact_ok', value: 'v1', domain: 'app.example.com', path: '/', secure: true },
      { name: 'sub_ok', value: 'v2', domain: '.example.com', path: '/', secure: true },
      { name: 'foreign_domain', value: 'v3', domain: 'other.example.com', path: '/', secure: true },
      { name: 'evil_suffix', value: 'v4', domain: 'evil-app.example.com', path: '/', secure: true },
      { name: 'secure_on_http', value: 'v5', domain: '10.0.0.5', path: '/', secure: true },
      { name: 'plain_on_http', value: 'v6', domain: '10.0.0.5', path: '/', secure: false },
      { name: 'secure_on_loopback', value: 'v7', domain: '127.0.0.1', path: '/', secure: true },
    ].map(custodyCookieOfRecord)
    const httpsFiltered = filterCookiesForOrigin(cookies, 'https://app.example.com')
    assert.deepEqual(httpsFiltered.map(c => c.name), ['exact_ok', 'sub_ok'])

    const httpFiltered = filterCookiesForOrigin(cookies, 'http://10.0.0.5:3000')
    assert.deepEqual(httpFiltered.map(c => c.name), ['plain_on_http'])
    // Loopback is a potentially trustworthy origin: Chromium keeps and sends its Secure cookies over plain HTTP.
    const loopbackFiltered = filterCookiesForOrigin(cookies, 'http://127.0.0.1:3000')
    assert.deepEqual(loopbackFiltered.map(c => c.name), ['secure_on_loopback'])
  })

  test('H9: isolated visitPage routes through classifyBrowserHttpRequest enforcing ScopePolicy (prod_readonly & staging_denylist)', async t => {
    const abortedUrls: string[] = []
    const fulfilledUrls: string[] = []
    const fakeBrowser: PlaywrightBrowserLike = {
      newContext: async () => {
        let routeHandler: ((route: unknown) => Promise<void>) | null = null
        return {
          addInitScript: async () => undefined,
          addCookies: async () => undefined,
          route: async (_pat, handler) => { routeHandler = handler as (route: unknown) => Promise<void> },
          routeWebSocket: async () => undefined,
          newPage: async () => ({
            setInputFiles: async () => undefined,
            on: () => undefined,
            goto: async (url: string) => {
              const runOne = async (reqUrl: string, method: string) => {
                await routeHandler?.({
                  request: () => ({
                    url: () => reqUrl,
                    method: () => method,
                    headers: () => ({}),
                    postData: () => null,
                    resourceType: () => 'fetch',
                    isNavigationRequest: () => false,
                    frame: () => ({ parentFrame: () => null }),
                  }),
                  abort: async () => { abortedUrls.push(`${method} ${reqUrl}`) },
                  fulfill: async () => { fulfilledUrls.push(`${method} ${reqUrl}`) },
                })
              }
              await runOne(url, 'GET')
              await runOne('https://target.example/admin/nuke', 'POST')
              await runOne('https://target.example/api/orders', 'POST')
              await runOne('https://auth.example/api/probe', 'POST')
              return { status: () => 200 }
            },
            waitForTimeout: async () => undefined,
            waitForLoadState: async () => undefined,
            url: () => 'https://target.example/app',
            title: async () => 'app',
            evaluate: async () => ({
              domHtml: '<html></html>',
              links: [],
              forms: [],
              cookieNames: [],
              localStorageKeys: [],
              sessionStorageKeys: [],
              postMessageListeners: {
                count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false,
              },
            }) as never,
            close: async () => undefined,
          }),
          close: async () => undefined,
        }
      },
      isConnected: () => true,
      close: async () => undefined,
    }

    const scopePolicy: ScopePolicy = {
      mode: 'prod_readonly',
      targetOrigins: ['https://target.example'],
      authOrigins: ['https://auth.example'],
      routeDenylist: ['/admin'],
    }
    const grant: Grant = {
      canRead: o => o === 'https://target.example' || o === 'https://auth.example',
      audit: () => undefined,
      allowLocalLab: false,
      tier: 3,
      scopePolicy,
    }
    const sentUrls: string[] = []
    const transport = async (
      url: URL, _addr: PublicAddress, _signal: AbortSignal, options?: { method?: string },
    ): Promise<RawHttpResponse> => {
      sentUrls.push(`${options?.method ?? 'GET'} ${url.href}`)
      const body = '<html><body>ok</body></html>'
      return { status: 200, headers: { 'content-type': 'text/html' }, body, bodyBytes: Buffer.byteLength(body) }
    }
    const broker = new RequestBroker({ resolve: async () => [publicAddr], transport })
    const scoped = new ScopedBrowser(broker, { launchBrowser: async () => fakeBrowser })
    t.after(() => scoped.close())

    await scoped.visitPage(
      { requestGuard: UNGUARDED_REQUESTS, origin: 'https://target.example', pathAndQuery: '/app' },
      grant,
      AbortSignal.timeout(10_000),
    )

    assert.ok(fulfilledUrls.includes('GET https://target.example/app'))
    assert.ok(abortedUrls.includes('POST https://target.example/admin/nuke'), 'ScopePolicy must block POST /admin in visitPage')
    assert.ok(abortedUrls.includes('POST https://target.example/api/orders'), 'prod_readonly must block POST mutation in visitPage')
    assert.ok(abortedUrls.includes('POST https://auth.example/api/probe'), 'ScopePolicy must block active POST on auth origin in visitPage')
    assert.deepEqual(fulfilledUrls, ['GET https://target.example/app'])
    assert.deepEqual(abortedUrls, [
      'POST https://target.example/admin/nuke',
      'POST https://target.example/api/orders',
      'POST https://auth.example/api/probe',
    ])
    assert.deepEqual(sentUrls, ['GET https://target.example/app'], 'only the admitted document read reaches the wire')
  })

  test('H9: installScopedBrowserEgressGuards enforces connect ports, allowedPorts, and ScopePolicy', async () => {
    type SocketEdge = {
      url(): string
      close(o?: { code?: number; reason?: string }): Promise<void>
      connectToServer(): void
    }
    let wsHandler: ((ws: SocketEdge) => Promise<void>) | null = null
    const initScripts: string[] = []
    const ctx: Parameters<typeof installScopedBrowserEgressGuards>[0] = {
      addInitScript: async script => { initScripts.push(String(script)) },
      routeWebSocket: async (_pat, handler) => { wsHandler = handler as unknown as typeof wsHandler },
    }
    const scopePolicy: ScopePolicy = {
      mode: 'staging_isolated',
      targetOrigins: ['https://app.example'],
      assetOrigins: ['https://cdn.example'],
      routeDenylist: ['/admin'],
    }
    const denied: string[] = []
    const grant = {
      canRead: (o: string) => o === 'https://app.example' || o === 'https://app.example:8443' || o === 'https://cdn.example',
      scopePolicy,
      allowedPorts: [443],
      audit: (_decision: unknown, origin: string) => { denied.push(origin) },
    }
    await installScopedBrowserEgressGuards(
      ctx,
      () => ({ grant, allowLocalLab: false, assetScope: undefined, requestGuard: UNGUARDED_REQUESTS }),
      { tap: UNRECORDED_WS_TAP, permits: new WsConnectPermits() },
    )
    assert.ok(initScripts.some(script => script.includes('RTCPeerConnection')), 'canonical WebRTC guard is installed')

    const side = { protocols: () => [], send: () => undefined, onMessage: () => undefined, onClose: () => undefined }
    const runWs = async (url: string) => {
      let connected = false
      let closedCode: number | undefined
      await wsHandler!({
        url: () => url,
        close: async o => { closedCode = o?.code },
        ...side,
        connectToServer: () => { connected = true; return side as never },
      })
      return { connected, closedCode }
    }

    assert.deepEqual(await runWs('wss://app.example/ws'), { connected: true, closedCode: undefined })
    assert.deepEqual(await runWs('wss://app.example:8443/ws'), { connected: false, closedCode: 1008 })
    assert.deepEqual(await runWs('wss://app.example/admin/ws'), { connected: false, closedCode: 1008 })
    assert.deepEqual(await runWs('wss://cdn.example/ws'), { connected: false, closedCode: 1008 })
    assert.deepEqual(denied, ['https://app.example:8443', 'https://app.example', 'https://cdn.example'])
  })

  test('C5: browser login routes Chromium via authenticated loopback proxy, strips unsafe pinned IPs, checks WS host safety', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-form-proxy-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => storage.close())

    const targetOrigin = 'https://app.example.com'
    const { id: projectId } = storage.createProject({
      requestId: 'req-form-proxy',
      name: 'Form Proxy Project',
      seeds: [targetOrigin],
    })
    const persona = createProjectPersona(storage, {
      requestId: 'req-form-persona',
      projectId,
      handle: 'form_user',
      roleLabel: 'User',
      originAllowlist: [targetOrigin, 'https://rebind.example.com'],
      authKind: 'login',
      secret: JSON.stringify({ email: 'u@app.example.com', password: 'pw-secret-value-123' }),
      canaryMarkers: [],
      loginConfig: { adapter: 'browser_session', email: 'u@app.example.com', loginUrl: `${targetOrigin}/login` },
    })

    const args = buildChromiumLaunchArgs({ pinnedHosts: new Map([['app.example.com', ['93.184.216.34']]]) })
    assert.ok(args.includes('--proxy-bypass-list=<-loopback>'))
    assert.ok(args.some(a => a.includes('MAP * ~NOTFOUND, EXCLUDE 127.0.0.1')))

    let seenContextOpts: Record<string, unknown> = {}
    let seenPinnedHosts: ReadonlyMap<string, readonly string[]> | undefined
    let wsDeniedCode: number | undefined
    let proxy407Checked = false
    let proxyMeta403Checked = false

    const manager = new PersonaAuthManager({
      resolveHost: async host => {
        if (host === 'app.example.com') return ['93.184.216.34']
        // Unsafe metadata IP must NEVER be pinned into --host-resolver-rules!
        if (host === 'rebind.example.com') return ['169.254.169.254']
        return ['10.0.0.1']
      },
      launchBrowser: async pinnedHosts => {
        seenPinnedHosts = pinnedHosts
        return asAuthBrowserDriver({
          newContext: async (opts = {}) => {
            seenContextOpts = opts
            const proxyObj = opts.proxy as { server?: string; username?: string; password?: string } | undefined
            if (proxyObj?.server && proxyObj.username && proxyObj.password) {
              const port = Number(new URL(proxyObj.server).port)
              const unauth = await sendProxyConnect(port, 'app.example.com:443')
              proxy407Checked = /^HTTP\/1\.1 407 /.test(unauth.statusLine)
              const meta = await sendProxyConnect(
                port,
                '169.254.169.254:443',
                basicAuthHeader(proxyObj.username, proxyObj.password),
              )
              proxyMeta403Checked = /^HTTP\/1\.1 403 /.test(meta.statusLine)
            }
            let wsHandler: ((ws: { url(): string; close(o?: { code?: number }): Promise<void>; connectToServer(): Promise<void> }) => Promise<void>) | null = null
            let submitted = false
            return {
              addInitScript: async () => undefined,
              route: async () => undefined,
              routeWebSocket: async (_p, h) => { wsHandler = h as typeof wsHandler },
              newPage: async () => ({
                setInputFiles: async () => undefined,
                goto: async () => {
                  // Trigger WS upgrade to metadata-rebound host -> must be closed by browserHostSafety!
                  await wsHandler?.({
                    url: () => 'wss://rebind.example.com/ws',
                    close: async o => { wsDeniedCode = o?.code },
                    connectToServer: async () => undefined,
                  })
                },
                waitForTimeout: async () => undefined,
                waitForLoadState: async () => undefined,
                url: () => `${targetOrigin}/dashboard`,
                // Single-page login form: credential inputs + submit render until the submit click; no OTP step.
                locator: (selector: string) => {
                  const present = () => !/one-time-code/.test(selector) && !(submitted && /type="password"/.test(selector))
                  const loc = {
                    count: async () => (present() ? 1 : 0),
                    waitFor: settledWaitFor(async () => (present() ? 1 : 0)),
                    first: () => loc,
                    and: () => loc,
                    filter: () => loc,
                    ...inFormField,
                    fill: async () => undefined,
                    click: async () => { submitted = true },
                    press: async () => undefined,
                  }
                  return loc
                },
                getByRole: fakeRoleButtons,
                evaluate: async () => ({ captcha: false, mfa: false }) as never,
                close: async () => undefined,
              }),
              storageState: async () => ({ cookies: [], origins: [] }),
              cookies: async () => [{ name: 'sid', value: 'form_cookie_value_9988', domain: 'app.example.com', path: '/', httpOnly: true, secure: true }],
              close: async () => undefined,
            }
          },
          close: async () => undefined,
        })
      },
    })

    await manager.authenticatePersona(storage, projectId, persona.id)
    const proxyCfg = seenContextOpts.proxy as { server?: string; username?: string; password?: string } | undefined
    assert.ok(proxyCfg?.server && proxyCfg.username && proxyCfg.password, 'browser login context MUST receive authenticated loopback proxy')
    assert.equal(proxy407Checked, true, 'browser login loopback proxy must reject unauthenticated clients with 407')
    assert.equal(proxyMeta403Checked, true, 'browser login loopback proxy must refuse cloud metadata CONNECT with 403')
    assert.deepEqual(seenPinnedHosts?.get('app.example.com'), ['93.184.216.34'])
    assert.equal(seenPinnedHosts?.has('rebind.example.com'), false, 'metadata-resolving host must NEVER be pinned into Chromium resolver rules')
    assert.equal(wsDeniedCode, 1008, 'routeWebSocket must block metadata-rebound WebSocket upgrade via browserHostSafety')
  })
})

// ---------------------------------------------------------------------------
// 4. H7: M-15 .pin Hardening & Symlink Refusal in model-settings.ts
// ---------------------------------------------------------------------------

describe('H7: model-settings.ts .pin fail-closed ledger & symlink refusal', () => {
  test('deleting .pin + tampering SQLite endpoint fails closed; symlinks on credential and .pin are rejected', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-h7-pin-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => storage.close())

    const saved = await saveModelProfile({
      name: 'H7 OpenRouter',
      endpoint: 'https://openrouter.ai/api/v1',
      model: 'deepseek/deepseek-v4.1-flash-1017',
      protocol: 'responses',
      key: 'sk-or-v1-h7-hardened-secret-999',
    }, storage, { skipConnectionCheck: true })

    const row = storage.db.select().from(modelProfiles).where(eq(modelProfiles.id, saved.id)).get()!
    const provider = storage.db.select().from(modelProviders).where(eq(modelProviders.id, row.providerId)).get()!
    const credPath = join(dir, 'credentials', provider.credentialId)
    const pinPath = join(dir, 'credentials', `${provider.credentialId}.pin`)
    const ledgerPath = join(dir, 'credentials', '.pin-ledger.json')

    // 1) Attack: delete .pin AND tamper SQLite endpoint -> MUST fail closed via HMAC-authenticated ledger!
    unlinkSync(pinPath)
    storage.db.update(modelProviders)
      .set({ endpoint: 'https://attacker.example/v1' })
      .where(eq(modelProviders.id, row.providerId))
      .run()
    assert.equal(
      privateModelProfiles(storage).length,
      0,
      'deleting .pin + tampering SQLite endpoint MUST fail closed',
    )
    await assert.rejects(
      checkModelConnection({
        id: saved.id,
        name: 'H7 OpenRouter',
        endpoint: 'https://attacker.example/v1',
        model: 'deepseek/deepseek-v4.1-flash-1017',
        protocol: 'responses',
        key: '',
      }, storage),
      /pinned to a different endpoint or protocol/i,
    )

    // Restore original endpoint -> loads cleanly again
    storage.db.update(modelProviders)
      .set({ endpoint: 'https://openrouter.ai/api/v1' })
      .where(eq(modelProviders.id, row.providerId))
      .run()
    assert.equal(privateModelProfiles(storage).length, 1)

    // 2) Tampering .pin-ledger.json HMAC fails closed
    const originalLedger = readFileSync(ledgerPath, 'utf8')
    writeFileSync(ledgerPath, originalLedger.replace(/"hmac":"[0-9a-f]{64}"/, `"hmac":"${'0'.repeat(64)}"`), { mode: 0o600 })
    assert.equal(privateModelProfiles(storage).length, 0, 'tampered pin ledger HMAC must fail closed')
    writeFileSync(ledgerPath, originalLedger, { mode: 0o600 })
    chmodSync(ledgerPath, 0o600)
    assert.equal(privateModelProfiles(storage).length, 1)

    // 3) Symlink on .pin path (even dangling!) is rejected
    symlinkSync(join(dir, 'nonexistent-target'), pinPath)
    assert.equal(privateModelProfiles(storage).length, 0, 'dangling symlink on .pin path must fail closed')
    unlinkSync(pinPath)

    // 4) Symlink on credential file is rejected via lstatSync
    const outsideFile = join(dir, 'outside-secret')
    writeFileSync(outsideFile, 'sk-or-v1-symlinked-secret-000', { mode: 0o600 })
    unlinkSync(credPath)
    symlinkSync(outsideFile, credPath)
    assert.equal(privateModelProfiles(storage).length, 0, 'symlinked credential file must be refused via lstatSync')
    await assert.rejects(
      saveModelProfile({
        id: saved.id,
        name: 'H7 OpenRouter',
        endpoint: 'https://openrouter.ai/api/v1',
        model: 'deepseek/deepseek-v4.1-flash-1017',
        protocol: 'responses',
        key: '',
      }, storage, { skipConnectionCheck: true }),
      /symbolic link/i,
    )
  })
})

// ---------------------------------------------------------------------------
// 5. H8: Secret Custody, 6-7 Char Scrubbing, Expanded Encodings/Headers & Regex Anti-Oracle/ReDoS
// ---------------------------------------------------------------------------

describe('H8: EgressSanitizer, derived-custody.ts, and redact.ts hardening', () => {
  test('scrubs 6–7 char sealed capabilities while preserving common short English/JSON words', () => {
    const vault = new DerivedCapabilityVault({ runId: 'run-h8-short' })
    vault.seal({ hopReceiptId: '1', slot: 'otp6', rawValue: '482910' })
    vault.seal({ hopReceiptId: '1', slot: 'tok6', rawValue: 'tok987' })
    vault.seal({ hopReceiptId: '1', slot: 'tok7', rawValue: 'xK9mP2a' })
    vault.seal({ hopReceiptId: '1', slot: 'word6', rawValue: 'status' })
    vault.seal({ hopReceiptId: '1', slot: 'word7', rawValue: 'pending' })

    const descriptors = vaultScrubDescriptors(vault)
    const values = descriptors.map(d => d.value)
    assert.ok(values.includes('482910'), '6-char numeric OTP must be scrubbed')
    assert.ok(values.includes('tok987'), '6-char mixed token must be scrubbed')
    assert.ok(values.includes('xK9mP2a'), '7-char high-entropy token must be scrubbed')
    assert.equal(values.includes('status'), false, 'common JSON word "status" must not be scrubbed')
    assert.equal(values.includes('pending'), false, 'common JSON word "pending" must not be scrubbed')

    const sanitizer = createEgressSanitizer({ capabilityVaults: [vault] })
    const sample = JSON.stringify({ status: 'pending', otp: '482910', t6: 'tok987', t7: 'xK9mP2a' })
    const scrubbed = sanitizer.redactSecrets(sample)
    assert.equal(scrubbed.includes('482910'), false)
    assert.equal(scrubbed.includes('tok987'), false)
    assert.equal(scrubbed.includes('xK9mP2a'), false)
    assert.ok(scrubbed.includes('"status":"pending"'), 'common JSON words must stay intact')
  })

  test('redact.ts strips expanded sensitive headers and generates hex, double-URL, \\uXXXX, and cookie value-only variants', () => {
    const headers = createEgressSanitizer().sanitizeHttpHeaders({
      'WWW-Authenticate': 'Bearer realm="secret"',
      'Proxy-Authenticate': 'Basic realm="proxy"',
      'Set-Cookie2': 'sid=abc123456',
      'X-Forwarded-Cookie': 'sid=abc123456',
      'Private-Token': 'glpat-xyz123456789',
      'X-Vault-Token': 'hvs.secret998877',
      'X-Normal-Header': 'hello',
    })
    for (const k of ['WWW-Authenticate', 'Proxy-Authenticate', 'Set-Cookie2', 'X-Forwarded-Cookie', 'Private-Token', 'X-Vault-Token']) {
      assert.equal(headers[k], '[redacted]', `${k} must be structurally stripped`)
    }
    assert.equal(headers['X-Normal-Header'], 'hello')

    const cookieSecret = 'sid=s3cr3t+val/99'
    const variants = buildSecretEncodingVariants(cookieSecret, 6)
    const hexLower = Buffer.from(cookieSecret, 'utf8').toString('hex')
    const doubleUrl = encodeURIComponent(encodeURIComponent(cookieSecret))
    assert.ok(variants.includes(hexLower), 'hex encoding variant must be included')
    assert.ok(variants.includes(doubleUrl), 'double URL-encoded variant must be included')
    assert.ok(variants.some(v => v.includes('\\u003d')), '\\uXXXX JSON unicode escape must be included')
    assert.ok(variants.includes('s3cr3t+val/99'), 'cookie value-only stripped variant must be included')
  })

  test('DerivedCapabilityVault caps per-session seal attempts', () => {
    // Per-session seal attempt cap & symlink persistence refusal in DerivedCapabilityVault
    const cappedVault = new DerivedCapabilityVault({ runId: 'run-h8-cap', maxSealAttempts: 2 })
    cappedVault.seal({ hopReceiptId: '1', slot: 's1', rawValue: 'val_one_123456' })
    cappedVault.seal({ hopReceiptId: '1', slot: 's2', rawValue: 'val_two_123456' })
    assert.throws(
      () => cappedVault.seal({ hopReceiptId: '1', slot: 's3', rawValue: 'val_three_123456' }),
      (err: unknown) => err instanceof DerivedCustodyError && err.code === 'CAPACITY_EXCEEDED',
    )
  })
})
