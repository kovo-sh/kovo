/**
 * Rung-1 (<5s) loopback guards for the granted-loopback egress / redirect containment / fragment jar safety /
 * entity-header + canary readback seam:
 *   1. an exact granted `http://127.0.0.1:<port>` origin passes the egress address loop, the CONNECT tunnel, broker
 *      admission (protocol + port), the broker DNS pin, and the scope-policy browser classifier — while sibling
 *      ports, DNS names resolving to loopback, private/metadata hosts, and external plaintext HTTP stay refused;
 *   2. local-lab redirect containment admits dotted lab names / IPv6 ULA without widening Tier-3 auto-approval;
 *   3. a `#fragment` redirect is followed (never an `out_of_scope` hop that purges the run's jars);
 *   4. 301/302/303 method-to-GET rewrites drop stale entity headers, a body sent without one gets no invented
 *      `Content-Type`, and the CanaryBroker `/r/<token>(.json)` readback URL is an accepted JKU canary target.
 */
import {
  requireCanonicalOrigin,
  whenCanonicalOrigin,
} from '../src/server/core/ports/floor-and-load.ts'
import { admitAnyForward, noLabTarget } from './helpers/admit-any-forward.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingHttpHeaders } from 'node:http'
import { connect as netConnect, type AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { classifyBrowserHttpRequest } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import {
  isLoopbackOriginGranted,
  resolveAndValidateHost,
} from '../src/server/boundary/egress/gateway-address.ts'
import { CANONICAL_TARGET_DIAL } from '../src/server/core/ports/universe-dial.ts'
import { createLoopbackProxy, type EgressPolicy } from '../src/server/boundary/egress/gateway.ts'
import { EgressDeniedError } from '../src/server/boundary/egress/gateway-types.ts'
import {
  isLocalLabAutoApprovalOrigin,
  isLocalLabRedirectTargetOrigin,
} from '../src/server/boundary/transport/approval-judge-stages.ts'
import { assertJkuCanaryUrlAllowed } from '../src/server/boundary/transport/broker-jwt-mutation.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { ScopePolicy } from '../src/server/core/scope/policy.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

interface Seen {
  method: string
  path: string
  headers: IncomingHttpHeaders
}

const seen: Seen[] = []
let origin = ''
let port = 0
const server = createServer((req, res) => {
  seen.push({ method: req.method ?? '', path: req.url ?? '', headers: req.headers })
  req.resume()
  const path = req.url ?? '/'
  if (path.startsWith('/move')) {
    res.writeHead(Number(new URL(path, 'http://x').searchParams.get('s') ?? '303'), {
      location: '/landing#section-2',
    })
    res.end()
    return
  }
  res.writeHead(200, { 'content-type': 'application/json' })
  res.end('{"ok":true}')
})

before(async () => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  port = (server.address() as AddressInfo).port
  origin = `http://127.0.0.1:${port}`
})
after(() => {
  server.closeAllConnections()
  server.close()
})

const loopbackResolve = async (): Promise<string[]> => ['127.0.0.1']

async function denialCode(url: string, policy: EgressPolicy): Promise<string> {
  try {
    await resolveAndValidateHost(url, policy)
  } catch (err) {
    if (err instanceof EgressDeniedError) return err.code
    throw err
  }
  return 'allowed'
}

function grantFor(allowLocalLab: boolean, tier: 1 | 3 = 3): Grant {
  return {
    canRead: o => o === origin,
    audit: () => undefined,
    allowLocalLab,
    maxRpsPerOrigin: 500,
    tier,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    secrets: [],
  }
}

const signal = (): AbortSignal => AbortSignal.timeout(4_000)

describe('granted loopback egress (exact origin, fail-closed siblings)', () => {
  test('allowedOrigins exact loopback origin passes the resolved-address loop; neighbours stay refused', async () => {
    const policy: EgressPolicy = { allowedOrigins: [origin], resolveHost: loopbackResolve }
    assert.equal(await denialCode(`${origin}/x`, policy), 'allowed')
    assert.equal(isLoopbackOriginGranted(policy, requireCanonicalOrigin(origin)), true)
    assert.equal(await denialCode(`http://127.0.0.1:${port + 1}/x`, policy), 'scope_denied')
    // A DNS name resolving to loopback never inherits the literal grant.
    const named: EgressPolicy = {
      allowedOrigins: [`http://lab.test:${port}`],
      resolveHost: loopbackResolve,
    }
    assert.equal(
      isLoopbackOriginGranted(named, requireCanonicalOrigin(`http://lab.test:${port}`)),
      false,
    )
    assert.notEqual(await denialCode(`http://lab.test:${port}/`, named), 'allowed')
    const priv: EgressPolicy = {
      allowedOrigins: ['http://10.0.0.5:8080'],
      resolveHost: async () => ['10.0.0.5'],
    }
    assert.notEqual(await denialCode('http://10.0.0.5:8080/', priv), 'allowed')
    const meta: EgressPolicy = { allowedOrigins: ['http://169.254.169.254'] }
    assert.notEqual(await denialCode('http://169.254.169.254/latest/', meta), 'allowed')
    const external: EgressPolicy = {
      allowedOrigins: ['http://example.com'],
      resolveHost: async () => ['93.184.216.34'],
    }
    assert.equal(await denialCode('http://example.com/', external), 'scheme_blocked')
  })

  test('CONNECT tunnel (ws:// over proxy) honours the exact http: loopback grant only', async () => {
    const proxy = await createLoopbackProxy({
      targetDial: CANONICAL_TARGET_DIAL,
      admitForward: admitAnyForward,
      labTargetOrigin: noLabTarget,
      allowLoopbackOrigin: o => o === origin,
    })
    try {
      const connectStatus = (targetPort: number): Promise<string> =>
        new Promise((resolve, reject) => {
          const sock = netConnect(proxy.port, '127.0.0.1', () => {
            sock.write(
              `CONNECT 127.0.0.1:${targetPort} HTTP/1.1\r\nHost: 127.0.0.1:${targetPort}\r\n` +
                `Proxy-Authorization: ${proxy.authorizationHeader}\r\n\r\n`,
            )
          })
          sock.once('data', chunk => {
            resolve(chunk.toString('latin1').split('\r\n')[0] ?? '')
            sock.destroy()
          })
          sock.once('error', reject)
        })
      assert.match(await connectStatus(port), / 200 /)
      assert.match(await connectStatus(port + 1), / 403 /)
    } finally {
      await proxy.close()
    }
  })

  test('broker admits a granted plaintext loopback origin without local-lab; a sibling port is denied', async () => {
    const broker = new RequestBroker({ transportConfig: { http2: false } })
    const ok = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: 'GET',
        pathAndQuery: '/plain',
      },
      grantFor(false, 1),
      signal(),
    )
    assert.equal(ok.status, 200)
    await assert.rejects(
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: `http://127.0.0.1:${port + 1}`,
          method: 'GET',
          pathAndQuery: '/plain',
        },
        grantFor(false, 1),
        signal(),
      ),
      BrokerDenied,
    )
  })

  test('granted loopback DNS pin fails closed when the resolver answers a non-loopback address', async () => {
    let dialed = false
    const broker = new RequestBroker({
      resolve: async () => [{ address: '10.0.0.5', family: 4 }],
      transport: async () => {
        dialed = true
        return { status: 200, headers: {}, body: 'must-not-run' }
      },
    })
    await assert.rejects(
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin,
          method: 'GET',
          pathAndQuery: '/plain',
        },
        grantFor(false, 1),
        signal(),
      ),
      error => error instanceof BrokerDenied && /public addresses/.test(error.message),
    )
    assert.equal(dialed, false)
  })

  test('scope-policy browser classifier: unlisted granted loopback is a target; modes and others still apply', () => {
    const scopePolicy: ScopePolicy = {
      mode: 'prod_readonly',
      targetOrigins: [`http://localhost:${port}`],
    }
    const classify = (url: string, method: string) =>
      classifyBrowserHttpRequest({
        method,
        url,
        tier: 3,
        canRead: o => o === origin,
        allowLocalLab: false,
        scopePolicy,
      })
    assert.equal(classify(`${origin}/page`, 'GET').allowed, true)
    assert.equal(classify(`${origin}/page`, 'POST').reason, 'readonly_environment')
    assert.equal(classify(`http://127.0.0.1:${port + 1}/page`, 'GET').reason, 'out_of_scope')
    assert.equal(classify('http://example.com/page', 'GET').reason, 'out_of_scope')
  })
})

describe('local-lab redirect containment', () => {
  test('dotted lab names and IPv6 ULA are redirect-contained without widening auto-approval', () => {
    for (const lab of [
      'http://app.localhost:3000',
      'http://web.local',
      'http://host.docker.internal:8080',
      'http://[fd12:3456::1]:8080',
    ]) {
      assert.equal(isLocalLabRedirectTargetOrigin(requireCanonicalOrigin(lab)), true, lab)
      assert.equal(isLocalLabAutoApprovalOrigin(lab), false, `${lab} must not auto-approve`)
    }
    for (const escape of [
      'http://metadata.google.internal',
      'http://169.254.169.254',
      'http://[fe80::1]',
      'http://[fc00::1]',
      'http://app.localhost.example.com',
      'https://example.com',
      'http://8.8.8.8',
      'ftp://app.localhost',
    ]) {
      assert.equal(whenCanonicalOrigin(isLocalLabRedirectTargetOrigin)(escape), false, escape)
    }
  })
})

describe('redirect follow: fragment + entity headers', () => {
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'] as const) {
    test(`${method} -> 303 Location with #fragment lands on a clean bodyless GET`, async () => {
      seen.length = 0
      const broker = new RequestBroker({ transportConfig: { http2: false } })
      const ex = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin,
          method,
          pathAndQuery: '/move?s=303',
          headers: { 'content-type': 'application/json', 'content-encoding': 'identity' },
          body: '{"a":1}',
          followRedirects: true,
        },
        grantFor(true),
        signal(),
      )
      assert.equal(ex.status, 200)
      const landing = seen.find(s => s.path === '/landing')
      assert.ok(landing, 'fragment redirect must be followed (never an out_of_scope hop)')
      assert.equal(landing.method, 'GET')
      assert.equal(landing.headers['content-type'], undefined)
      assert.equal(landing.headers['content-encoding'], undefined)
      assert.equal(landing.headers['content-length'], undefined)
    })
  }
})

describe('redirect follow: Fetch method and body rules', () => {
  const follow = async (method: 'HEAD' | 'PUT' | 'POST', status: number) => {
    seen.length = 0
    const broker = new RequestBroker({ transportConfig: { http2: false } })
    await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method,
        pathAndQuery: `/move?s=${status}`,
        ...(method === 'HEAD'
          ? {}
          : { headers: { 'content-type': 'application/json' }, body: '{"a":1}' }),
        followRedirects: true,
      },
      grantFor(true),
      signal(),
    )
    return seen.find(s => s.path === '/landing')
  }

  test('a HEAD stays a HEAD across 301, 302 and 303', async () => {
    for (const status of [301, 302, 303])
      assert.equal((await follow('HEAD', status))?.method, 'HEAD', String(status))
  })

  test('301 / 302 rewrite a POST to a bodyless GET and re-send a PUT whole', async () => {
    for (const status of [301, 302]) {
      const post = await follow('POST', status)
      assert.equal(post?.method, 'GET')
      assert.equal(post?.headers['content-length'], undefined)
      const put = await follow('PUT', status)
      assert.equal(put?.method, 'PUT')
      assert.equal(put?.headers['content-type'], 'application/json')
      assert.equal(put?.headers['content-length'], '7')
    }
  })
})

describe('content-type defaults + canary readback', () => {
  test('a body sent without a Content-Type gets none invented, JSON text included', async () => {
    const broker = new RequestBroker({ transportConfig: { http2: false } })
    seen.length = 0
    await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: 'POST',
        pathAndQuery: '/raw',
        body: 'a=1&b=2',
      },
      grantFor(true),
      signal(),
    )
    await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: 'POST',
        pathAndQuery: '/json',
        body: '{"a":1}',
      },
      grantFor(true),
      signal(),
    )
    assert.equal(seen.find(s => s.path === '/raw')?.headers['content-type'], undefined)
    assert.equal(seen.find(s => s.path === '/json')?.headers['content-type'], undefined)
  })

  test('JKU canary guard accepts /c/ and /r/<token>(.json) readback paths only', () => {
    const token = `kovo-canary-${'a'.repeat(32)}`
    const check = (url: string): string | null => {
      try {
        assertJkuCanaryUrlAllowed(url, { localLab: true }, undefined, reason => {
          throw new Error(reason)
        })
        return null
      } catch (err) {
        return (err as Error).message
      }
    }
    assert.equal(check(`http://127.0.0.1:9/c/${token}`), null)
    assert.equal(check(`http://127.0.0.1:9/r/${token}`), null)
    assert.equal(check(`http://127.0.0.1:9/r/${token}.json`), null)
    assert.match(check(`http://127.0.0.1:9/x/${token}`) ?? '', /CanaryBroker endpoint/)
    assert.match(check(`http://127.0.0.1:9/r/${token}.xml`) ?? '', /CanaryBroker endpoint/)
    assert.match(check(`http://127.0.0.1:9/r/${token}/extra`) ?? '', /CanaryBroker endpoint/)
  })
})

test('session-refresh retry reuses the admitted request: consuming admission runs once', async t => {
  let token = 'stale_token_123456'
  let reauthCalls = 0
  let wireHits = 0
  const app = createServer((req, res) => {
    wireHits += 1
    const fresh = reauthCalls > 0 && req.headers.authorization === `Bearer ${token}`
    const challenge = fresh ? {} : { 'www-authenticate': 'Bearer error="invalid_token"' }
    res.writeHead(fresh ? 200 : 403, { 'content-type': 'application/json', ...challenge })
    res.end(fresh ? '{"ok":true}' : '{"error":"forbidden"}')
  })
  app.listen(0, '127.0.0.1')
  await once(app, 'listening')
  const appOrigin = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
  t.after(async () => {
    app.closeAllConnections()
    await new Promise<void>(resolve => app.close(() => resolve()))
  })

  const admits: boolean[] = []
  class CountingEngine extends RequestAdmissionEngine {
    override admit(...args: Parameters<RequestAdmissionEngine['admit']>) {
      admits.push(args[2]?.evaluateConsumingHooks !== false)
      return super.admit(...args)
    }
  }
  const persona: ResolvedPersona = {
    id: 'persona-member_a',
    handle: 'member_a',
    roleLabel: 'member:tenant-a',
    originAllowlist: [appOrigin],
    authKind: 'login',
    headerName: 'Authorization',
    secret: 'pw',
    canaryMarkers: [],
    loginConfig: { adapter: 'json', loginUrl: `${appOrigin}/signin` },
    session: { headerType: 'bearer', value: token, adapterUsed: 'json' },
  }
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    admissionEngine: new CountingEngine(),
    reauth: async () => {
      reauthCalls += 1
      token = `fresh_token_${reauthCalls}_abcdef`
      persona.session = {
        headerType: 'bearer',
        value: token,
        adapterUsed: 'json',
        updatedAt: Date.now(),
      }
      return { kind: 'refreshed' } as const
    },
  })
  t.after(() => broker.closeTransport())
  const grant: Grant = {
    ...grantFor(true, 1),
    tier: 2,
    ...{
      origin: appOrigin,
      canRead: o => o === appOrigin,
      personas: new Map([[persona.handle, persona]]),
    },
  }
  const res = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: appOrigin,
      method: 'GET',
      pathAndQuery: '/data',
      persona: persona.handle,
    },
    grant,
    signal(),
  )
  assert.equal(res.status, 200)
  assert.equal(reauthCalls, 1)
  assert.equal(wireHits, 2, 'the retry still reaches the wire with refreshed credentials')
  assert.equal(
    admits.filter(Boolean).length,
    1,
    'consuming admission (budget/approval) is charged exactly once',
  )
  assert.equal(
    admits.length,
    2,
    'one static pre-flight + one consuming admit; the retry re-admits nothing',
  )
})
