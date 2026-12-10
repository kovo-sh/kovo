/**
 * Blindspot Audit #4 (P1-5, P2-1, P2-3, P2-4): local-lab DNS-rebind containment, pinned-IP proxy authorities,
 * real-port broker validation (Docker control endpoint deny), and port-443-only host asset patterns.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { connect } from 'node:net'
import { test } from 'node:test'
import {
  isInteractiveConnectPortAllowed,
  isInteractiveTargetOrigin,
  withInteractiveOperatorGrant,
} from '../src/server/boundary/auth/browser-session-auth-origins.ts'
import type { InteractiveCaptureOriginPolicy } from '../src/server/boundary/auth/browser-session-auth-origins.ts'
import {
  classifyInteractiveCapturedOrigins,
  evaluateInteractiveCaptureOrigin,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import { isAssetOriginAllowed } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { EgressDeniedError, resolveAndValidateHost } from '../src/server/boundary/egress/gateway.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { TransportConfigError } from '../src/server/boundary/transport/transport-config.ts'
import { httpProxyTunnel, openStream } from '../src/server/boundary/transport/transport-socket.ts'
import { resolveTransportConfig } from '../src/server/boundary/transport/transport.ts'
import { withEnv } from './helpers/with-env.ts'

const resolveTo = (address: string) => async () => [address]

async function deniedCode(promise: Promise<unknown>): Promise<string | null> {
  try {
    await promise
    return null
  } catch (err) {
    assert.ok(err instanceof EgressDeniedError, String(err))
    return err.code
  }
}

test('P1-5 gateway: local-lab admits non-public dials only for literals or explicitly granted origins', async () => {
  const lab = { allowLocalLab: true }
  // Arbitrary third-party names rebinding to loopback/LAN are refused even under local-lab.
  assert.equal(
    await deniedCode(
      resolveAndValidateHost('http://rebind.attacker.test:6379/', {
        ...lab,
        resolveHost: resolveTo('127.0.0.1'),
      }),
    ),
    'loopback_blocked',
  )
  assert.equal(
    await deniedCode(
      resolveAndValidateHost('https://cdn.attacker.test/', {
        ...lab,
        resolveHost: resolveTo('10.0.0.7'),
      }),
    ),
    'private_ip_blocked',
  )
  // Explicit grants: the exact origin callback or allowedOrigins entry (never a sibling port).
  const granted = { ...lab, allowLocalLabOrigin: (o: string) => o === 'http://app.lab:3000' }
  assert.equal(
    await deniedCode(
      resolveAndValidateHost('http://app.lab:3000/', {
        ...granted,
        resolveHost: resolveTo('172.18.0.4'),
      }),
    ),
    null,
  )
  assert.equal(
    await deniedCode(
      resolveAndValidateHost('http://app.lab:5432/', {
        ...granted,
        resolveHost: resolveTo('172.18.0.4'),
      }),
    ),
    'private_ip_blocked',
  )
  const allowlisted = {
    ...lab,
    allowedOrigins: ['http://app.lab:3000'],
    resolveHost: resolveTo('127.0.0.1'),
  }
  assert.equal(await deniedCode(resolveAndValidateHost('http://app.lab:3000/', allowlisted)), null)
  // IP literals and `localhost` carry no DNS to rebind: local-lab keeps admitting them.
  assert.equal(
    await deniedCode(
      resolveAndValidateHost('http://127.0.0.1:3000/', {
        ...lab,
        resolveHost: resolveTo('127.0.0.1'),
      }),
    ),
    null,
  )
  assert.equal(
    await deniedCode(
      resolveAndValidateHost('http://localhost:3000/', {
        ...lab,
        resolveHost: resolveTo('127.0.0.1'),
      }),
    ),
    null,
  )
  // Public names still resolve publicly without any grant.
  assert.equal(
    await deniedCode(
      resolveAndValidateHost('https://cdn.example.test/', {
        ...lab,
        resolveHost: resolveTo('93.184.216.34'),
      }),
    ),
    null,
  )
})

test('P1-5 interactive capture: local addresses + plaintext only on target origins; CONNECT to target ports + 443', () => {
  const policy = {
    allowLocalLab: true,
    targetOrigins: ['http://127.0.0.1:3000'],
    scopePolicy: undefined,
  }
  const verdict = (raw: string) => {
    const url = new URL(raw)
    return evaluateInteractiveCaptureOrigin(policy, url.origin, 'GET', url).allowed
  }
  assert.equal(verdict('http://127.0.0.1:3000/login'), true)
  assert.equal(
    verdict('https://accounts.example.test/oauth'),
    true,
    'public HTTPS SSO stays reachable',
  )
  assert.equal(verdict('http://127.0.0.1:6379/'), false, 'sibling localhost port')
  assert.equal(verdict('https://127.0.0.1:8443/'), false, 'non-target loopback literal')
  assert.equal(verdict('https://192.168.1.20/'), false, 'non-target LAN literal')
  assert.equal(verdict('http://cdn.example.test/x.js'), false, 'plaintext to a non-target origin')
  assert.equal(isInteractiveTargetOrigin(policy, 'http://127.0.0.1:3000'), true)
  assert.equal(isInteractiveTargetOrigin(policy, 'http://127.0.0.1:3001'), false)

  assert.equal(isInteractiveConnectPortAllowed(policy, 3000, '127.0.0.1'), true)
  assert.equal(isInteractiveConnectPortAllowed(policy, 443, 'accounts.example.test'), true)
  assert.equal(isInteractiveConnectPortAllowed(policy, 6379, '127.0.0.1'), false)
  assert.equal(isInteractiveConnectPortAllowed(policy, 2375, 'rebind.attacker.test'), false)
  const publicPolicy = {
    allowLocalLab: false,
    targetOrigins: ['https://app.example.test'],
    scopePolicy: undefined,
  }
  assert.equal(isInteractiveConnectPortAllowed(publicPolicy, 3000, 'app.example.test'), false)
})

test('interactive capture: an operator-typed IdP hop (same host, other port) is granted and stays an IdP origin', () => {
  const app = 'http://127.0.0.1:3000'
  const idp = 'http://127.0.0.1:4100'
  const policy: InteractiveCaptureOriginPolicy = {
    allowLocalLab: true,
    targetOrigins: [app],
    scopePolicy: undefined,
  }
  const verdict = (p: InteractiveCaptureOriginPolicy, raw: string) => {
    const url = new URL(raw)
    return evaluateInteractiveCaptureOrigin(p, url.origin, 'GET', url).allowed
  }
  assert.equal(verdict(policy, `${idp}/authorize`), false, 'ungranted local IdP origin is refused')
  const granted = withInteractiveOperatorGrant(policy, idp)
  assert.equal(
    verdict(granted, `${idp}/authorize`),
    true,
    'operator navigation grants the IdP origin',
  )
  assert.equal(verdict(granted, 'http://127.0.0.1:6379/'), false, 'other local ports stay refused')
  assert.deepEqual(policy.targetOrigins, [app], 'grant never mutates the base policy')
  assert.equal(withInteractiveOperatorGrant(granted, idp), granted, 'repeat grant is idempotent')

  const meta = classifyInteractiveCapturedOrigins({
    targetOrigin: app,
    initialAllowedOrigins: [app],
    finalUrl: `${app}/dashboard`,
    visitedDocOrigins: new Set([app, idp]),
    observedRequestOrigins: new Set([idp]),
    allowLocalLab: true,
  })
  assert.deepEqual(meta.capturedAppOrigins, [app])
  assert.deepEqual(meta.capturedIdpOrigins, [idp])
})

/** First request line a loopback HTTP proxy receives (it answers every CONNECT with 403). */
async function captureFirstLine(run: (port: number) => Promise<unknown>): Promise<string> {
  let firstLine = ''
  const server = createServer()
  server.on('connect', (req, socket) => {
    firstLine = `${req.method} ${req.url} HTTP/${req.httpVersion}`
    socket.end('HTTP/1.1 403 Forbidden\r\n\r\n')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const { port } = server.address() as { port: number }
  try {
    await run(port).catch(() => undefined)
  } finally {
    server.closeAllConnections()
    server.close()
  }
  return firstLine
}

test('P2-1 transport: HTTP CONNECT names the pinned IP (IPv6 bracketed) and socks5h is refused', async () => {
  const proxyAt = (port: number) => ({ protocol: 'http:' as const, host: '127.0.0.1', port })
  const v4 = await captureFirstLine(port =>
    openStream(
      new URL('https://app.example.test/'),
      { address: '93.184.216.34', family: 4 },
      AbortSignal.timeout(2_000),
      {
        rejectUnauthorized: true,
        proxy: proxyAt(port),
      },
    ),
  )
  assert.equal(v4, 'CONNECT 93.184.216.34:443 HTTP/1.1')
  const v6 = await captureFirstLine(async port => {
    const socket = connect({ host: '127.0.0.1', port })
    await once(socket, 'connect')
    return httpProxyTunnel(
      socket,
      { address: '2001:db8::1', port: 8443 },
      proxyAt(port),
      AbortSignal.timeout(2_000),
    )
  })
  assert.equal(v6, 'CONNECT [2001:db8::1]:8443 HTTP/1.1')
  assert.throws(
    () => resolveTransportConfig({ KOVO_EGRESS_PROXY: 'socks5h://proxy.example.test:1080' }),
    TransportConfigError,
  )
})

test('P2-3 broker: validation uses the real scheme + port, so Docker control endpoints are refused', async t => {
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
    t.after(() => broker.closeTransport())
    const grant: Grant = { tier: 3, allowLocalLab: true, canRead: () => true, audit: () => {} }
    for (const origin of ['http://127.0.0.1:2375', 'http://docker-proxy:2375']) {
      await assert.rejects(
        broker.executeHttp(
          { origin, method: 'GET', pathAndQuery: '/containers/json' },
          grant,
          AbortSignal.timeout(3_000),
        ),
        (err: unknown) => err instanceof BrokerDenied,
        origin,
      )
    }
  })
})

test('P2-4 asset scope: host-only patterns match port 443 only and never grant loopback/private', () => {
  const scope = {
    origins: [
      'cdn.example.test',
      '*.static.example.test',
      '127.0.0.1',
      'localhost',
      '10.0.0.5:8080',
    ],
  }
  assert.equal(isAssetOriginAllowed('https://cdn.example.test', scope), true)
  assert.equal(isAssetOriginAllowed('https://cdn.example.test:8443', scope), false)
  assert.equal(isAssetOriginAllowed('http://cdn.example.test', scope), false)
  assert.equal(isAssetOriginAllowed('https://a.static.example.test', scope), true)
  assert.equal(isAssetOriginAllowed('https://a.static.example.test:6379', scope), false)
  assert.equal(isAssetOriginAllowed('https://127.0.0.1', scope), false)
  assert.equal(isAssetOriginAllowed('http://127.0.0.1:6379', scope), false)
  assert.equal(isAssetOriginAllowed('https://localhost', scope), false)
  assert.equal(isAssetOriginAllowed('http://10.0.0.5:8080', scope), false)
  assert.equal(
    isAssetOriginAllowed('https://cdn.example.test', { origins: ['https://cdn.example.test'] }),
    true,
  )
})
