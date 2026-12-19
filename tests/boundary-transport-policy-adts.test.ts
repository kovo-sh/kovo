/**
 * Boundary request-shape readers take the shared case-insensitive `HeaderBag` plane: an absent (`null`) bag reads
 * exactly like an omitted one, display-case names classify like lowercase ones, and the proxied HTTP/1.1 route adds
 * nothing beyond its closed `proxy-authorization` slot.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { isFrameworkRpcPost } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import {
  detectMultipartRequest,
  detectNonOverridableEscalationReason,
  detectRouteStructuralEscalationReason,
  hasCompressedContentEncoding,
} from '../src/server/boundary/transport/approval-judge-request-shape.ts'
import { computeHostApprovalRiskFloor } from '../src/server/boundary/transport/approval-judge.ts'
import {
  classifyRequestMutation,
  inspectJsonRpcPayload,
} from '../src/server/boundary/transport/request-admission-mutation.ts'
import { h2Headers } from '../src/server/boundary/transport/transport-h2.ts'
import {
  buildProxyHttp1Headers,
  openProxyHttp1Route,
} from '../src/server/boundary/transport/transport-proxy-h1.ts'
import { TransportConfigError } from '../src/server/boundary/transport/transport-config.ts'
import { resolveTransportConfig } from '../src/server/boundary/transport/transport.ts'

const JSON_RPC_BODY = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'items.remove', params: {} })

describe('approval request-shape readers over HeaderBag', () => {
  test('a null header bag classifies exactly like an omitted one', () => {
    assert.equal(detectMultipartRequest({ headers: null }), 'none')
    assert.equal(hasCompressedContentEncoding(null), false)
    assert.equal(detectNonOverridableEscalationReason({ method: 'POST', headers: null }), null)
    assert.equal(detectRouteStructuralEscalationReason({ method: 'POST', headers: null }), null)
    const floor = (headers: Readonly<Record<string, string>> | null | undefined) =>
      computeHostApprovalRiskFloor({
        method: 'POST',
        pathAndQuery: '/items',
        headers,
        mutationKind: 'http_mutation',
      })
    assert.equal(floor(null), floor(undefined))
  })

  test('display-case framing and override headers still escalate', () => {
    assert.equal(
      detectMultipartRequest({ headers: { 'Content-Type': 'multipart/form-data' } }),
      'malformed_multipart',
    )
    assert.equal(hasCompressedContentEncoding({ 'Content-Encoding': 'gzip' }), true)
    assert.notEqual(
      detectRouteStructuralEscalationReason({
        method: 'POST',
        headers: { 'X-HTTP-Method-Override': 'DELETE' },
      }),
      null,
    )
  })
})

describe('request-admission mutation readers over HeaderBag', () => {
  test('null headers inspect and classify like omitted headers', () => {
    assert.deepEqual(
      inspectJsonRpcPayload(JSON_RPC_BODY, null),
      inspectJsonRpcPayload(JSON_RPC_BODY, undefined),
    )
    const input = { method: 'POST', pathAndQuery: '/rpc', body: JSON_RPC_BODY }
    assert.deepEqual(
      classifyRequestMutation({ ...input, headers: null }),
      classifyRequestMutation(input),
    )
  })
})

describe('browser request policy over HeaderBag', () => {
  test('framework RPC detection is unchanged by a null header bag', () => {
    const url = new URL('https://app.test/rpc')
    const base = { method: 'POST', url, body: JSON_RPC_BODY }
    assert.equal(isFrameworkRpcPost({ ...base, headers: null }), isFrameworkRpcPost(base))
  })
})

describe('transport header blocks', () => {
  test('h2Headers emits the pseudo-header block from an absent caller bag', () => {
    const wire = h2Headers(new URL('https://t.test/a?b=1'), 'GET', null)
    assert.equal(wire[':method'], 'GET')
    assert.equal(wire[':path'], '/a?b=1')
    assert.equal(wire[':authority'], 't.test')
  })

  test('proxied HTTP/1.1 headers fill defaults from an absent caller bag', () => {
    const headers = buildProxyHttp1Headers(resolveTransportConfig({}), { headers: null })
    assert.equal(typeof headers['user-agent'], 'string')
    assert.equal(headers['content-length'], undefined)
  })

  test('a plain-HTTP proxy route writes only Host and the proxy-authorization slot', async () => {
    const headers: { host?: string } = {}
    const route = await openProxyHttp1Route(
      new URL('http://target.test:8080/x'),
      { address: '127.0.0.1', family: 4 },
      AbortSignal.timeout(5_000),
      { protocol: 'http:', host: '127.0.0.1', port: 3128, authorization: 'Basic dTpw' },
      { rejectUnauthorized: true, mtls: undefined },
      headers,
    )
    assert.deepEqual(headers, { host: 'target.test:8080' })
    assert.deepEqual(Object.keys(route.extraHeaders), ['proxy-authorization'])
    assert.equal(route.socket, undefined)
  })
})

describe('proxied HTTP/1.1 route over an https: egress proxy', () => {
  test('the proxy hop is TLS-wrapped: no cleartext CONNECT or Proxy-Authorization reaches the wire', async () => {
    const received: Buffer[] = []
    // Raw bytes off the accepted socket, before any HTTP parsing: a cleartext CONNECT would show up verbatim.
    const server = createServer()
    server.on('connection', sock => {
      sock.once('data', (chunk: Buffer) => {
        received.push(chunk)
        sock.destroy()
      })
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const { port } = server.address() as AddressInfo
    try {
      await assert.rejects(
        openProxyHttp1Route(
          new URL('https://target.test/x'),
          { address: '127.0.0.1', family: 4 },
          AbortSignal.timeout(5_000),
          { protocol: 'https:', host: '127.0.0.1', port, authorization: 'Basic c2VjcmV0OnB3' },
          { rejectUnauthorized: true, mtls: undefined },
          {},
        ),
      )
    } finally {
      server.closeAllConnections()
      server.close()
    }
    const first = Buffer.concat(received)
    // TLS record header: handshake (0x16), major version 3 — a ClientHello, not an HTTP request line.
    assert.equal(first[0], 0x16)
    assert.equal(first[1], 0x03)
    assert.equal(first.includes('CONNECT'), false)
    assert.equal(first.includes('Basic c2VjcmV0OnB3'), false)
  })

  test('an https: proxy with a plain-HTTP target fails closed before any socket opens', async () => {
    let connections = 0
    const server = createServer()
    server.on('connection', sock => {
      connections += 1
      sock.destroy()
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const { port } = server.address() as AddressInfo
    try {
      await assert.rejects(
        openProxyHttp1Route(
          new URL('http://target.test/x'),
          { address: '127.0.0.1', family: 4 },
          AbortSignal.timeout(5_000),
          { protocol: 'https:', host: '127.0.0.1', port, authorization: 'Basic c2VjcmV0OnB3' },
          { rejectUnauthorized: true, mtls: undefined },
          {},
        ),
        TransportConfigError,
      )
    } finally {
      server.closeAllConnections()
      server.close()
    }
    assert.equal(connections, 0)
  })
})
