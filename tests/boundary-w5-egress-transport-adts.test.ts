/**
 * Header-plane ADTs for the egress dial, the loopback proxy error writers and the broker's outbound scrub: each reads
 * the shared read-only `HeaderBag` (`null` / `undefined` = absent) instead of a raw `Record<string, string>`. The
 * scanner pin keeps the burned primitive-debt shapes gone.
 *
 * Defensive QA verification only: fake transports, no network.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { PassThrough } from 'node:stream'
import { test } from 'node:test'

import { scanSource } from '../scripts/check-adt-primitive-debt.mts'
import { requestPinnedHttp1 } from '../src/server/boundary/egress/gateway-http1.ts'
import {
  writeConnectError,
  writeProxyErrorResponse,
} from '../src/server/boundary/egress/gateway-loopback-handlers.ts'
import type { EgressGatewayHost } from '../src/server/boundary/egress/gateway-types.ts'
import { scrubOutboundRequestPlane } from '../src/server/boundary/transport/broker-exchange-stages.ts'
import { buildWireCredentialProvenance } from '../src/server/boundary/transport/broker-types.ts'

function captureDialHeaders(): { host: EgressGatewayHost; sent: Array<Record<string, string>> } {
  const sent: Array<Record<string, string>> = []
  const request = (options: { headers: Record<string, string> }) => {
    sent.push(options.headers)
    return {}
  }
  const host = { httpRequest: request, httpsRequest: request } as unknown as EgressGatewayHost
  return { host, sent }
}

const dialOf = (headers: Parameters<typeof requestPinnedHttp1>[1]['headers'], body?: Buffer) => ({
  url: new URL('http://lab.dial.example:8080/items?x=1'),
  hostname: 'lab.dial.example',
  addresses: [{ address: '127.0.0.1', family: 4 as const }],
  method: 'POST',
  headers,
  body,
  timeoutMs: 1000,
  rejectUnauthorized: true,
})

test('pinned HTTP/1.1 dial treats an absent header plane as empty and still frames host + content-length', () => {
  const { host, sent } = captureDialHeaders()
  requestPinnedHttp1(host, dialOf(null, Buffer.from('abc')), () => {})
  requestPinnedHttp1(host, dialOf(undefined), () => {})
  assert.deepEqual(sent[0], { host: 'lab.dial.example:8080', 'content-length': '3' })
  assert.deepEqual(sent[1], { host: 'lab.dial.example:8080' })
})

test('pinned HTTP/1.1 dial copies the caller plane without mutating it; any-case host / length win', () => {
  const { host, sent } = captureDialHeaders()
  const caller = Object.freeze({
    Host: 'pinned.example',
    'Content-Length': '9',
    accept: 'text/plain',
  })
  requestPinnedHttp1(host, dialOf(caller, Buffer.from('abc')), () => {})
  assert.deepEqual(sent[0], { Host: 'pinned.example', 'Content-Length': '9', accept: 'text/plain' })
  assert.notEqual(sent[0], caller)
})

function fakeResponse(): { res: ServerResponse; written: Array<Record<string, string>> } {
  const written: Array<Record<string, string>> = []
  const res = {
    headersSent: false,
    writeHead: (_status: number, headers: Record<string, string>) => written.push(headers),
    end: () => {},
    destroy: () => {},
  } as unknown as ServerResponse
  return { res, written }
}

test('proxy error response merges an optional header plane over the deny headers', () => {
  const bare = fakeResponse()
  writeProxyErrorResponse(bare.res, 403, 'scope_denied', 'Egress denied.')
  assert.equal(bare.written[0]?.['x-kovo-egress-denied'], 'scope_denied')
  assert.equal(Object.keys(bare.written[0] ?? {}).length, 3)
  const challenged = fakeResponse()
  writeProxyErrorResponse(challenged.res, 407, 'proxy_auth_required', 'auth', {
    'proxy-authenticate': 'Basic realm="kovo"',
  })
  assert.equal(challenged.written[0]?.['proxy-authenticate'], 'Basic realm="kovo"')
})

async function connectErrorText(extra?: Parameters<typeof writeConnectError>[4]): Promise<string> {
  const socket = new PassThrough()
  const chunks: Buffer[] = []
  socket.on('data', (c: Buffer) => chunks.push(c))
  const ended = new Promise(resolve => socket.on('end', resolve))
  writeConnectError(socket, 407, 'Proxy Authentication Required', 'proxy_auth_required', extra)
  await ended
  return Buffer.concat(chunks).toString('latin1')
}

test('CONNECT error writes one line per header-plane entry; an absent plane adds none', async () => {
  const bare = await connectErrorText()
  assert.equal(
    bare,
    'HTTP/1.1 407 Proxy Authentication Required\r\nX-Kovo-Egress-Denied: proxy_auth_required\r\n' +
      'Connection: close\r\n\r\n',
  )
  const challenged = await connectErrorText({ 'Proxy-Authenticate': 'Basic realm="kovo"' })
  assert.match(
    challenged,
    /\r\nProxy-Authenticate: Basic realm="kovo"\r\nConnection: close\r\n\r\n$/,
  )
})

test('outbound scrub reads an absent header plane as an empty, unfolded plane', () => {
  const provenance = buildWireCredentialProvenance({
    outboundHeaders: {},
    vaultHeaderNames: [],
    vaultCookieNames: [],
    jarCookieNames: [],
    mergedCookieNames: [],
    personaHandle: null,
    session: null,
    authMutated: false,
  })
  const input = {
    effectiveSecrets: [],
    injectedCsrfHeaderName: undefined,
    personaHandle: null,
    provenance,
  }
  const absent = scrubOutboundRequestPlane({ ...input, outboundHeaders: null })
  const empty = scrubOutboundRequestPlane({ ...input, outboundHeaders: {} })
  assert.deepEqual(absent.headers, {})
  assert.equal(typeof absent.credentialFingerprint, 'string')
  assert.equal(absent.credentialFingerprint, empty.credentialFingerprint)
  const folded = scrubOutboundRequestPlane({
    ...input,
    outboundHeaders: { Accept: 'a', accept: 'b' },
  })
  assert.equal(folded.credentialFingerprint, null)
})

test('scanner pin: burned egress / transport header records stay ADT-typed', () => {
  const burned: Record<string, readonly string[]> = {
    'src/server/boundary/egress/gateway-http1.ts': ['PinnedHttp1Dial.headers'],
    'src/server/boundary/egress/gateway-loopback-handlers.ts': [
      'writeProxyErrorResponse(extraHeaders)',
      'writeConnectError(extraHeaders)',
    ],
    'src/server/boundary/transport/broker-exchange-stages.ts': [
      'scrubOutboundRequestPlane(outboundHeaders)',
    ],
  }
  for (const [rel, symbols] of Object.entries(burned)) {
    const hits = new Set(scanSource(rel, readFileSync(rel, 'utf8')).map(h => h.symbol))
    for (const symbol of symbols)
      assert.ok(!hits.has(symbol), `${rel}: ${symbol} regressed to a raw header record`)
  }
})
