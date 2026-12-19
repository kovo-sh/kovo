/**
 * Wave-9b transport ADTs: Layer-1 request headers leave the builders as the branded `ProfiledRequestHeaders` section
 * (one shared defaults minter for HTTP/2 and proxied HTTP/1.1), response token discovery reads the `HeaderBag` plane
 * case-insensitively, and the approval / transport option header fields are typed header planes. The scanner pin keeps
 * the burned shapes gone.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { scanSource } from '../scripts/check-adt-primitive-debt.mts'
import { extractCandidateEphemeralTokens } from '../src/server/boundary/transport/broker-ephemeral-tokens.ts'
import { resolveTransportConfig } from '../src/server/boundary/transport/transport.ts'
import { defaultUserAgent } from '../src/server/boundary/transport/transport-config.ts'
import {
  buildH2RequestHeaders,
  withTransportDefaultHeaders,
} from '../src/server/boundary/transport/transport-h2.ts'
import { buildProxyHttp1Headers } from '../src/server/boundary/transport/transport-proxy-h1.ts'

const TOKEN = 'abcdefghijklmnopqrstuvwxyz0123456789'

test('ephemeral token discovery digests every response header leaf off the header plane', () => {
  const tokens = (h: Parameters<typeof extractCandidateEphemeralTokens>[0]) =>
    extractCandidateEphemeralTokens(h, '', '').tokens
  assert.deepEqual(tokens({ Authorization: `Bearer ${TOKEN}` }), [TOKEN])
  assert.deepEqual(tokens({ 'X-Auth-Token': ` ${TOKEN} ` }), [TOKEN])
  assert.deepEqual(tokens(null), [])
  assert.deepEqual(tokens(undefined), [])
  // No carrier-name list: any header's token68 leaf is a candidate; a non-token68 value never is.
  assert.deepEqual(tokens({ 'X-Trace': `Bearer ${TOKEN}` }), [TOKEN])
  assert.deepEqual(tokens({ 'X-Trace': 'two words here and more' }), [])
})

test('one defaults minter: caller values win, gaps get the transport defaults, the input is never mutated', () => {
  const input = { accept: 'text/plain' }
  const minted = withTransportDefaultHeaders(input)
  assert.deepEqual(input, { accept: 'text/plain' })
  assert.equal(minted.accept, 'text/plain')
  assert.equal(minted['user-agent'], defaultUserAgent)
  assert.equal(minted['accept-encoding'], 'gzip, deflate, br')
  assert.deepEqual(Object.keys(withTransportDefaultHeaders(null)).sort(), [
    'accept',
    'accept-encoding',
    'user-agent',
  ])
})

test('HTTP/2 and proxied HTTP/1.1 sections carry identical defaults; only H1 adds body framing', () => {
  const config = resolveTransportConfig({})
  const h2 = buildH2RequestHeaders(config, { headers: { 'X-A': '1' }, body: '{}' })
  const h1 = buildProxyHttp1Headers(config, { headers: { 'x-a': '1' }, body: '{}' })
  const { 'content-length': framing, ...h1Rest } = h1
  assert.equal(framing, '2')
  assert.deepEqual({ ...h2 }, h1Rest)
  assert.equal(h2['content-length'], undefined)
  const bare = buildProxyHttp1Headers(config, { headers: null })
  assert.equal(bare['user-agent'], defaultUserAgent)
  assert.equal(bare['content-length'], undefined)
})

test('scanner pin: burned wave-9b transport / approval shapes stay ADT-typed', () => {
  const T = 'src/server/boundary/transport'
  const burned: Record<string, readonly string[]> = {
    [`${T}/approval-judge-state-change.ts`]: ['StateChangeApprovalContext.headers'],
    [`${T}/approval-judge-types.ts`]: ['ApprovalRequestFacts.headers'],
    [`${T}/broker-ephemeral-tokens.ts`]: ['extractCandidateEphemeralTokens(rawHeaders)'],
    [`${T}/transport-h2.ts`]: ['buildH2RequestHeaders()'],
    [`${T}/transport-proxy-h1.ts`]: ['buildProxyHttp1Headers()'],
    [`${T}/transport.ts`]: ['HttpTransportOptions.headers'],
  }
  for (const [rel, symbols] of Object.entries(burned)) {
    const hits = scanSource(rel, readFileSync(rel, 'utf8'))
    for (const symbol of symbols)
      assert.ok(
        !hits.some(h => h.symbol === symbol),
        `${rel}: ${symbol} regressed to a primitive shape`,
      )
    assert.deepEqual(hits, [], `${rel}: no primitive-debt hits remain`)
  }
})
