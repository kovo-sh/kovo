/**
 * W2A-4b Bucket-A wire/protocol constant dedup: every deduplicated or derived table keeps the exact membership of the
 * literal it replaced (pinned verbatim from the pre-dedup base), and the shared copies stay single-sourced.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { RESERVED_PROTO_KEYS } from '../src/server/core/js/proto-keys.ts'
import {
  RFC_CREDENTIAL_HEADERS,
  RFC_REQUEST_CREDENTIAL_HEADERS,
} from '../src/server/core/http/credential-headers.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { createKernelEnv } from '../src/server/kernel/spi.ts'
import { SIMPLE_MEDIA } from '../src/server/kernel/support/fetch-cors-safelist.ts'
import { URL_ATTRS } from '../src/server/kernel/support/object-binding-controls.ts'
import {
  PROTO_KEYS,
  normalizeExchangeOrigin,
} from '../src/server/kernel/support/v8-family-evidence.ts'
import {
  AUTH_HDRS,
  BOOLEAN_VOLATILE_HEADERS,
} from '../src/server/proof-kernel/boolean-differential.ts'
import { TRIVIAL_VALUES } from '../src/server/proof-kernel/owner-binding.ts'
import { TRANSPORT_HEADERS } from '../src/server/proof-kernel/reflection.ts'

const sorted = (xs: Iterable<string>): string[] => [...xs].sort()
const src = (rel: string): string => readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8')

test('PROTO_KEYS: zero kernel copies, the host RESERVED_PROTO_KEYS itself, set-equal to the removed literals', () => {
  const base = ['__proto__', 'constructor', 'prototype']
  assert.deepEqual(sorted(PROTO_KEYS), sorted(base))
  assert.equal(PROTO_KEYS, RESERVED_PROTO_KEYS)
  for (const rel of [
    'src/server/kernel/spi.ts',
    'src/server/kernel/oracles/signed-url-upload-policy.ts',
    'src/server/kernel/oracles/protocol-state-helpers.ts',
    'src/server/kernel/support/key-address-planes.ts',
    'src/server/kernel/support/v8-family-evidence.ts',
  ])
    assert.equal(src(rel).split("'__proto__'").length - 1, 0, rel)
})

test('spi createKernelEnv still rejects exactly the prototype keys as metadata', () => {
  for (const key of PROTO_KEYS) {
    const metadata = JSON.parse(`{${JSON.stringify(key)}:"v"}`) as Record<string, string>
    assert.throws(() => createKernelEnv({ seed: 's', metadata }), /forbidden metadata key/)
  }
  const env = createKernelEnv({ seed: 's', metadata: { proto: 'v', constructors: 'w' } })
  assert.deepEqual({ ...env.metadata }, { proto: 'v', constructors: 'w' })
})

test('header-contract form enctypes are SIMPLE_MEDIA with the removed FORM_ENCTYPES membership', () => {
  const base = ['application/x-www-form-urlencoded', 'multipart/form-data', 'text/plain']
  assert.deepEqual(sorted(SIMPLE_MEDIA), sorted(base))
  assert.ok(!src('src/server/kernel/oracles/header-contract.ts').includes('FORM_ENCTYPES'))
})

test('URL_ATTRS: one kernel copy with the removed bracket literal membership', () => {
  assert.deepEqual(sorted(URL_ATTRS), sorted(['href', 'action', 'src', 'formaction']))
  assert.ok(!/const URL_ATTRS\b/.test(src('src/server/kernel/support/object-binding-bracket.ts')))
})

test('ORIGIN_SCHEMES: kernel origin normalization accepts exactly the schemes the host canonical origin accepts', () => {
  const schemes = [
    'http:',
    'https:',
    'ws:',
    'wss:',
    'ftp:',
    'file:',
    'data:',
    'blob:',
    'javascript:',
    'gopher:',
  ]
  for (const scheme of schemes) {
    const raw = `${scheme}//app-a.example:8443/p?q=1`
    const kernel = normalizeExchangeOrigin({ origin: raw })
    const host = toCanonicalOrigin(raw)
    const tupleScheme = ['http:', 'https:', 'ws:', 'wss:'].includes(scheme)
    assert.equal(kernel !== '' && kernel !== null, tupleScheme, `kernel ${scheme}`)
    assert.equal(host !== null, tupleScheme, `host ${scheme}`)
    if (tupleScheme) assert.equal(kernel, host)
  }
})

test('BOOLEAN_VOLATILE_HEADERS derived from credential-headers keeps the base literal membership', () => {
  const base = [
    'authorization',
    'cookie',
    'proxy-authorization',
    'x-request-id',
    'x-correlation-id',
    'x-trace-id',
    'traceparent',
    'tracestate',
    'date',
    'set-cookie',
  ]
  assert.deepEqual(sorted(BOOLEAN_VOLATILE_HEADERS), sorted(base))
  assert.equal(BOOLEAN_VOLATILE_HEADERS.size, base.length)
})

test('AUTH_HDRS keeps the exact base literal membership', () => {
  const base = ['authorization', 'cookie', 'proxy-authorization', 'x-api-key']
  assert.deepEqual(sorted(AUTH_HDRS), sorted(base))
  assert.equal(AUTH_HDRS.size, base.length)
  assert.deepEqual(sorted([...RFC_REQUEST_CREDENTIAL_HEADERS, 'x-api-key']), sorted(base))
  assert.deepEqual(
    sorted(RFC_CREDENTIAL_HEADERS),
    sorted(['authorization', 'proxy-authorization', 'cookie', 'set-cookie']),
  )
})

test('TRIVIAL_VALUES and TRANSPORT_HEADERS keep membership and carry a wire-grammar citation tag', () => {
  assert.deepEqual(sorted(TRIVIAL_VALUES), sorted(['', '0', 'null', 'true', 'false', 'undefined']))
  const transportBase = [
    ...[
      'accept',
      'accept-encoding',
      'accept-language',
      'content-type',
      'content-length',
      'user-agent',
      'host',
    ],
    ...[
      'origin',
      'referer',
      'connection',
      'cache-control',
      'pragma',
      'x-requested-with',
      'sec-fetch-dest',
    ],
    ...[
      'sec-fetch-mode',
      'sec-fetch-site',
      'traceparent',
      'tracestate',
      'x-kovo-trace-id',
      'x-kovo-verify-nonce',
    ],
    'x-kovo-sdk-version',
  ]
  assert.deepEqual(sorted(TRANSPORT_HEADERS), sorted(transportBase))
  for (const [rel, name] of [
    ['src/server/proof-kernel/owner-binding.ts', 'TRIVIAL_VALUES'],
    ['src/server/core/http/rfc-transport-headers.ts', 'TRANSPORT_HEADERS'],
  ] as const) {
    const lines = src(rel).split('\n')
    const at = lines.findIndex(l => l.startsWith(`export const ${name}:`))
    assert.match(lines[at - 1] ?? '', /^\/\/ @syntactic-regex: wire-grammar \S/, rel)
  }
})
