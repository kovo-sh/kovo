/**
 * One authoritative path per auth/CSRF primitive: the shared JWT-shape predicate (storage scan + login-body discovery
 * agree), the core CSRF extractor, and Server Action 500s flowing through the single status-only breaker exemption.
 */
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { discoverLoginTokenCandidates } from '../src/server/boundary/auth/persona-token-discovery.ts'
import {
  collectStorageTokenCandidates,
  isJwtShaped,
} from '../src/server/boundary/auth/session-liveness.ts'
import type { PublicAddress } from '../src/server/boundary/transport/broker-types.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  ANTI_FORGERY_HEADER_NAMES,
  isNonCredentialShapingHeader,
  isSessionCaptureHeader,
} from '../src/server/core/http/credential-headers.ts'
import {
  CSRF_RESPONSE_HEADER_NAMES,
  csrfCookieNameRegex,
  extractCsrfFromBody,
} from '../src/server/core/http/csrf-extract.ts'
import { CSRF_HEADER_NAMES } from '../src/server/engine/captured-wire-vault.ts'

const b64 = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
const jwt = (payload: unknown): string =>
  `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(payload)}.c2lnbmF0dXJlLXNpZ25hdHVyZQ`

describe('shared JWT-shape predicate', () => {
  const real = jwt({ sub: 'u1', scope: 'read' })
  const undecodable = `${b64({ alg: 'HS256' })}.bm90LWpzb24tcGF5bG9hZA.c2lnbmF0dXJlLXNpZ25hdHVyZQ`

  test('accepts a decodable JWT and rejects an eyJ-prefixed value with a non-object payload', () => {
    assert.equal(isJwtShaped(real), true)
    assert.equal(isJwtShaped(undecodable), false)
    assert.equal(isJwtShaped(`${b64({ alg: 'none' })}.${b64([1, 2])}.sig-sig-sig`), false)
  })

  test('storage scan and login-body discovery classify the same values as JWTs', () => {
    const storage = collectStorageTokenCandidates('https://a.example', [
      ['k1', real],
      ['k2', undecodable],
    ])
    assert.deepEqual(
      storage.map(c => c.value),
      [real],
    )
    const discovered = discoverLoginTokenCandidates({ a: real, b: undecodable })
    assert.deepEqual(
      discovered.candidates.filter(c => c.shape === 'jwt').map(c => c.value),
      [real],
    )
  })
})

describe('core CSRF extractor', () => {
  test('HTML meta, hidden input, and nested JSON sources', () => {
    assert.deepEqual(extractCsrfFromBody('text/html', '<meta name="csrf-token" content="m1">'), {
      value: 'm1',
      sourceKind: 'meta',
      detectedName: 'csrf-token',
    })
    assert.equal(
      extractCsrfFromBody('text/html', '<input type="hidden" name="authenticity_token" value="i1">')
        ?.sourceKind,
      'hidden_input',
    )
    assert.deepEqual(extractCsrfFromBody('application/json', '{"data":{"csrfToken":" j1 "}}'), {
      value: 'j1',
      sourceKind: 'json',
      detectedName: 'csrfToken',
    })
    assert.equal(extractCsrfFromBody('application/json', '{"token":"x"}'), null)
  })

  test('cookie and response-header carriers', () => {
    assert.equal(csrfCookieNameRegex.test('XSRF-TOKEN'), true)
    assert.equal(csrfCookieNameRegex.test('session'), false)
    assert.ok(CSRF_RESPONSE_HEADER_NAMES.includes('x-xsrf-token'))
  })

  test('an exact canonical hidden CSRF field wins over an earlier stem-matched hidden token', () => {
    const html =
      '<input type="hidden" name="invite_token" value="i">' +
      '<input type="hidden" name="_csrf" value="r">'
    const token = extractCsrfFromBody('text/html', html)
    assert.equal(token?.formField?.detectedName, '_csrf')
    assert.equal(token?.formField?.value, 'r')
    const stemOnly = '<input type="hidden" name="invite_token" value="i">'
    assert.equal(
      extractCsrfFromBody('text/html', stemOnly)?.formField?.detectedName,
      'invite_token',
    )
  })

  test('one anti-forgery header list feeds shaping, session capture, and vault custody', () => {
    assert.ok(ANTI_FORGERY_HEADER_NAMES.includes('x-csrftoken'))
    assert.deepEqual([...CSRF_RESPONSE_HEADER_NAMES], [...ANTI_FORGERY_HEADER_NAMES])
    for (const n of ANTI_FORGERY_HEADER_NAMES) {
      assert.ok(isNonCredentialShapingHeader(n), `${n} is request shaping, never a credential`)
      assert.ok(isSessionCaptureHeader(n), `${n} is replayed by browser session capture`)
      assert.ok(CSRF_HEADER_NAMES.has(n), `${n} value is dropped from the captured-wire vault`)
    }
  })
})

describe('Server Action 500s use the single status-only breaker exemption', () => {
  test('POST + Next-Action 500s are accounted as application evidence and never trip', async () => {
    let clock = 7_000_000
    const origin = 'https://app.action.example'
    const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }
    const broker = new RequestBroker({
      runtime: liveRuntimeAtWall(() => clock),
      resolve: async () => [publicAddr],
      transport: async () => {
        clock += 1_000
        return { status: 500, headers: {}, body: 'action threw' }
      },
    })
    const grant: Grant = {
      origin,
      tier: 3,
      allowLocalLab: false,
      maxRpsPerOrigin: 1_000,
      canRead: o => o === origin,
      isStateChangeApproved: () => ({ kind: 'approved' as const }),
      audit: () => {},
    }
    const signal = AbortSignal.timeout(4_000)
    for (let i = 0; i < 8; i += 1) {
      const res = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin,
          method: 'POST',
          pathAndQuery: '/dashboard',
          headers: { 'Next-Action': 'a1b2c3', 'content-type': 'text/plain' },
          body: '[]',
        },
        grant,
        signal,
      )
      assert.equal(res.status, 500)
    }
    assert.equal(broker.isCircuitOpen(origin), false)
    const state = broker.getCircuitState(origin)
    assert.equal(state.failures5xx, 0)
    assert.equal(state.probeInduced5xx, 8)
  })
})
