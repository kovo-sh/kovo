import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isRefusedControl } from '../src/server/kernel/support/boundary-witness.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { returnToRedirectResidue } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const at = (pathAndQuery: string, status: number, location: string | null) => {
  const responseHeaders: Record<string, string> = location === null ? {} : { location }
  return { status, origin: ORIGIN, method: 'GET', pathAndQuery, responseHeaders }
}

test('a redirect naming the exact request as its one return-to yields the target minus that pair', () => {
  const ex = at('/en/1/items/add/?copy=21', 302, '/en/1/gate/?next=/en/1/items/add/%3Fcopy%3D21')
  assert.equal(returnToRedirectResidue(ex), '/en/1/gate/')
  const absolute = at(
    '/r/7',
    303,
    `${ORIGIN}/sign/?back=${encodeURIComponent(`${ORIGIN}/r/7`)}&x=1`,
  )
  assert.equal(returnToRedirectResidue(absolute), '/sign/?x=1')
  assert.equal(
    returnToRedirectResidue(
      at('/r/7', 307, 'https://idp.example/s?r=http%3A%2F%2F127.0.0.1%3A4100%2Fr%2F7'),
    ),
    'https://idp.example/s',
  )
})

test('no return-to, another request, a repeated key or a same-path hop yields null', () => {
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '/gate/')), null)
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '/gate/?next=/r/8')), null)
  assert.equal(returnToRedirectResidue(at('/r/7?a=1', 302, '/gate/?next=/r/7')), null)
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '/gate/?next=/r/7&next=/r/7')), null)
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '/gate/?next=/r/7&back=/r/7')), null)
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '/r/7/?next=/r/7')), null)
  // Off-origin, a path-relative return-to resolves on the redirect target's host, never the request's.
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '//other.example/g?next=/r/7')), null)
})

test('only a single well-formed 302 / 303 / 307 Location qualifies', () => {
  assert.equal(returnToRedirectResidue(at('/r/7', 301, '/gate/?next=/r/7')), null)
  assert.equal(returnToRedirectResidue(at('/r/7', 200, '/gate/?next=/r/7')), null)
  assert.equal(returnToRedirectResidue(at('/r/7', 302, null)), null)
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '/gate/?next=/r/7, /x')), null)
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '/gate/?next=/r/7#frag')), null)
  const twice = {
    ...at('/r/7', 302, null),
    responseHeaders: { location: '/g/?n=/r/7', Location: '/g/?n=/r/7' },
  }
  assert.equal(returnToRedirectResidue(twice), null)
})

test('R3-05 returnToRedirectResidue rejects userinfo, encoded same-path, relative dots, case collisions and semicolon queries', () => {
  // Userinfo on same-origin Location would be stripped from `${pathname}${search}`.
  assert.equal(
    returnToRedirectResidue(
      at(
        '/r/7',
        302,
        `http://secret@127.0.0.1:4100/gate/?next=${encodeURIComponent(`${ORIGIN}/r/7`)}`,
      ),
    ),
    null,
  )
  // Percent-encoded same-path canonicalization must not look like a different gate path.
  assert.equal(
    returnToRedirectResidue(
      at('/items/add/?copy=21', 302, '/items/%61dd/?next=%2Fitems%2Fadd%2F%3Fcopy%3D21'),
    ),
    null,
  )
  // Malformed percent-escape in Location path fails closed.
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '/%E0%A4%A?next=/r/7')), null)
  // Relative dot-path return-to value resolves to the request without naming it explicitly.
  assert.equal(
    returnToRedirectResidue(at('/items/add/?copy=21', 302, '/items/add/step2?ref=.%3Fcopy%3D21')),
    null,
  )
  // Protocol-relative request target or protocol-relative return-to value fails closed.
  assert.equal(
    returnToRedirectResidue(
      at(
        '//other.example/r/7',
        302,
        'http://other.example/gate/?next=http%3A%2F%2Fother.example%2Fr%2F7',
      ),
    ),
    null,
  )
  assert.equal(
    returnToRedirectResidue(at('/r/7', 302, '/gate/?next=%2F%2F127.0.0.1%3A4100%2Fr%2F7')),
    null,
  )
  // Case-colliding query keys, semicolon delimiters, empty keys and control characters in return-to value fail closed.
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '/gate/?next=/r/7&NEXT=/other')), null)
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '/gate/?next=/r/7;x=1')), null)
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '/gate/?=/r/7')), null)
  assert.equal(returnToRedirectResidue(at('/r/7', 302, '/gate/?next=%09/r/7')), null)
})

test('R3-05 anonReturnToRefusal rejects encoded/case-folded id leaks, key leaks, header leaks, wire creds and request drift', () => {
  const CANARY = 'kovo_tc_3c8e1a7f5b2d9e4c6a0f8b1d7e3a5c92'
  const mk = (overrides: Partial<TenancyCanaryExchange>): TenancyCanaryExchange => ({
    exchangeId: 'x',
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/records/rec_MTAwMQ',
    status: 200,
    actorPersona: 'member_b',
    actorTenant: 'tenant-b',
    requestHeaders: {},
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: '',
    ...overrides,
  })
  const check = (anonOverrides: Partial<TenancyCanaryExchange>) => {
    const prb = mk({
      exchangeId: 'prb',
      seq: 1,
      requestHeaders: { authorization: 'Bearer parity-member-b' },
      responseBody: `<html><body>${CANARY}</body></html>`,
    })
    const anon = mk({
      exchangeId: 'anon',
      seq: 2,
      actorPersona: null,
      actorTenant: null,
      status: 302,
      responseHeaders: {
        'content-type': 'text/html; charset=utf-8',
        location: '/org/9/entry/?next=%2Frecords%2Frec_MTAwMQ',
      },
      ...anonOverrides,
    })
    const g = buildOracleFactGraph([prb, anon])
    const pf = g.exchangesById.get('prb#1')!
    const af = g.exchangesById.get('anon#2')!
    return isRefusedControl(anon, af, pf, { canary: CANARY, ids: ['rec_MTAwMQ'] })
  }

  // Clean twin passes.
  assert.equal(check({}), true)
  // Case-folded or percent-encoded probed id in residue rejects.
  assert.equal(
    check({
      responseHeaders: {
        'content-type': 'text/html; charset=utf-8',
        location: '/records/rec_mtawmq/preview?next=%2Frecords%2Frec_MTAwMQ',
      },
    }),
    false,
  )
  assert.equal(
    check({
      responseHeaders: {
        'content-type': 'text/html; charset=utf-8',
        location: '/records/rec%5FMTAwMQ/preview?next=%2Frecords%2Frec_MTAwMQ',
      },
    }),
    false,
  )
  // Probed id smuggled in the return-to parameter key rejects.
  assert.equal(
    check({
      responseHeaders: {
        'content-type': 'text/html; charset=utf-8',
        location: '/org/9/entry/?rec_MTAwMQ=%2Frecords%2Frec_MTAwMQ',
      },
    }),
    false,
  )
  // Encoded canary leaked in another response header rejects.
  assert.equal(
    check({
      responseHeaders: {
        'content-type': 'text/html; charset=utf-8',
        location: '/org/9/entry/?next=%2Frecords%2Frec_MTAwMQ',
        'x-leak': Buffer.from(CANARY).toString('base64'),
      },
    }),
    false,
  )
  // Wire credential header or credential fingerprint on an anon-labelled exchange rejects.
  assert.equal(check({ requestHeaders: { cookie: 'session=stale' } }), false)
  assert.equal(check({ credentialFingerprint: 'fp-stale' }), false)
  // Non-credential header drift rejects.
  assert.equal(check({ requestHeaders: { 'x-api-version': '2' } }), false)
})
