/**
 * Single universal wire codecs across `verify/coding-prove/**`: custody multipart slots decode through the kernel's
 * shared RFC 2046 codec (`decodeMultipartEnvelope`), one strict RFC 4648 base64 validator, one `'METHOD /url'` parser,
 * and the shared bodiless-read method table.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { isBodilessReadMethod } from '../src/server/core/http/method-semantics.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  proveExchangeStamper,
  type ProveExchangeCustodyTarget,
} from '../src/server/verify/coding-prove/prove-exchange-custody.ts'
import { isStrictBase64 } from '../src/server/verify/coding-prove/prove-http-body.ts'
import { parseMethodAndUrl } from '../src/server/verify/coding-prove/prove-request-targets.ts'

const RUN = 'single-wire-codecs'
const BOUNDARY = 'KovoWireBoundary0123'
const MULTIPART_HEADERS = { 'Content-Type': `multipart/form-data; boundary=${BOUNDARY}` }

const target = (
  requestBody: string,
  requestHeaders?: Readonly<Record<string, string>>,
): ProveExchangeCustodyTarget => ({
  exchangeId: `x-${Math.random().toString(16).slice(2)}`,
  origin: 'http://127.0.0.1:9',
  method: 'POST',
  pathAndQuery: '/upload',
  requestBody,
  ...(requestHeaders ? { requestHeaders } : {}),
})

/** One RFC 7578 form-data body; `disposition` renders each part's `name` parameter, `close` the final delimiter. */
function formData(
  fields: Record<string, string>,
  opts: { eol?: string; quoted?: boolean; close?: boolean } = {},
): string {
  const { eol = '\r\n', quoted = true, close = true } = opts
  const parts = Object.entries(fields).map(
    ([name, value]) =>
      `--${BOUNDARY}${eol}Content-Disposition: form-data; name=${quoted ? `"${name}"` : name}` +
      `${eol}${eol}${value}${eol}`,
  )
  return `${parts.join('')}${close ? `--${BOUNDARY}--${eol}` : ''}`
}

describe('custody multipart slots decode through the shared RFC 2046 codec', () => {
  const oracle = new HostMintedOracle()
  const expressionParam = (build: (carried: string) => ProveExchangeCustodyTarget) => {
    const challenge = oracle.mintExpressionChallenge('ssti', '*', { runId: RUN })
    const stamp = proveExchangeStamper(oracle, [{ kind: 'expression', challenge }])!
    const out = stamp(build(`a ${challenge.expressionSyntax} b`))
    assert.ok('hostExpressionChallenge' in out)
    return out.hostExpressionChallenge.nonceStamp?.param ?? null
  }

  it('a header-declared CRLF body stamps the exact part name', () => {
    const param = expressionParam(v => target(formData({ note: 'n', tpl: v }), MULTIPART_HEADERS))
    assert.equal(param, 'body:tpl')
  })

  it('an unquoted name= token parameter stamps the part name', () => {
    const body = (v: string) => formData({ note: 'n', tpl: v }, { quoted: false })
    assert.equal(
      expressionParam(v => target(body(v), MULTIPART_HEADERS)),
      'body:tpl',
    )
  })

  it('an LF-only envelope stamps the part name', () => {
    const body = (v: string) => formData({ note: 'n', tpl: v }, { eol: '\n' })
    assert.equal(
      expressionParam(v => target(body(v), MULTIPART_HEADERS)),
      'body:tpl',
    )
  })

  it('a header-less capture infers its boundary from the body', () => {
    assert.equal(
      expressionParam(v => target(formData({ note: 'n', tpl: v }))),
      'body:tpl',
    )
  })

  it('a declared multipart body missing its close delimiter has no slots (never a garbled form parse)', () => {
    const body = (v: string) => formData({ note: 'n', tpl: v }, { close: false })
    assert.equal(
      expressionParam(v => target(body(v), MULTIPART_HEADERS)),
      null,
    )
  })

  it('a declared non-multipart content type keeps the generic body projection', () => {
    const param = expressionParam(v =>
      target(JSON.stringify({ tpl: v }), { 'content-type': 'application/json' }),
    )
    assert.equal(param, 'body:tpl')
  })
})

describe('one strict RFC 4648 base64 validator', () => {
  const VALID = ['', 'AAAA', 'AA==', 'AAA=', Buffer.from('kovo wire').toString('base64')]
  const INVALID = ['A', 'AA', 'AAA', 'A===', '=AAA', 'AA=A', 'AAAA=', 'AA-_', 'AA AA', 'AAAAA===']

  for (const s of VALID) it(`accepts ${JSON.stringify(s)}`, () => assert.ok(isStrictBase64(s)))
  for (const s of INVALID) {
    it(`rejects ${JSON.stringify(s)}`, () => assert.equal(isStrictBase64(s), false))
  }

  it('agrees with Node round-trip canonical encoding for every padded length', () => {
    for (let n = 0; n < 12; n += 1) {
      assert.ok(isStrictBase64(Buffer.alloc(n, 0xfb).toString('base64')))
      assert.equal(isStrictBase64(Buffer.alloc(n, 0xfb).toString('base64url')), n === 0)
    }
  })
})

describe('one METHOD /url parser', () => {
  it('splits the verb form and upper-cases the method', () => {
    assert.deepEqual(parseMethodAndUrl('post /api/items?x=1'), {
      method: 'POST',
      url: '/api/items?x=1',
    })
    assert.deepEqual(parseMethodAndUrl('  DELETE\thttp://127.0.0.1:9/a  '), {
      method: 'DELETE',
      url: 'http://127.0.0.1:9/a',
    })
  })

  it('is null for a bare url or a non-alphabetic method token', () => {
    assert.equal(parseMethodAndUrl('/api/items'), null)
    assert.equal(parseMethodAndUrl('http://127.0.0.1:9/a'), null)
    assert.equal(parseMethodAndUrl('G3T /a'), null)
    assert.equal(parseMethodAndUrl('GET'), null)
  })
})

describe('shared bodiless-read method table', () => {
  it('GET / HEAD only, case- and whitespace-insensitive', () => {
    for (const m of ['GET', 'head', ' Get ']) assert.ok(isBodilessReadMethod(m))
    for (const m of ['POST', 'OPTIONS', 'DELETE', '', undefined]) {
      assert.equal(isBodilessReadMethod(m), false)
    }
  })
})
