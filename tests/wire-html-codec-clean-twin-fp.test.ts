/**
 * Canonical WHATWG HTML tokenizer (`html-dom-codec.ts`) + HTML veto text (`wire-html-leaves.ts`) clean-twin FP gate
 * (@kernel): HTML stays out of the sniff order and out of credited body leaves; its decoded text only widens the
 * private-leaf absence veto. Every rejecting pin below confirmed on the pre-veto codec (a public copy the anonymous
 * control serves entity-encoded / markup-split / re-wrapped was read as "never shown"); every clean twin keeps confirming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { htmlDomTokens } from '../src/server/core/http/html-dom-codec.ts'
import { htmlTokens } from '../src/server/core/http/html-wire-codec.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import { htmlVetoText } from '../src/server/kernel/wire-html-leaves.ts'
import {
  extractWireLeafSet,
  privateWireLeaves,
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const T = 'https://app.target.test'

describe('html-dom-codec: canonical tokenizer spans', () => {
  it('tokens tile the source exactly (contiguous spans) unless EOF in a tag truncates', () => {
    const alphabet = [
      '<',
      '>',
      '/',
      '!',
      '-',
      '"',
      "'",
      '=',
      ' ',
      'a',
      'b',
      'p',
      '&',
      'script',
      'template',
      'title',
    ]
    let seed = 7
    const next = (): number => {
      seed = (seed * 1103515245 + 12345) % 2147483648
      return seed
    }
    for (let n = 0; n < 2000; n++) {
      let html = ''
      const len = next() % 40
      for (let i = 0; i < len; i++) html += alphabet[next() % alphabet.length]
      const { tokens, truncated } = htmlDomTokens(html)
      let at = 0
      for (const t of tokens) {
        assert.equal(t.start, at, `contiguous span in ${JSON.stringify(html)}`)
        assert.ok(t.end > t.start, `non-empty span in ${JSON.stringify(html)}`)
        at = t.end
      }
      if (!truncated) assert.equal(at, html.length, `full tiling of ${JSON.stringify(html)}`)
      else assert.ok(at < html.length, `a truncated tail emits nothing in ${JSON.stringify(html)}`)
    }
  })

  it('emits text, comment, raw-text, template-inert and plaintext tokens like the WHATWG tokenizer', () => {
    const { tokens, truncated } = htmlDomTokens(
      'a<!-- <b> --><title>x &amp; <i></title><template><p>t</p></template>z<plaintext><q>',
    )
    assert.equal(truncated, false)
    assert.deepEqual(
      tokens.map(t => [t.kind, 'name' in t ? t.name : '', t.inTemplate]),
      [
        ['text', '', false],
        ['comment', '', false],
        ['rawText', 'title', false],
        ['startTag', 'template', false],
        ['startTag', 'p', true],
        ['text', '', true],
        ['endTag', 'p', true],
        ['endTag', 'template', false],
        ['text', '', false],
        ['startTag', 'plaintext', false],
        ['text', '', false],
      ],
    )
    const raw = tokens.find(t => t.kind === 'rawText')
    assert.equal(raw?.kind === 'rawText' ? raw.text : null, 'x &amp; <i>')
    assert.equal(tokens.at(-1)?.kind === 'text' ? tokens.at(-1)!.end : -1, 83)
    // The start-tag projection never surfaces `<plaintext>` nor markup after it.
    assert.deepEqual(
      htmlTokens('<p><plaintext><input name=x>').map(t => t.name),
      ['p'],
    )
  })

  it('EOF inside a quoted attribute value discards the incomplete tag and flags truncation', () => {
    const r = htmlDomTokens('ok<input value="never closed>tail')
    assert.equal(r.truncated, true)
    assert.deepEqual(
      r.tokens.map(t => (t.kind === 'text' ? t.raw : t.kind)),
      ['ok'],
    )
  })
})

describe('htmlVetoText: veto-direction HTML text', () => {
  it('decodes character references, joins markup-split text and collapses re-wrapped whitespace', () => {
    const v = htmlVetoText(
      '<p>owner: alice&#64;corp.test</p><p><b>alice</b> smith</p><p>bob\n    jones</p>',
    )
    assert.ok(v.includes('alice@corp.test'))
    assert.ok(v.includes('alice smith'))
    assert.ok(v.includes('bob jones'))
  })

  it('a body with no markup and no references adds nothing (the raw body already covers it)', () => {
    assert.equal(htmlVetoText('{"plain":"json"}'), '')
  })
})

const w = (id: string) => createHostVerifiedExchangeWitness(id)
const xch = (
  id: string,
  seq: number,
  status: number,
  o: Partial<WitnessedWireExchange> = {},
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: w(id),
    seq,
    origin: T,
    method: 'GET',
    path: '/api/me',
    status,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })

const victim = (o: Partial<WitnessedWireExchange> = {}): WitnessedWireExchange =>
  xch('hv', 2, 200, {
    principal: 'victim',
    credentialFingerprint: 'fp',
    requestHeaders: { authorization: 'Basic eDp5' },
    responseBody: '{"email":"alice@corp.test","name":"alice smith"}',
    ...o,
  })
/** A real HTML5 anonymous control (doctype + void elements: never XML-readable, so it decodes `opaque`). */
const html5Anon = (main: string): WitnessedWireExchange =>
  xch('ha', 1, 200, {
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Team</title></head><body>${main}<br></body></html>`,
  })
const priv = (anon: WitnessedWireExchange, v = victim()): string[] =>
  privateWireLeaves(v, anon).leaves.map(l => `${l.path}=${l.value}`)

describe('privateWireLeaves HTML veto clean-twin FP gate (@kernel)', () => {
  it('the HTML5 anonymous control decodes opaque: HTML is never a sniffed leaf format', () => {
    const set = extractWireLeafSet({
      body: html5Anon('<p>x</p>').responseBody ?? '',
      headers: null,
    })
    assert.deepEqual([set.bodyFormat, set.leaves.length, set.truncated], ['opaque', 0, false])
  })

  it('FP: a public copy the control serves entity-encoded never stays private', () => {
    assert.deepEqual(priv(html5Anon('<p>Owner: alice&#64;corp.test</p><p>alice smith</p>')), [])
    assert.deepEqual(priv(html5Anon('<p>alice&#x40;corp.test &amp; alice&#32;smith</p>')), [])
  })

  it('FP: a public copy split by inline markup or re-wrapped across lines never stays private', () => {
    assert.deepEqual(
      priv(html5Anon('<p><span>alice</span>@<span>corp.test</span></p><p><b>alice</b> smith</p>')),
      [],
    )
    assert.deepEqual(priv(html5Anon('<p>alice@corp.test</p><p>alice\n      smith</p>')), [])
  })

  it('FP: a public copy inside an entity-encoded attribute value never stays private', () => {
    assert.deepEqual(
      priv(html5Anon('<input value="alice&#64;corp.test"><a title="alice&#x20;smith">x</a>')),
      [],
    )
  })

  it('clean twin: values the HTML control never shows in any decoded form stay private', () => {
    assert.deepEqual(priv(html5Anon('<p>Owner: bob&#64;corp.test</p><p><b>bob</b> jones</p>')), [
      'json:$.email=alice@corp.test',
      'json:$.name=alice smith',
    ])
    // Only the shown value is vetoed; the other stays credited.
    assert.deepEqual(priv(html5Anon('<p><b>alice</b> smith</p>')), ['json:$.email=alice@corp.test'])
  })

  it('an HTML victim body never yields credited leaves (HTML stays out of the plain body-leaf diff)', () => {
    const r = privateWireLeaves(
      victim({
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: '<!DOCTYPE html><p>alice@corp.test<br></p>',
      }),
      xch('ha401', 1, 401, { responseBody: 'login required' }),
    )
    assert.deepEqual([r.reason, r.leaves.length], ['no_private_leaf_beyond_anonymous_control', 0])
  })
})
