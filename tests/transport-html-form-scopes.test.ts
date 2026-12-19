/**
 * WHATWG `<form>` scoping + exact-attribute CSRF harvesting over the shared `html-wire-codec` tokenizer.
 *
 * Failure class: regex tag scanners read `data-value="x"` as the `value` attribute (word-boundary match), treated a
 * `<form>` / `<input>` inside an HTML comment, a `<textarea>` body or inert `<template>` content as live markup, and
 * ended a form's body at a nested `<form>` start tag. Every HTML form / CSRF reader now consumes codec tokens.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { extractCsrfFromBody } from '../src/server/core/http/csrf-extract.ts'
import {
  type HtmlFormScope,
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlFormScopes,
  htmlTokens,
} from '../src/server/core/http/html-wire-codec.ts'

/** `name=value` of every `<input>` a form scope contains. */
const inputsOf = (scope: HtmlFormScope): string[] =>
  scope.contents
    .filter(t => t.kind === 'tag' && t.name === 'input')
    .map(t => `${htmlAttributeOf(t, 'name')}=${htmlAttributeOf(t, 'value')}`)

describe('htmlFormScopes', () => {
  test('a decoy data-value attribute never shadows the real value', () => {
    const html = '<form method="post"><input data-value="x" name="_csrf" value="REAL"></form>'
    assert.deepEqual(htmlFormScopes(html).map(inputsOf), [['_csrf=REAL']])
    assert.deepEqual(extractCsrfFromBody('text/html', html)?.formField, {
      value: 'REAL',
      detectedName: '_csrf',
    })
  })

  test('forms inside a comment, a textarea body or template content are not forms', () => {
    const html = [
      '<!-- <form method="post" action="/c"><input name="_csrf" value="COMMENT"></form> -->',
      '<textarea><form method="post" action="/t"><input name="_csrf" value="TEXTAREA"></form></textarea>',
      '<template><form method="post" action="/p"><input name="_csrf" value="TEMPLATE"></form></template>',
      '<form method="post" action="/live"><input type="hidden" name="_csrf" value="LIVE"></form>',
    ].join('')
    const scopes = htmlFormScopes(html)
    assert.deepEqual(
      scopes.map(s => htmlAttributeOf(s.form, 'action')),
      ['/live'],
    )
    assert.equal(extractCsrfFromBody('text/html', html)?.value, 'LIVE')
  })

  test('a nested <form> start tag is ignored and </form> closes the open form', () => {
    const html = [
      '<form method="post" action="/outer"><input name="a" value="1">',
      '<form method="post" action="/nested"><input name="b" value="2"></form>',
      '<input name="after" value="3">',
      '<form method="post" action="/second"><input name="c" value="4"></form>',
    ].join('')
    const scopes = htmlFormScopes(html)
    assert.deepEqual(
      scopes.map(s => [htmlAttributeOf(s.form, 'action'), inputsOf(s)]),
      [
        ['/outer', ['a=1', 'b=2']],
        ['/second', ['c=4']],
      ],
    )
  })

  test('an unclosed form runs to EOF; template content inside a form stays inert', () => {
    const html =
      '<form method="post"><input name="x" value="1"><template><input name="y" value="2"></template><input name="z">'
    assert.deepEqual(htmlFormScopes(html).map(inputsOf), [['x=1', 'z=undefined']])
  })

  test('htmlTokens still emits start tags only (no end-tag tokens leak to prove-* consumers)', () => {
    const tokens = htmlTokens('<form><input name="a"></form><p>x</p>')
    assert.deepEqual(
      tokens.map(t => [t.kind, t.name]),
      [
        ['tag', 'form'],
        ['tag', 'input'],
        ['tag', 'p'],
      ],
    )
  })
})

describe('decodeHtmlWireCharRefs parity', () => {
  test('the canonical WHATWG attribute-value decode: full named table, numeric refs, one browser pass', () => {
    assert.equal(decodeHtmlWireCharRefs('a&#61;b&#x3D;c&AMP;&quot;&apos;&lt;&gt;'), 'a=b=c&"\'<>')
    // `&copy;` and a legacy `&amp` without `;` decode as in a browser; an invalid scalar stays verbatim.
    assert.equal(decodeHtmlWireCharRefs('&#0;&#x110000;&copy;&amp'), '&#0;&#x110000;\u00a9&')
    // Attribute values never decode a legacy name before `=` / an alphanumeric, a case-folded name, or a second pass.
    assert.equal(decodeHtmlWireCharRefs('?a=1&copy=2&Amp;&amp;lt;'), '?a=1&copy=2&Amp;&lt;')
  })
})

describe('extractCsrfFromBody over codec tokens', () => {
  test('meta header token and hidden form field ride separately; values are reference-decoded', () => {
    const page =
      '<meta name="csrf-token" content="m&#x2B;1"><form method="post"><input type="hidden" name="_token" value="f&amp;2">'
    assert.deepEqual(extractCsrfFromBody('text/html', page), {
      value: 'm+1',
      sourceKind: 'meta',
      detectedName: 'csrf-token',
      formField: { value: 'f&2', detectedName: '_token' },
    })
  })

  test('a script body mentioning an input is not a carrier', () => {
    const page = '<script>const t = \'<input name="_csrf" value="JS">\'</script><p>no form</p>'
    assert.equal(extractCsrfFromBody('text/html', page), null)
  })
})
