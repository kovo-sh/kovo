import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  decodeAttributeAmpersands,
  htmlIdAttributeFacts,
} from '../src/server/verify/coding-prove/prove-adopt-html-facts.ts'

test('counts ID attributes with unquoted, single-quoted, and double-quoted values', () => {
  const html = `<a HREF=/items/42>Example</a><form action = '/items/17'><input value="23"></form>`
  assert.deepEqual(htmlIdAttributeFacts(html), { href: 1, action: 1, value: 1 })
})

test('skips comments, script and style data, and nested template contents', () => {
  const html = `
    <!-- <a href="/items/1">Comment</a> -->
    <script>const sample = '<a href="/items/2">Script</a>';</ScRiPt >
    <style>.example::before { content: '<form action="/items/3">'; }</style>
    <template><template><input value=4></template><a href=/items/5>Template</a></template>
    <a href=/items/42>Live link</a>
  `
  assert.deepEqual(htmlIdAttributeFacts(html), { href: 1, action: 0, value: 0 })
})

test('ignores tag-shaped text inside quotes and honors the first duplicate attribute', () => {
  const html = `<a title="<a href='/items/1'>" data-href='/items/2' href=/items/current href=/items/3>Current</a>`
  assert.deepEqual(htmlIdAttributeFacts(html), { href: 0, action: 0, value: 0 })
})

test('decodes HTML ampersand references once', () => {
  assert.equal(
    decodeAttributeAmpersands('/items?sort=name&amp;id=42&AMP;label=&amp;AMP;'),
    '/items?sort=name&id=42&label=&AMP;',
  )
})

test('reads URL path segments and query values after HTML ampersand decoding', () => {
  const html = `
    <a href="/items?sort=name&amp;id=42">Query</a>
    <a href="/items?sort=name&AMP;id=%34%32">Encoded query</a>
    <a href="/items/%34%32">Encoded path</a>
    <a href="/items?42=name#17">Neither a path segment nor a query value</a>
    <a href="https://example.test:42/items">Port</a>
    <a href="https://[bad]/items/42">Invalid URL</a>
    <a href="/items/%GG">Invalid escape</a>
  `
  assert.deepEqual(htmlIdAttributeFacts(html), { href: 3, action: 0, value: 0 })
})

test('resumes after an HTML script with double-escaped text and discards incomplete tags', () => {
  const html = `
    <script><!--<script></script><a href=/items/1></script>
    <a href=/items/42>Live link</a>
    <a href=/items/2
  `
  assert.deepEqual(htmlIdAttributeFacts(html), { href: 1, action: 0, value: 0 })
})
