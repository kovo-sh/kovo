/**
 * XML wire-codec projection contracts behind XML REST tenancy victim anchors (pure, no transport).
 *
 *   - the projection is a faithful record tree (namespaces, attributes, repeated siblings, entities, CDATA);
 *   - it is fail-closed on malformed / DOCTYPE-subset / multi-root / oversized / too-deep documents;
 *   - it is prototype-safe and content-type gated (HTML / XHTML / text / octet-stream never projected).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { decodeXmlWireBody, parseXmlDocument } from '../src/server/core/http/xml-wire-codec.ts'

test('XML projection: faithful record tree (namespaces, attributes, repeated siblings, entities, CDATA)', () => {
  const doc = parseXmlDocument(
    '<?xml version="1.0"?><!-- c --><ns:pages xmlns:ns="urn:x"><ns:page id="7"><t>a &amp; b &#x41;</t></ns:page>' +
      '<ns:page id="8"><t><![CDATA[<raw>]]></t></ns:page><empty/></ns:pages>',
  )
  assert.deepEqual(doc, {
    pages: {
      page: [
        { t: 'a & b A', id: '7' },
        { t: '<raw>', id: '8' },
      ],
      empty: '',
    },
  })
  assert.deepEqual(parseXmlDocument('<r><x>1</x>tail</r>'), { r: { x: '1', '#text': 'tail' } })
})

test('XML projection is fail-closed on malformed, entity-subset, multi-root and oversized documents', () => {
  for (const bad of [
    '<a><b></a>',
    '<a>',
    '<a>x &bogus; y</a>',
    '<a>x & y</a>',
    '<a/><b/>',
    'text<a/>',
    '<!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>',
    '<a b=unquoted/>',
    '',
    `<a>${'x'.repeat(1_048_577)}</a>`,
  ]) {
    assert.equal(parseXmlDocument(bad), null, `rejects ${bad.slice(0, 40)}`)
  }
  let deep = ''
  for (let i = 0; i < 40; i++) deep += '<d>'
  for (let i = 0; i < 40; i++) deep += '</d>'
  assert.equal(parseXmlDocument(deep), null, 'depth cap')
})

test('XML projection is prototype-safe and content-type gated (HTML / XHTML / text never projected)', () => {
  const doc = parseXmlDocument(
    '<r><__proto__><polluted>1</polluted></__proto__><constructor>c</constructor></r>',
  ) as Record<string, Record<string, unknown>>
  assert.ok(Object.prototype.hasOwnProperty.call(doc.r, '__proto__'))
  assert.equal(({} as Record<string, unknown>).polluted, undefined)
  const body = '<page><id>1</id></page>'
  assert.deepEqual(decodeXmlWireBody({ 'Content-Type': 'application/atom+xml' }, body), {
    page: { id: '1' },
  })
  for (const ct of [
    'text/html',
    'application/xhtml+xml',
    'text/plain',
    'application/octet-stream',
  ]) {
    assert.equal(decodeXmlWireBody({ 'content-type': ct }, body), null, ct)
  }
})
