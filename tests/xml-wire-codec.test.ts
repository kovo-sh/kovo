/**
 * One XML tokenizer (`tokenizeXml`) behind both the verify-side record projection (`parseXmlDocument`) and the kernel
 * wire-leaf walk (`extractWireLeafSet` xml decoder): a DOCTYPE internal subset, undeclared / invalid entity references
 * and malformed attributes fail closed in BOTH (record `null`, leaves `opaque` with zero leaves), while each clean twin
 * projects identically in both.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  parseXmlDocument,
  tokenizeXml,
  xmlRefusedForStrictness,
} from '../src/server/core/http/xml-wire-codec.ts'
import { extractWireLeafSet } from '../src/server/kernel/wire-leaves.ts'

const leafSet = (body: string) => extractWireLeafSet({ body, contentType: 'application/xml' })
const pairs = (body: string): string[] => leafSet(body).leaves.map(l => `${l.path}=${l.value}`)

/** [fail-closed variant, clean twin] — the twin differs only by the fail-closed construct. */
const TWINS: ReadonlyArray<readonly [label: string, bad: string, clean: string]> = [
  ['internal subset + declared entity', '<!DOCTYPE r [<!ENTITY e "v">]><r>&e;</r>', '<r>v</r>'],
  [
    'external entity in internal subset',
    '<!DOCTYPE r [<!ENTITY e SYSTEM "file:///dev/null">]><r>&e;</r>',
    '<!DOCTYPE r SYSTEM "r.dtd"><r>v</r>',
  ],
  ['unused internal subset', '<!DOCTYPE r [<!ELEMENT r ANY>]><r>v</r>', '<!DOCTYPE r><r>v</r>'],
  ['undeclared entity', '<r>&ext;</r>', '<r>&amp;ext;</r>'],
  ['bare ampersand', '<r>a & b</r>', '<r>a &amp; b</r>'],
  ['NUL char reference', '<r>&#0;</r>', '<r>&#65;</r>'],
  ['surrogate char reference', '<r>&#xD800;</r>', '<r>&#x41;</r>'],
  ['undeclared entity in attribute', '<r a="&ext;"/>', '<r a="&quot;"/>'],
  ['late DOCTYPE', '<r><!DOCTYPE r>v</r>', '<!DOCTYPE r><r>v</r>'],
  ['second DOCTYPE', '<!DOCTYPE r><!DOCTYPE r><r>v</r>', '<!DOCTYPE r><r>v</r>'],
  ['duplicate attribute', '<r a="1" a="2"/>', '<r a="1" b="2"/>'],
  ['unseparated attributes', '<r a="1"b="2"/>', '<r a="1" b="2"/>'],
  ['unquoted attribute', '<r a=1/>', '<r a = "1"/>'],
  ['raw < in attribute', '<r a="x<y"/>', '<r a="x&lt;y"/>'],
  ['space before closing name', '<r>v</ r>', '<r>v</r >'],
  ['trailing second root', '<r>v</r><s/>', '<r>v</r><!-- s -->'],
]

describe('shared XML tokenizer: kernel leaves and record projection agree', () => {
  for (const [label, bad, clean] of TWINS) {
    it(`${label}: fails closed in both; clean twin decodes in both`, () => {
      assert.equal(parseXmlDocument(bad), null)
      const badSet = leafSet(bad)
      // R3-05: a refused declared-XML body is unreadable (truncated), never a leaf-less control.
      assert.deepEqual(
        [badSet.bodyFormat, badSet.leaves.length, badSet.truncated],
        ['opaque', 0, true],
      )
      assert.notEqual(parseXmlDocument(clean), null)
      assert.deepEqual([leafSet(clean).bodyFormat, leafSet(clean).truncated], ['xml', false])
    })
  }

  it('clean twins project the same values through both views', () => {
    const body = '<!DOCTYPE r SYSTEM "a[b>.dtd"><r a = "x&gt;y" b=\'1\'>ok &amp; &#65;</r>'
    assert.deepEqual(parseXmlDocument(body), { r: { a: 'x>y', b: '1', '#text': 'ok & A' } })
    assert.deepEqual(pairs(body), ['xml:/r/@a=x>y', 'xml:/r/@b=1', 'xml:/r=ok & A'])
    assert.deepEqual(parseXmlDocument('<ñ x="1">v</ñ>'), { ñ: { x: '1', '#text': 'v' } })
    assert.deepEqual(pairs('<ñ><!--c-->v<?pi?></ñ>'), ['xml:/ñ=v'])
  })

  it('sniffed bodies refused only for a strictness rule truncate; structurally malformed markup stays leaf-less', () => {
    // pmr-e2d17447c96b: every tag-balanced construct the strict tokenizer refuses (not only entities) is unreadable XML.
    const strictOnly = [
      '<r>a&nbsp;b</r>',
      '<r><a href="/l?x=1&y=2">v</a></r>',
      ...TWINS.filter(([, bad]) => !/a=1\/|<\/ r>|<s\/>$/.test(bad)).map(([, bad]) => bad),
      '<!doctype html><html><body><p id="x">v</p></body></html>',
      '<r><!ELEMENT x ANY>v</r><!-- t --><!X>',
      '<r$x a$b="1">v</r$x>',
      // r305: a quoted `>` / `[` in a prolog DOCTYPE external id ends where the strict walk ends it.
      '<!DOCTYPE r SYSTEM "a>b"><r>a&nbsp;b</r>',
      '<!DOCTYPE r PUBLIC \'-//K[//EN\' \'u\'><r a="1" a="2">v</r>',
    ]
    for (const body of strictOnly) {
      assert.equal(xmlRefusedForStrictness(body), true, body)
      for (const contentType of [undefined, 'text/html']) {
        const set = extractWireLeafSet({ body, ...(contentType ? { contentType } : {}) })
        assert.deepEqual([set.bodyFormat, set.leaves.length, set.truncated], ['opaque', 0, true])
      }
    }
    const html5 =
      '<!DOCTYPE html><html><head><meta charset="utf-8"><title>a&nbsp;b</title></head></html>'
    for (const leafless of [
      html5,
      '<p>a</p><p>b</p>',
      'a <b>c</b>',
      '<r a=1>v</r>',
      '<r>v</ r>',
      '<r>v',
    ]) {
      assert.equal(xmlRefusedForStrictness(leafless), false, leafless)
      const set = extractWireLeafSet({ body: leafless, contentType: 'text/html' })
      assert.deepEqual([set.bodyFormat, set.truncated], ['opaque', false])
    }
    assert.equal(xmlRefusedForStrictness('<r a="1">v</r>'), false) // accepted XML is never refused
  })

  it('caller budgets stop the walk: leaves truncate, the record projection fails closed', () => {
    const deep = `${'<d>'.repeat(40)}${'</d>'.repeat(40)}`
    assert.equal(parseXmlDocument(deep), null)
    const set = leafSet(deep)
    assert.deepEqual([set.bodyFormat, set.truncated], ['xml', true])
    const events: string[] = []
    const res = tokenizeXml('<a k="v"><b/>t</a>', {
      open: (n, attrs, depth) => (events.push(`+${n}@${depth}:${attrs.length}`), n !== 'b'),
      text: c => events.push(`t:${c}`),
      close: n => events.push(`-${n}`),
    })
    assert.deepEqual([res, events], ['stopped', ['+a@0:1', '+b@1:0']])
  })
})
