/**
 * The creation bracket's element span tree is a projection of the canonical tokenizer (`htmlDomTokens`).
 *
 * Failure class (pmr-7d3f1fb2dbce): `html-element-spans.ts` carried a second hand-rolled tokenizer that disagreed with
 * the codec and the browser. On the abrupt empty comment `<!-->` it searched for `-->` past the opener and swallowed
 * every element up to the next comment end, so a neighbouring record's link vanished from the bracket's link sets and
 * its record-bleed check. One tokenizer: spans, link offsets and comment / raw-text boundaries all come from the codec.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { htmlDomTokens } from '../src/server/core/http/html-dom-codec.ts'
import { enclosingSpan, htmlElementSpans } from '../src/server/kernel/support/html-element-spans.ts'

const hrefsOf = (html: string): string[] =>
  (htmlElementSpans(html) ?? []).flatMap(s =>
    s.attributes.filter(a => a.name === 'href').map(a => a.value),
  )

describe('html element spans project the canonical tokenizer', () => {
  test('an abrupt empty comment `<!-->` ends at its `>` and hides no element', () => {
    for (const opener of ['<!-->', '<!--->']) {
      const html = `<ul><li><a href="/n/new">open</a></li>${opener}<li><a href="/n/old">open</a> <span>CANARY</span></li><!-- end --></ul>`
      assert.deepEqual(hrefsOf(html), ['/n/new', '/n/old'], opener)
      const spans = htmlElementSpans(html)!
      const canary = html.indexOf('CANARY')
      const newAt = html.indexOf('/n/new')
      const [lo, hi] = enclosingSpan(spans, html.length, [
        [canary, canary + 6],
        [newAt, newAt + 6],
      ])
      const oldAt = html.indexOf('/n/old')
      assert.ok(lo <= oldAt && oldAt < hi, 'the neighbour record bleeds into the enclosing span')
    }
  })

  test('attribute value offsets are exact source offsets (quoted, unquoted, valueless)', () => {
    const html = `<p><a data-x href='/a?q=1' title=t1 hidden>x</a></p>`
    const a = htmlElementSpans(html)!.find(s => s.name === 'a')!
    for (const attr of a.attributes)
      assert.equal(html.slice(attr.at, attr.at + attr.value.length), attr.value)
    assert.deepEqual(
      a.attributes.map(x => [x.name, x.value]),
      [
        ['data-x', ''],
        ['href', '/a?q=1'],
        ['title', 't1'],
        ['hidden', ''],
      ],
    )
  })

  test('span tree and codec agree on every start tag and comment boundary', () => {
    const html = `<div><!-- <a href="/hidden"> --><p a=1/>x</p><svg><path d=1 /></svg><script>"</div>"</script><br></div>`
    const spans = htmlElementSpans(html)!
    const starts = htmlDomTokens(html).tokens.flatMap(t =>
      t.kind === 'startTag' || t.kind === 'rawText' ? [t.start] : [],
    )
    assert.deepEqual(
      spans.map(s => s.start),
      starts,
    )
    assert.deepEqual(
      spans.map(s => s.name),
      ['div', 'p', 'svg', 'path', 'script', 'br'],
    )
    assert.equal(hrefsOf(html).length, 0)
  })

  test('fails closed on unbalanced, truncated or plaintext markup', () => {
    for (const html of [
      '<div><p>x</div>',
      '<div>x',
      '</p>',
      '<div><a href="/x>y</a></div>',
      '<div></div><plaintext><a href=/x>',
    ])
      assert.equal(htmlElementSpans(html), null, html)
  })
})

describe('foreign-content raw text fails closed (R3-05 pmr-7d3f1fb2dbce)', () => {
  test('a self-closed raw-text tag under <svg> / <math> never hides the live markup after it', () => {
    for (const root of ['svg', 'math'])
      for (const tag of ['style', 'title', 'script', 'textarea']) {
        const html = `<ul><li><a href="/n/new">open</a></li><li><${root}><${tag}/></${root}><a href="/n/old">open</a> <span>CANARY</span><${root}><${tag}></${tag}></${root}></li></ul>`
        assert.equal(htmlElementSpans(html), null, html)
      }
  })

  test('text-only raw-text bodies under <svg> and markup-bearing ones in HTML content still project', () => {
    const html = `<div><svg><title>icon</title><style>.i{fill:red}</style></svg><style/><a href="/n/x">y</a></style><textarea><b>t</b></textarea></div>`
    assert.deepEqual(
      htmlElementSpans(html)!.map(s => s.name),
      ['div', 'svg', 'title', 'style', 'style', 'textarea'],
    )
    assert.equal(hrefsOf(html).length, 0)
  })
})
