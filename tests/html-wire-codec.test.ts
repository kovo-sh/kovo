/**
 * `htmlWireValues` (`src/server/core/http/html-wire-codec.ts`): the lossless HTML value projection read by the shared
 * wire value planes (`kernel/causal/wire-value-planes.ts`). Zero attribute allowlist, a per-start-tag `tag` ordinal, and
 * fail-closed truncation on EOF inside a tag. Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { htmlWireValues } from '../src/server/core/http/html-wire-codec.ts'

describe('htmlWireValues: lossless HTML value projection (zero attribute allowlist)', () => {
  it('emits every attribute, text node, raw-text body and comment', () => {
    const html =
      '<!-- note inv_c --><meta http-equiv="refresh" content="0;url=/i/inv_m">' +
      '<form action="/i/inv_f"><p data-x="inv_d">Code: inv_t</p></form>' +
      '<script id="__NEXT_DATA__" type="application/json">{"shareToken":"inv_s"}</script>'
    const { values, truncated } = htmlWireValues(html)
    assert.equal(truncated, false)
    const raws = values.map(v => v.raw).join('\n')
    for (const t of ['inv_c', '/i/inv_m', '/i/inv_f', 'inv_d', 'Code: inv_t', 'inv_s'])
      assert.ok(raws.includes(t), t)
    assert.ok(values.some(v => v.kind === 'attribute' && v.name === 'content'))
    assert.ok(values.some(v => v.kind === 'rawText' && v.element === 'script'))
    assert.ok(values.some(v => v.kind === 'markup' && v.raw.startsWith('<!--')))
  })

  it('keeps a dropped repeated attribute as tag source, and flags EOF inside a tag', () => {
    const repeated = htmlWireValues('<a href="/x" href="/i/inv_r">go</a>')
    assert.ok(repeated.values.some(v => v.kind === 'markup' && v.raw.includes('/i/inv_r')))
    assert.equal(htmlWireValues('<p>ok</p><a href="/i/inv_cut').truncated, true)
  })

  it('every attribute of one start tag shares its `tag` ordinal; the next tag takes the next ordinal', () => {
    const { values } = htmlWireValues(
      '<meta data-x="description" name="description" content=""><meta name="robots" content="noindex">',
    )
    const tags = values.flatMap(v => (v.kind === 'attribute' ? [`${v.tag}:${v.name}`] : []))
    assert.deepEqual(tags, ['0:data-x', '0:name', '0:content', '1:name', '1:content'])
  })
})
