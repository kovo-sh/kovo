/**
 * HTML table record codec (`htmlTableRecords`, kernel-reachable via `html-readback-record.ts`): key/value and
 * header-row tables project into header-keyed records; every other table shape, markup inside a table, and truncated
 * markup fails closed for the whole document, and raw-text elements never contribute a table.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { htmlTableRecords } from '../src/server/core/http/html-table-codec.ts'

const page = (inner: string): string =>
  `<!doctype html><html><head><title>t</title></head><body><main>${inner}</main></body></html>`

describe('html table codec', () => {
  it('projects a key/value table into ONE record (char refs decoded, layout whitespace trimmed)', () => {
    const html = page(
      '<table class="record"><tbody><tr><th scope="row">id</th><td> 1001 </td></tr>' +
        '<tr><th scope="row">body</th><td>a &amp; b</td></tr></tbody></table>',
    )
    assert.deepEqual(htmlTableRecords(html), [{ id: '1001', body: 'a & b' }])
  })

  it('projects a header-row table into one record per data row (implied end tags)', () => {
    const html = page(
      '<table><thead><tr><th>id<th>body</thead><tbody><tr><td>1<td>a<tr><td>2<td>b</tbody></table>',
    )
    assert.deepEqual(htmlTableRecords(html), [
      { id: '1', body: 'a' },
      { id: '2', body: 'b' },
    ])
  })

  it('ignores page chrome outside tables and markup inside raw-text elements', () => {
    const html = page(
      '<nav>Home</nav><!-- <table><tr><th>id</th><td>9</td></tr></table> -->' +
        '<script>const t = "<table><tr><th>id</th><td>9</td></tr></table>"</script>' +
        '<textarea><table><tr><th>id</th><td>9</td></tr></table></textarea>' +
        '<table><tr><th>id</th><td>1001</td></tr></table><p>footer</p>',
    )
    assert.deepEqual(htmlTableRecords(html), [{ id: '1001' }])
  })

  it('fails closed for the whole document on any non-record or doubtful table', () => {
    const kv = '<table><tr><th>id</th><td>1001</td></tr></table>'
    const bad: readonly (readonly [string, string])[] = [
      ['markup inside a cell', '<table><tr><th>id</th><td><b>1001</b></td></tr></table>'],
      ['foster-parented text', '<table>stray<tr><th>id</th><td>1001</td></tr></table>'],
      ['nested table', '<table><tr><th>id</th><td>1</td></tr><table></table></table>'],
      ['caption', '<table><caption>c</caption><tr><th>id</th><td>1</td></tr></table>'],
      ['layout table', '<table><tr><td>a</td><td>b</td></tr></table>'],
      [
        'duplicate key',
        '<table><tr><th>id</th><td>1</td></tr><tr><th>id</th><td>2</td></tr></table>',
      ],
      [
        'ragged header-row table',
        '<table><tr><th>a</th><th>b</th></tr><tr><td>1</td></tr></table>',
      ],
      [
        'raw text inside a table',
        '<table><tr><th>id</th><td>1</td></tr><script>x</script></table>',
      ],
      ['unterminated table', '<table><tr><th>id</th><td>1</td></tr>'],
      ['unterminated tag', '<table><tr><th>id</th><td>1</td></tr></table><p class="x'],
      ['unterminated comment', '<!-- open'],
    ]
    for (const [label, inner] of bad)
      assert.equal(htmlTableRecords(page(`${kv}${inner}`)), null, label)
    assert.equal(htmlTableRecords(page('<p>no table</p>')), null, 'no record table')
  })
})
