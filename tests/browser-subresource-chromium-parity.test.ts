/**
 * Rung-1 (<1s, no Chromium) WHATWG-tokenizer parity of `documentSubresourceReferences`: the passive subresource ledger
 * names the exact URLs Chromium requests, so attribute character references decode, `<!-->` is an (empty) complete
 * comment, and only an appropriate end tag (`</script` + delimiter) closes a script-data body.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { documentSubresourceReferences } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'

const DOC = 'https://app.example/p/q'
const hrefs = (html: string): string[] => documentSubresourceReferences(html, DOC).map(r => r.href)

describe('document subresource references: Chromium parity', () => {
  test('attribute character references decode before URL resolution', () => {
    assert.deepEqual(hrefs(`<script src="https://c.example/a.js?v=2&amp;cb=9"></script>`), [
      'https://c.example/a.js?v=2&cb=9',
    ])
    assert.deepEqual(hrefs(`<link rel="stylesheet" href="/s.css?a=1&#38;b=&#x32;">`), [
      'https://app.example/s.css?a=1&b=2',
    ])
    assert.deepEqual(hrefs(`<link rel="&#115;tylesheet" href="/r.css">`), [
      'https://app.example/r.css',
    ])
  })

  test('`<!-->` is a complete empty comment; following markup is live', () => {
    assert.deepEqual(hrefs(`<!--><script src="https://c.example/live.js"></script>-->`), [
      'https://c.example/live.js',
    ])
    assert.deepEqual(hrefs(`<!---><script src="https://c.example/live2.js"></script>`), [
      'https://c.example/live2.js',
    ])
  })

  test('`</scripts` does not close a script body; the real end tag does', () => {
    const html =
      `<script>var s = '</scripts><script src="https://c.example/inert.js">'</script>` +
      `<script src="https://c.example/after.js"></script>`
    assert.deepEqual(hrefs(html), ['https://c.example/after.js'])
  })

  test('decoded <base href> joins the document URL as a resolution base; integrity decodes', () => {
    const refs = documentSubresourceReferences(
      `<base href="https://cdn.example/v/?x=1&amp;y=2">` +
        `<script src="a.js" integrity="sha256-&#65;BC"></script>`,
      DOC,
    )
    assert.deepEqual(refs, [
      { href: 'https://app.example/p/a.js', kind: 'script', integrity: 'sha256-ABC' },
      { href: 'https://cdn.example/v/a.js', kind: 'script', integrity: 'sha256-ABC' },
    ])
  })
})
