/**
 * `<meta>` anti-forgery tokens are read by the same `classifyAntiForgeryFormField` as hidden `<input>` fields.
 *
 * Failure class: a second, exact-name `<meta>` table missed an app whose only carrier is `<meta name="token">`, so the
 * broker never sent the token back as `X-CSRF-Token`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { csrfRequestHeaderOf, extractCsrfFromBody } from '../src/server/core/http/csrf-extract.ts'

const extract = (html: string) => extractCsrfFromBody('text/html', html)

describe('extractCsrfFromBody reads <meta> through the shared classifier', () => {
  test('a generic <meta name="token"> is harvested and rides x-csrf-token', () => {
    const token = extract('<meta name="token" content="9f8e7d6c5b4a">')
    assert.deepEqual(token, { value: '9f8e7d6c5b4a', sourceKind: 'meta', detectedName: 'token' })
    assert.equal(csrfRequestHeaderOf(token), 'x-csrf-token')
  })

  test('a canonical meta wins over a generic one in either document order', () => {
    const generic = '<meta name="token" content="generic">'
    const canonical = '<meta name="csrf-token" content="canon">'
    for (const html of [generic + canonical, canonical + generic])
      assert.deepEqual(extract(html), {
        value: 'canon',
        sourceKind: 'meta',
        detectedName: 'csrf-token',
      })
  })

  test('the first generic meta wins, skipping an ordinal one', () => {
    const html =
      '<meta name="token" content="42"><meta name="token" content="first1a"><meta name="token" content="second2b">'
    assert.equal(extract(html)?.value, 'first1a')
  })

  test('every former exact meta name is still harvested', () => {
    for (const name of ['csrf-token', 'xsrf-token', '_csrf', 'csrf_token', 'CSRF-Token'])
      assert.deepEqual(extract(`<meta name="${name}" content="12345">`), {
        value: '12345',
        sourceKind: 'meta',
        detectedName: name,
      })
  })

  test('a generic meta never displaces a canonical hidden field, but does precede a generic one', () => {
    const meta = '<meta name="api-token" content="opaque-hex-abc123">'
    const canonical = { value: 'form1a', detectedName: '_csrf' }
    assert.deepEqual(extract(`${meta}<input type="hidden" name="_csrf" value="form1a">`), {
      ...canonical,
      sourceKind: 'hidden_input',
      formField: canonical,
    })
    assert.deepEqual(extract(`${meta}<input type="hidden" name="form_token" value="form1a">`), {
      value: 'opaque-hex-abc123',
      sourceKind: 'meta',
      detectedName: 'api-token',
      formField: { value: 'form1a', detectedName: 'form_token' },
    })
  })

  test('ordinal, empty, template and unrelated metas carry no token', () => {
    for (const html of [
      '<meta name="token" content="12345">',
      '<meta name="token" content="">',
      '<template><meta name="token" content="abc"></template>',
      '<meta name="description" content="abc">',
      '<meta name="viewport" content="width=device-width">',
      '<meta name="robots" content="noindex">',
    ])
      assert.equal(extract(html), null, html)
  })
})
