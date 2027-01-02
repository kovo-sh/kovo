/** `HiddenText` is made by hiding the named secrets; the template and the clip keep what was hidden hidden. */
import assert from 'node:assert/strict'
import test from 'node:test'
import { clipHidden, hiddenText, hideSecrets } from '../src/server/core/redact/hidden-text.ts'
import { buildSecretEncodingVariants } from '../src/server/redact.ts'

// Made up, and of a shape no pattern names a secret: only the list can.
const SECRET = { value: 'plum orchard/17&west', placeholder: '[persona:member-a:secret]' }

test('a named secret is hidden in every spelling the redaction knows', () => {
  const spellings = buildSecretEncodingVariants(SECRET.value)
  assert.ok(spellings.length > 1)
  for (const [index, spelling] of spellings.entries()) {
    const hidden = hideSecrets(`member-a signs in with ${spelling} today`, [SECRET])
    const expected = `member-a signs in with ${SECRET.placeholder} today`
    assert.equal(hidden === expected, true, `spelling ${index} is not hidden`)
  }
})

test('text without a secret stays word for word', () => {
  const text = 'Did member-a "open" /invoices/17?\nWhich plum orchard, 50%?'
  assert.equal(hideSecrets(text, [SECRET]), text)
  assert.equal(hideSecrets('', [SECRET]), '')
})

test('the template keeps its fixed words around hidden texts and numbers', () => {
  const cause = hideSecrets(`Cannot read ${SECRET.value}`, [SECRET])
  assert.equal(
    hiddenText`The turn ended\n(${3} calls): ${cause}.`,
    `The turn ended\n(3 calls): Cannot read ${SECRET.placeholder}.`,
  )
})

test('a clipped text is a piece of the hidden text, at every length', () => {
  const hidden = hideSecrets(`With ${SECRET.value} it works`, [SECRET])
  for (let max = 0; max <= hidden.length + 1; max += 1)
    assert.equal(clipHidden(hidden, max), hidden.slice(0, max))
  assert.equal(clipHidden(hidden, 9), 'With [per')
})
