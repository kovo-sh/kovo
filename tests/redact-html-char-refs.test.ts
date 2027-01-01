/**
 * A page of the app under test may write any character of a secret as an HTML character reference. The secret is found by
 * what the page decodes to, so the spelling does not matter, and all other text stays byte for byte.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { compileSecretMatcher, redact, scanSecrets } from '../src/server/redact.ts'
import { cpuTimed } from './helpers/cpu-time.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const TOKEN = 'ab+cd/ef9Kx2=='
const QUOTED = 'lab"pa\'ss&w<or>d41'
const secretsOf = (value: string) => [{ value, placeholder: '[p]' }]

const decimal = (c: string): string => `&#${c.codePointAt(0)};`
const hex = (c: string): string => `&#x${c.codePointAt(0)!.toString(16)};`
const SPELLINGS: Readonly<Record<string, (text: string) => string>> = {
  'decimal, special characters only': text => text.replace(/\W/g, decimal),
  'padded decimal': text => text.replace(/\W/g, c => `&#0${c.codePointAt(0)};`),
  'hex, upper case': text => text.replace(/\W/g, c => hex(c).toUpperCase()),
  'hex, lower case': text => text.replace(/\W/g, hex),
  'every character': text => [...text].map(decimal).join(''),
  'only the first special character': text => text.replace(/\W/, decimal),
  'names where there are some': text =>
    text
      .replaceAll('&', '&amp;')
      .replaceAll('"', '&quot;')
      .replaceAll('+', '&plus;')
      .replaceAll('/', '&sol;')
      .replaceAll('=', '&equals;'),
}

for (const [name, spell] of Object.entries(SPELLINGS))
  test(`a secret in a page is hidden: ${name}`, () => {
    for (const value of [TOKEN, QUOTED]) {
      const page = (shown: string) => `<p>a &amp; b&nbsp;</p><input value="${shown}"> &#43; &copy`
      assert.equal(redact(page(spell(value)), secretsOf(value)), page('[p]'))
      const [hit] = scanSecrets(page(spell(value)), { secrets: secretsOf(value) })
      assert.deepEqual([hit?.kind, hit?.count], ['named_secret', 1])
    }
  })

test('the base64 form of a secret is hidden too', () => {
  const value = 'pA?Secret>99/88+'
  const base64 = Buffer.from(value).toString('base64')
  assert.match(base64, /\W/)
  assert.equal(redact(`v=${base64.replace(/\W/g, decimal)};`, secretsOf(value)), 'v=[p];')
})

test('a secret that holds a reference of its own is still found as it is', () => {
  const value = 'ab&#43;cd-77120'
  assert.equal(redact(`x ${value} y`, secretsOf(value)), 'x [p] y')
})

test('text without the secret stays byte for byte', () => {
  const page = '<a href="/?a=1&b=2&copy=3">ab&#43;cd &amp;#43; &#0; &#xD800; &nope; &notit; &</a>'
  assert.equal(redact(page, secretsOf(TOKEN)), page)
})

test('a preview cut anywhere in the secret shows nothing of it', () => {
  const matcher = compileSecretMatcher(secretsOf(TOKEN))
  const spelled = TOKEN.replace(/\W/g, decimal)
  for (let cut = 1; cut <= spelled.length; cut += 1)
    assert.equal(matcher.redactPreview(`<b>${spelled.slice(0, cut)}`, true), '<b>[p]', `${cut}`)
  const masked = matcher.mask(`<b>${spelled}</b>`, false)
  assert.equal(masked, `<b>${'*'.repeat(spelled.length)}</b>`)
  assert.equal(matcher.mask(`<b>${spelled.slice(0, 9)}`, true), `<b>${'*'.repeat(9)}`)
})

test('a hostile page costs time that grows with its length only', () => {
  const matcher = compileSecretMatcher(secretsOf(TOKEN))
  for (const unit of ['&a', '&#43;', '&amp;', '&#', 'ab&#43;']) {
    const page = unit.repeat(200_000)
    const { value: shown, cpuMs } = cpuTimed(() => matcher.redact(page))
    assert.equal(shown, page)
    checkPerfBudget({
      file: import.meta.filename,
      name: `refs ${unit}`,
      ms: cpuMs,
      budgetMs: 1_500,
    })
  }
})
