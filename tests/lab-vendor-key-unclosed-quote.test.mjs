/**
 * `kovo lab vendor stripe --use test` on a `.kovo/.env` in which a value opens a quote and never closes it, while a later line
 * holds a quote: the lines in between are the user's other settings. Kovo changes nothing, says which line has the open quote
 * and that the key was not saved, and shows no value of the file.
 *
 * Hermetic: temp dirs and made-up values. No Docker or network.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { harness } from './helpers/cli-setup-harness.ts'

/** A made-up key: never a real credential. */
const KEY = `sk_test_${'A1b2C3d4'.repeat(3)}`
const VALUES = ['old-stripe-value', 'db-password-value', 'other-value', 'last-value']
const MANIFEST = `${JSON.stringify({ vendors: { stripe: { uses: ['customers'] } } })}\n`

async function chooseTestMode(t, env) {
  const h = harness(t)
  const file = name => join(h.repo, '.kovo', name)
  mkdirSync(join(h.repo, '.kovo'))
  writeFileSync(file('lab.json'), MANIFEST)
  writeFileSync(file('.env'), env)
  const run = await h.cli(['lab', 'vendor', 'stripe', '--use', 'test', '--json'], {
    setup: { promptVendorKey: async () => ({ kind: 'line', text: KEY }) },
  })
  return { run, file }
}

for (const [what, quote, other] of [
  ['double quote, and a quoted value follows', '"', '"other-value"'],
  ['single quote, and a quoted value follows', "'", "'other-value'"],
  ['double quote, and a quoted address follows', '"', '"http://other-value"'],
  ['double quote, and an inch sign follows', '"', 'other-value 5"'],
])
  test(`an open ${what}: no line is lost and the key is not saved`, async t => {
    const env = [
      'FIRST=1',
      `STRIPE_SECRET_KEY=${quote}old-stripe-value`,
      'DB_PASSWORD=db-password-value',
      `OTHER=${other}`,
      'LAST=last-value',
      '',
    ].join('\n')
    const { run, file } = await chooseTestMode(t, env)
    // Compared as booleans, so a failure prints no value of the file.
    assert.ok(readFileSync(file('.env'), 'utf8') === env, 'the env file changed')
    assert.equal(run.envelope.status, 'error')
    assert.match(run.stdout, /line 2 of \.kovo\/\.env opens a quote/)
    assert.match(run.stdout, /the key you typed was not saved/)
    const shown = [...VALUES, KEY].filter(v => `${run.stdout}${run.stderr ?? ''}`.includes(v))
    assert.equal(shown.length, 0, 'the message shows a value')
    assert.equal(readFileSync(file('lab.json'), 'utf8'), MANIFEST, 'the choice was recorded')
    assert.ok(!existsSync(file('.gitignore')), 'another file was written')
  })

test('once the quote is closed the same command saves the key and keeps every other line', async t => {
  const env =
    'FIRST=1\nSTRIPE_SECRET_KEY="old-stripe-value"\nDB_PASSWORD=db-password-value\nOTHER="other-value"\n'
  const { run, file } = await chooseTestMode(t, env)
  assert.equal(run.envelope.status, 'ok')
  const want = `FIRST=1\nDB_PASSWORD=db-password-value\nOTHER="other-value"\nSTRIPE_SECRET_KEY=${KEY}\n`
  assert.ok(readFileSync(file('.env'), 'utf8') === want, 'the env file is not as expected')
  assert.equal(JSON.parse(readFileSync(file('lab.json'), 'utf8')).vendors.stripe.use, 'test')
})
