/**
 * One finding of each level that holds a named secret, the secret of a test account and an e-mail address, read on every way its
 * text leaves the server. The secrets never leave; with `KOVO_ZDR_MODE` the address does not either.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { everyWayOut, repeatableRun, SESSION } from './helpers/repeatable-finding-run.mjs'

const [SIGNATURE, OTHER_SIGNATURE] = ['q7Yb2kLm90', 'z4Xc8nRt31']
const EMAIL = 'alice.smith@mail.example'

async function waysOut(t, zdr) {
  const before = process.env.KOVO_ZDR_MODE
  t.after(() => {
    if (before === undefined) delete process.env.KOVO_ZDR_MODE
    else process.env.KOVO_ZDR_MODE = before
  })
  if (zdr) process.env.KOVO_ZDR_MODE = '1'
  else delete process.env.KOVO_ZDR_MODE
  const s = await repeatableRun(t)
  const invite = sig =>
    s.send(`POST /invites?sig=${sig}&to=${encodeURIComponent(EMAIL)}`, {
      form: { email: EMAIL, note: `from ${SESSION}` },
    })
  const list = to => s.send('GET /invites', { answer: JSON.stringify({ to }) })
  const { id } = s.confirm(
    [list('nobody'), invite(SIGNATURE), list(EMAIL), invite(OTHER_SIGNATURE)],
    `writer invites ${EMAIL} as ${SESSION} through /invites?sig=${SIGNATURE}`,
  )
  const seen = s.judge(
    ['7', '8'].map(n => s.send(`GET /notes/${n}?of=${encodeURIComponent(EMAIL)}&sig=${SIGNATURE}`)),
    `It shows the notes of ${EMAIL} for ?sig=${SIGNATURE} and ${SESSION}.`,
  )
  const texts = await everyWayOut(t, s, [id, seen.id])
  for (const [way, text] of Object.entries(texts))
    for (const secret of [SESSION, SIGNATURE, OTHER_SIGNATURE])
      // The dashboard gets the stored title, whose `?sig=` its own redactor hides before it shows it.
      if (way !== 'dashboard: run findings' || secret === SESSION)
        assert.ok(!text.includes(secret), `${way}: ${secret}\n${text}`)
  return texts
}

/** Also as a query or form value sends it. */
const holdsAddress = text => [EMAIL, encodeURIComponent(EMAIL)].some(form => text.includes(form))

test('without ZDR the secrets stay in and the e-mail address is part of the steps', async t => {
  const texts = await waysOut(t, false)
  for (const way of ['report.md', 'findings.json', 'kovo_get_finding', 'dashboard: steps'])
    assert.ok(holdsAddress(texts[way]), way)
})

test('with ZDR the e-mail address stays in too, on every way out', async t => {
  const texts = await waysOut(t, true)
  for (const [way, text] of Object.entries(texts)) assert.ok(!holdsAddress(text), `${way}\n${text}`)
  assert.match(texts['report.md'], /`to` in the address: your own value\./)
  assert.match(texts['report.md'], /often hold a secret or personal data/)
})
