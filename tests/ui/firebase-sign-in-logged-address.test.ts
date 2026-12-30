/**
 * UI tier (real Chromium): the address of a refused write, as the log of a sign-in shows it. The session that the app gave a
 * moment before is hidden in it, also when the page put it into a part of the path; a short cookie, as for a language, hides
 * nothing. Beside `tests/ui/firebase-sign-in-repairs-review-browser.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { before, test } from 'node:test'
import { chromium } from 'playwright-core'
import { ADA, kovoProject, startApp } from '../helpers/firebase-sign-in-lab.ts'
import { asProjectLab, startReviewLab } from '../helpers/firebase-sign-in-review-lab.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

const SESSION = 's:app-session/of+ada_0123456789abcdef'
const LOGIN = `<!doctype html><form id="login"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form><script>
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const body = JSON.stringify(Object.fromEntries(new FormData(event.target)))
    const headers = { 'content-type': 'application/json' }
    const { session } = await fetch('/api/sign-in', { method: 'POST', headers, body }).then(res => res.json())
    const next = '/api/next/x-' + encodeURIComponent(session) + '/en/please'
    await fetch(next, { method: 'POST' }).catch(() => undefined)
    location.href = '/home'
  })
</script>`

test('a refused write is logged without the session it came with, and with the rest of its path', async t => {
  const lab = await startReviewLab(t)
  const app = await startApp(t, {
    'GET /login': () => ({ headers: { 'set-cookie': 'lang=en; Path=/' }, body: LOGIN }),
    'POST /api/sign-in': () => ({
      headers: { 'set-cookie': `sid=${encodeURIComponent(SESSION)}; Path=/; HttpOnly` },
      body: JSON.stringify({ session: SESSION }),
    }),
  })
  const printed: string[] = []
  const info = console.info.bind(console)
  t.mock.method(console, 'info', (...words: unknown[]) => {
    printed.push(words.map(String).join(' '))
    info(...words)
  })
  await kovoProject(t, asProjectLab(lab), app, 10_000).signIn('ada', ADA)
  const refused = printed.filter(line => line.includes('auth.sign_in_write.refused'))
  assert.equal(refused.length, 1)
  assert.equal(
    JSON.parse(String(refused[0])).request,
    `POST ${app.origin}/api/next/x-[redacted]/en/please`,
  )
})
