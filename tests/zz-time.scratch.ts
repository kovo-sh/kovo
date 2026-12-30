import { test } from 'node:test'
import { signInAt } from './helpers/form-login-driver.ts'
import { SESSION_COOKIE } from './helpers/real-sign-in-browser.ts'
import { signInFlowApp } from './helpers/sign-in-flow-app.ts'
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
test('time', async t => {
  const one = '<form method="post" action="/enter"><input name="email" type="email"><input name="password" type="password"><button type="submit">Go</button></form>'
  const two = '<form method="post" action="/pw"><input name="email" type="email"><button type="submit">Go</button></form>'
  const pw = '<form method="post" action="/enter"><input name="password" type="password"><button type="submit">Go</button></form>'
  for (const [name, login] of [['one form', one], ['two steps', two]] as const) {
    const app = await signInFlowApp(t, { 'GET /login': { body: login }, 'POST /pw': { body: pw },
      'POST /enter': { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } } })
    const took: number[] = []
    for (let i = 0; i < 15; i++) { const s = Date.now(); const e = await signInAt(app.origin, {timeoutMs: 15000}); if (e instanceof Error) throw e; took.push(Date.now() - s) }
    took.sort((a, b) => a - b); console.error(name, 'median', took[7], 'min', took[0], 'max', took[14])
  }
})
