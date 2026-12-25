/**
 * UI tier (real Chromium): a form login that sets no cookie and keeps its token in `localStorage`, `sessionStorage` or
 * IndexedDB is stored with that storage, read through the production sign-in guards. Browser-free rules:
 * `tests/persona-auth-login-custody-persist.test.ts`.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { chromium } from 'playwright-core'
import { FORM, ON_SUBMIT, signInAt } from '../helpers/form-login-driver.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const TOKEN = `${part({ alg: 'HS256', typ: 'JWT' })}.${part({ sub: 'ada', scope: 'read' })}.c2lnbmF0dXJlLWJ5dGVz`

const KEEP = {
  localStorage: `localStorage.setItem('auth', token)`,
  sessionStorage: `sessionStorage.setItem('auth', token)`,
  indexedDB: `await new Promise(resolve => {
    const open = indexedDB.open('auth', 1)
    open.onupgradeneeded = () => open.result.createObjectStore('users')
    open.onsuccess = () => {
      const tx = open.result.transaction('users', 'readwrite')
      tx.objectStore('users').put({ accessToken: token }, 'me')
      tx.oncomplete = resolve
    }
  })`,
} as const

const skip = existsSync(chromium.executablePath())
  ? false
  : `Playwright chromium not installed at ${chromium.executablePath()}`

for (const [plane, keep] of Object.entries(KEEP)) {
  test(`a cookieless sign-in keeps the token its page wrote to ${plane}`, { skip }, async t => {
    const page = `${FORM}${ON_SUBMIT(`
      const token = await (await write('/login', fields)).text()
      ${keep}
      location.href = '/home'`)}`
    const server = createServer((req, res) => {
      req.resume()
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end(req.method === 'POST' ? TOKEN : req.url === '/home' ? '<p>signed in</p>' : page)
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const session = await signInAt(origin)
    if (session instanceof Error) throw session
    assert.equal(session.headerType, 'bearer')
    assert.equal(session.value, TOKEN)
    const held = session.bundle?.storageByOrigin?.[origin]
    assert.deepEqual(Object.keys(held ?? {}), [plane])
    assert.ok(JSON.stringify(held).includes(TOKEN))
  })
}
