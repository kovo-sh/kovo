/**
 * UI tier (real Chromium): the universal `browser_session` login completes against a plaintext loopback lab
 * (`http://127.0.0.1:<port>`) through the production form-login egress proxy and default sandboxed Chromium launcher.
 * Before the fix the proxy hardcoded `allowHttp: false` and every loopback `http://` login died `403 scheme_blocked`.
 *
 * Defensive QA verification only: loopback-only benign login lab.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import test from 'node:test'
import { chromium } from 'playwright-core'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import {
  loopbackLoginApp,
  loopbackLoginProject as project,
} from '../helpers/persona-loopback-login-lab.ts'
import { assertLayoutGates } from './_gates.ts'
import { succeeded } from '../helpers/sign-in-result.ts'

test('real Chromium browser_session login succeeds on a plaintext loopback lab through the egress proxy', async t => {
  const executable = chromium.executablePath()
  if (!existsSync(executable)) return t.skip(`Playwright chromium not installed at ${executable}`)
  const origin = await loopbackLoginApp(t)
  const { storage, projectId, personaId } = project(t, origin)
  const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
  const result = succeeded(await manager.authenticatePersona(storage, projectId, personaId))
  assert.equal(result.adapterUsed, 'browser_session')
  assert.equal(result.headerType, 'cookie')
  const sessionCookie = result.session?.value ?? ''
  assert.match(sessionCookie, /sid=loopback_session_0123456789abcdef/)
  // Page checkpoints: the lab login form renders cleanly, and the minted session lands signed in.
  const browser = await chromium.launch()
  t.after(() => browser.close())
  const page = await browser.newPage()
  await page.goto(`${origin}/login`)
  await assertLayoutGates(page, { label: 'loopback lab login form', cta: 'button[type=submit]' })
  await page.setExtraHTTPHeaders({ cookie: sessionCookie })
  await page.goto(`${origin}/home`)
  assert.equal(await page.textContent('p'), 'signed in')
  await assertLayoutGates(page, { label: 'loopback lab signed-in home' })
})
