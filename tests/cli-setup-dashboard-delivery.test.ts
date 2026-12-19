import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { harness } from './helpers/cli-setup-harness.ts'

test('setup says plainly when the browser did not open and points at a fresh kovo login link', async t => {
  const { cli, setup } = harness(t)
  setup.presentDashboard = async () => false
  const result = await cli(['setup', '--json', '--app-current'])
  assert.equal(result.code, 0, result.stderr)
  assert.equal(result.data.delivered, false)
  assert.match(result.data.message, /the browser did not open, so the dashboard is not open/)
  assert.match(result.data.message, /run `kovo login --json`/)
  assert.ok(result.envelope?.remediation.some(item => item.command === 'kovo login --json'))
})

test('setup keeps the short ready message when the dashboard opened', async t => {
  const { cli } = harness(t)
  const result = await cli(['setup', '--json', '--app-current'])
  assert.equal(result.data.delivered, true)
  assert.match(result.data.message, /^Kovo is ready\. Dashboard http:\/\/127\.0\.0\.1:8000$/)
  assert.ok(!result.envelope?.remediation.some(item => item.command === 'kovo login --json'))
})

test('a rejected piped key offers the still-waiting browser sign-in link in data.signInUrl', async t => {
  const { cli, setup, home } = harness(t)
  const url = 'https://openrouter.ai/auth?callback_url=http%3A%2F%2F127.0.0.1%3A3999'
  mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
  const listener = {
    kind: 'waiting',
    pid: process.pid,
    sink: 'save',
    url,
    expiresAt: Date.now() + 600_000,
  }
  writeFileSync(join(home, 'run', 'openrouter-signin.json'), JSON.stringify(listener), {
    mode: 0o600,
  })
  setup.connectOpenRouter = async () => ({
    kind: 'needs_human',
    reason: 'OpenRouter rejected that key; sign in again or paste a different key.',
    action: 'Sign in again with `kovo setup --json`.',
    url: null,
  })
  const result = await cli(['setup', '--json', '--key-stdin'])
  assert.equal(result.code, 3)
  assert.equal(result.data.signInUrl, url)
  assert.ok(result.data.message.includes(`Or sign in to OpenRouter at ${url}`))
})

test('a rejected piped key without a waiting listener reports no sign-in link', async t => {
  const { cli, setup } = harness(t)
  setup.connectOpenRouter = async () => ({
    kind: 'needs_human',
    reason: 'OpenRouter rejected that key.',
    action: 'Retry.',
    url: null,
  })
  const result = await cli(['setup', '--json', '--key-stdin'])
  assert.equal(result.data.signInUrl, null)
})

test('install guide step 5 branches on data.delivered and never claims an unopened dashboard', () => {
  const guide = readFileSync(join(import.meta.dirname, '..', 'docs', 'llms-install.md'), 'utf8')
  const step5 = guide.slice(guide.indexOf('## Step 5: done'))
  assert.match(step5, /check `data\.delivered`/)
  assert.match(step5, /`false`: the browser did not open\. Never say the dashboard is open/)
  assert.match(step5, /run `kovo login --json`/)
})
