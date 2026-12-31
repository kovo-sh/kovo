import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { harness } from './helpers/cli-setup-harness.ts'

test('setup ends in the chat: no browser opens, and the dashboard waits for kovo login --json on request', async t => {
  const { cli, setup } = harness(t)
  setup.openBrowser = async () => assert.fail('the ready step never opens a browser')
  setup.mintPairingLink = async () => assert.fail('the ready step never spends a sign-in link')
  const result = await cli(['setup', '--json', '--app-current'])
  assert.equal(result.code, 0, result.stderr)
  assert.equal(result.data.delivered, undefined)
  assert.doesNotMatch(
    result.stdout,
    /127\.0\.0\.1:8000/,
    'an address that opens nothing without a sign-in',
  )
  assert.ok(
    result.data.message.startsWith(
      'Kovo is ready. Next, set up the test accounts and run the first scan in this chat (start with `kovo persona list --json`). ' +
        'Do not ask about a scan or a budget yourself: `kovo scan` gives you the question with the sums. Show the user that ' +
        'question, also when they have named a budget before. ',
    ),
    result.data.message,
  )
  assert.match(result.data.message, /Only if the user asks for it, run `kovo login --json`/)
  assert.equal(result.envelope?.remediation[0]?.command, 'kovo persona list --json')
})

test('a person setting up alone in a terminal reads what to run next there, and kovo login', async t => {
  const { cli } = harness(t)
  const result = await cli(['setup', '--skip-model-key', '--app-current'])
  assert.equal(result.code, 0, result.stderr)
  assert.match(
    result.stdout,
    /^Kovo is ready\. Next, from the app's folder, add the test accounts \(`kovo persona add --help`\) and run the first scan \(`kovo scan`\)\./,
  )
  assert.doesNotMatch(result.stdout, /coding agent|Do not ask about a scan/)
  assert.match(result.stdout, /To open the dashboard, run `kovo login`/)
  assert.doesNotMatch(result.stdout, /kovo persona list --json|kovo login --json/)
  assert.match(result.stderr, /\[kovo\] Finishing setup/)
  assert.doesNotMatch(result.stderr, /Preparing the dashboard/)
})

test('a person whose coding agent drives setup finishes in the terminal and is sent back to the agent', async t => {
  const { cli } = harness(t)
  const asked = await cli(['setup', '--json', '--skip-model-key'])
  assert.equal(asked.data.next.step, 'app', JSON.stringify(asked.data))
  const result = await cli(['setup', '--app-current'])
  assert.equal(result.code, 0, result.stderr)
  assert.match(
    result.stdout,
    /^Kovo is ready\. Go back to your coding agent: it sets up the test accounts and runs the first scan\./,
  )
  assert.match(result.stdout, /To open the dashboard, run `kovo login`/)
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
  setup.prepareOpenRouter = async () => ({
    kind: 'needs_human',
    stage: 'key_check',
    reason: 'OpenRouter rejected that key; sign in again or paste a different key.',
    action: 'Sign in again with `kovo setup --json`.',
    url: null,
  })
  const result = await cli(['setup', '--json', '--key-stdin'])
  assert.deepEqual([result.envelope?.status, result.code], ['needs_human', 0])
  assert.equal(result.data.signInUrl, url)
  assert.ok(result.data.message.includes(`Or sign in to OpenRouter at ${url}`))
})

test('a rejected piped key without a waiting listener reports no sign-in link', async t => {
  const { cli, setup } = harness(t)
  setup.prepareOpenRouter = async () => ({
    kind: 'needs_human',
    stage: 'key_check',
    reason: 'OpenRouter rejected that key.',
    action: 'Retry.',
    url: null,
  })
  const result = await cli(['setup', '--json', '--key-stdin'])
  assert.equal(result.data.signInUrl, null)
})

test('install guide step 5 offers the dashboard through kovo login --json and never relies on data.delivered', () => {
  const guide = readFileSync(
    join(import.meta.dirname, '..', 'docs', 'llms-install', 'guide.md'),
    'utf8',
  )
  const step5 = guide.slice(guide.indexOf('## Step 5: done'))
  assert.doesNotMatch(guide, /data\.delivered/)
  assert.match(step5, /Setup never opens the dashboard/)
  assert.match(step5, /Never say the dashboard is open/)
  assert.match(step5, /run `kovo login --json`/)
})
