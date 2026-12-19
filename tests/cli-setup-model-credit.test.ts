// A saved OpenRouter key with low credit: setup keeps the key, finishes the app and lab steps, and carries a
// `model_credit_low` warning until a cheap re-check (the server's `testModel` on the stored profile) passes.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { harness } from './helpers/cli-setup-harness.ts'

const creditModule = '../packages/cli/src/model-credit.mjs'
const credit = await import(creditModule)
const recoveryModule = '../packages/cli/src/setup-recovery.mjs'
const { localConnection } = await import(recoveryModule)
const utilModule = '../packages/cli/src/util.mjs'
const util = await import(utilModule)

const KEY_LIMIT_REASON =
  'Your OpenRouter key is saved, but its spending limit has $0.00 left (Kovo needs at least $0.50 to scan).'

function lowCreditSetup(t: Parameters<typeof harness>[0]) {
  const h = harness(t)
  const tests: Record<string, unknown>[] = []
  let funded = false
  Object.assign(h.setup, {
    browserSignIn: async () => {
      h.calls.push('model_key')
      return { ...h.model, credit: { kind: 'low', cause: 'key_limit', amountUsd: 0 } }
    },
    testModel: async (_ctx: unknown, _conn: unknown, data: Record<string, unknown>) => {
      tests.push(data)
      if (!funded) throw new Error('The provider quota or credit balance was exhausted.')
      return { ok: true }
    },
  })
  return { ...h, tests, fund: () => (funded = true) }
}

const creditWarnings = (envelope: { warnings: { code: string; message: string }[] } | null) =>
  (envelope?.warnings ?? []).filter(w => w.code === 'model_credit_low') as {
    code: string
    message: string
  }[]

test('low credit: the key is saved, setup reaches ready, and the envelope names the key limit', async t => {
  const { cli, calls, tests, stateFile } = lowCreditSetup(t)
  const result = await cli(['setup', '--json', '--app-current'])
  assert.equal(result.code, 0, result.stderr)
  assert.deepEqual(
    calls.slice(-4),
    ['model_key', 'app', 'lab_boot', 'open'],
    'app and lab boot are not blocked',
  )
  assert.equal(tests.length, 0, 'the fresh check at sign-in is enough; no re-check in the same run')
  const saved = JSON.parse(readFileSync(stateFile, 'utf8'))
  assert.equal(saved.steps.model_key.status, 'done')
  assert.deepEqual(saved.steps.model_key.details.credit, {
    kind: 'low',
    cause: 'key_limit',
    amountUsd: 0,
  })
  assert.ok(result.data.message.startsWith('Kovo is ready. Dashboard '))
  assert.ok(result.data.message.includes(KEY_LIMIT_REASON), result.data.message)
  const [warning] = creditWarnings(result.envelope as never)
  assert.ok(warning, 'the ready envelope carries the warning')
  assert.ok(warning.message.startsWith(KEY_LIMIT_REASON))
  assert.deepEqual(result.data.modelCredit, {
    kind: 'low',
    cause: 'key_limit',
    amountUsd: 0,
    url: 'https://openrouter.ai/settings/keys',
  })
})

test('low credit: status re-checks the saved profile without a sign-in and keeps the warning while unfunded', async t => {
  const { cli, calls, tests } = lowCreditSetup(t)
  assert.equal((await cli(['setup', '--json', '--app-current'])).code, 0)
  const status = await cli(['status', '--json'])
  assert.equal(status.code, 0, status.stderr)
  assert.deepEqual(tests, [
    {
      name: 'OpenRouter DeepSeek V4.1 Flash',
      endpoint: 'https://openrouter.ai/api/v1',
      model: 'deepseek/deepseek-v4.1-flash-1017',
      protocol: 'responses',
      id: 'profile',
      key: '',
      enabled: true,
    },
  ])
  assert.equal(creditWarnings(status.envelope as never).length, 1)
  assert.equal(calls.filter(c => c === 'model_key').length, 1, 'no new sign-in')
})

test('low credit: once funded the re-check clears the warning and stops checking', async t => {
  const { cli, tests, fund, stateFile } = lowCreditSetup(t)
  assert.equal((await cli(['setup', '--json', '--app-current'])).code, 0)
  fund()
  const status = await cli(['status', '--json'])
  assert.equal(creditWarnings(status.envelope as never).length, 0)
  assert.deepEqual(JSON.parse(readFileSync(stateFile, 'utf8')).steps.model_key.details.credit, {
    kind: 'ok',
    balanceUsd: null,
  })
  const again = await cli(['setup', '--json'])
  assert.equal(again.code, 0, again.stderr)
  assert.equal(creditWarnings(again.envelope as never).length, 0)
  assert.ok(!again.data.message.includes('OpenRouter'), again.data.message)
  assert.equal(again.data.modelCredit, undefined)
  assert.equal(tests.length, 1, 'a cleared warning is never re-checked')
})

test('low credit: a scan of the local Kovo stops with the cause until the re-check passes', async t => {
  const { cli, home } = lowCreditSetup(t)
  assert.equal((await cli(['setup', '--json', '--app-current'])).code, 0)
  const ctx = util.createContext({ env: {}, homedir: home, stdout: () => {}, stderr: () => {} })
  const conn = localConnection(ctx, home)
  const quota = async () => {
    throw new Error('The provider quota or credit balance was exhausted.')
  }
  await assert.rejects(
    credit.assertModelCredit(ctx, home, conn, quota),
    (error: { message: string; hint: string }) => {
      assert.ok(error.message.startsWith(KEY_LIMIT_REASON), error.message)
      assert.match(error.hint, /settings\/keys/)
      return true
    },
  )
  // Scanning another Kovo is not gated on this machine's key.
  await credit.assertModelCredit(ctx, home, { url: 'http://kovo.example.test' }, quota)
  await credit.assertModelCredit(ctx, home, conn, async () => ({ ok: true }))
  assert.equal(
    credit.creditWarning(JSON.parse(readFileSync(`${home}/setup-state.json`, 'utf8'))),
    null,
  )
})

test('low credit: --model-key redoes a saved key that has no credit (a new sign-in can raise the key limit)', async t => {
  const { cli, calls, setup, model, stateFile } = lowCreditSetup(t)
  assert.equal((await cli(['setup', '--json', '--app-current'])).code, 0)
  setup.browserSignIn = async () => {
    calls.push('model_key')
    return { ...model, credit: { kind: 'ok', balanceUsd: 5 } }
  }
  const redo = await cli(['setup', '--json', '--model-key'])
  assert.equal(redo.code, 0, redo.stderr)
  assert.equal(calls.filter(c => c === 'model_key').length, 2)
  assert.equal(creditWarnings(redo.envelope as never).length, 0)
  const saved = JSON.parse(readFileSync(stateFile, 'utf8'))
  assert.deepEqual(saved.steps.model_key.details.credit, { kind: 'ok', balanceUsd: 5 })
  assert.equal(saved.steps.lab_boot.status, 'done', 'later steps stay done')
})
