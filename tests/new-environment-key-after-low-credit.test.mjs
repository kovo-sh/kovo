// Over SSH, a saved key without credit is replaced the way Kovo's own answer says: set a new OPENROUTER_API_KEY, restart the agent,
// and run `kovo setup --json --model-key`. That call has to take the new key, and still pass over the one that is saved already.
// Hermetic: the setup harness with a temp home, OpenRouter answered here, made-up keys.
import assert from 'node:assert/strict'
import test from 'node:test'
import { loadSetupState } from '../packages/cli/src/setup-state.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const LOW = 'sk-or-v1-made-up-key-without-credit'
const FUNDED = 'sk-or-v1-made-up-key-with-credit'
const FINISH = 'kovo setup --json --model-key'

/** The key step is done with LOW, and `--model-key` has given the SSH instructions. `finish` follows them with `key` set. */
async function toldToSetAnotherKey(t) {
  const h = harness(t)
  const saved = []
  h.setup.browserSignIn = undefined // The real one: over SSH it only gives instructions.
  h.setup.prepareOpenRouter = undefined // The real one: it checks the key with `request`.
  h.setup.testModel = async () => {
    throw new Error('The saved key has no credit.')
  }
  h.setup.saveOpenRouter = async (_ctx, _conn, { key, source, credit }) => {
    saved.push(key)
    return { ...h.model, source, credit }
  }
  const request = async (url, { headers }) => {
    const total = headers.authorization === `Bearer ${FUNDED}` ? 50 : 0
    const data = url.endsWith('/credits') ? { total_credits: total, total_usage: 0 } : {}
    return { status: 200, headers: {}, text: JSON.stringify({ data }) }
  }
  const run = (key, ...more) =>
    h.cli(['setup', '--json', ...more], {
      env: { SSH_TTY: '/dev/pts/1', OPENROUTER_API_KEY: key },
      request,
    })
  const credit = () => loadSetupState(h.home, 0).steps.model_key.details.credit.kind

  await run(LOW)
  assert.deepEqual(saved, [LOW])
  assert.equal(credit(), 'low')
  const told = await run(undefined, '--model-key')
  assert.equal(told.data.remote, true, told.stdout)
  const again = told.envelope.remediation.find(fix => fix.command === FINISH)
  assert.match(JSON.stringify(again), /set OPENROUTER_API_KEY and restarted the agent/)
  saved.length = 0
  return { saved, credit, finish: key => run(key, '--model-key') }
}

test('the new key the user set in the environment, as Kovo said, replaces the one without credit', async t => {
  const h = await toldToSetAnotherKey(t)
  const out = await h.finish(FUNDED)
  assert.deepEqual(h.saved, [FUNDED], `the new key is not used: ${out.data.message}`)
  assert.equal(h.credit(), 'ok')
})

test('the key without credit that is saved already is passed over when the environment still has it', async t => {
  const h = await toldToSetAnotherKey(t)
  const out = await h.finish(LOW)
  assert.deepEqual(h.saved, [])
  assert.equal(out.envelope.status, 'needs_human')
  assert.equal(out.data.remote, true)
  assert.equal(h.credit(), 'low')
})
