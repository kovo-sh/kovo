// An older Kovo saved the key of the environment and kept no mark of it. When that key has no credit, `kovo setup --json --model-key`
// has to give the sign-in for another one, not save the same key again. A key with credit that the user has set since is still taken.
// Hermetic: the setup harness with a temp home, OpenRouter answered here, made-up keys.
import assert from 'node:assert/strict'
import test from 'node:test'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { withCodeSignIn } from './helpers/code-sign-in.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const LOW = 'sk-or-v1-made-up-key-without-credit'
const FUNDED = 'sk-or-v1-made-up-key-with-credit'

/** The key step is done with LOW from the environment, in a state as the older Kovo wrote it: without `savedKeys`. */
async function savedByOlderKovo(t) {
  const h = harness(t)
  const saved = []
  withCodeSignIn(t, h)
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
    h.cli(['setup', '--json', '--full', ...more], {
      env: { SSH_TTY: '/dev/pts/1', OPENROUTER_API_KEY: key },
      request,
    })
  const step = () => loadSetupState(h.home, 0).steps.model_key

  await run(LOW)
  assert.deepEqual(saved, [LOW])
  const state = loadSetupState(h.home, 0)
  const { savedKeys, ...details } = state.steps.model_key.details
  assert.equal(savedKeys.length, 1)
  saveSetupState(h.home, {
    ...state,
    steps: { ...state.steps, model_key: { ...state.steps.model_key, details } },
  })
  assert.equal(step().details.savedKeys, undefined)
  assert.equal(step().details.credit.kind, 'low')
  saved.length = 0
  return { saved, run, credit: () => step().details.credit.kind }
}

test('the key without credit that an older Kovo saved is not taken again: the user gets the sign-in', async t => {
  const h = await savedByOlderKovo(t)
  for (const _ of ['first', 'once more']) {
    const out = await h.run(LOW, '--model-key')
    assert.deepEqual(h.saved, [], out.data.message)
    assert.equal(out.envelope.status, 'needs_human')
    assert.ok(out.data.signInUrl, out.stdout)
  }
  assert.equal(h.credit(), 'low')
})

for (const when of ['at once', 'after the sign-in link'])
  test(`a new key with credit in the environment is taken ${when}`, async t => {
    const h = await savedByOlderKovo(t)
    if (when !== 'at once') await h.run(LOW, '--model-key')
    const out = await h.run(FUNDED, '--model-key')
    assert.deepEqual(h.saved, [FUNDED], out.data.message)
    assert.equal(h.credit(), 'ok')
  })

test('a yes still takes the key that is in the environment', async t => {
  const h = await savedByOlderKovo(t)
  await h.run(LOW, '--found-key', 'yes')
  assert.deepEqual(h.saved, [LOW])
})
