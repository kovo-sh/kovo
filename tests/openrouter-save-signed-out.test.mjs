// When Kovo cannot save the OpenRouter key, only a CLI that is not signed in is sent to `kovo login`: the kind of the failure
// decides, never words in a message that the server wrote.
import assert from 'node:assert/strict'
import test from 'node:test'
import { saveOpenRouter } from '../packages/cli/src/openrouter-auth.mjs'
import { initialSetupState } from '../packages/cli/src/setup-state.mjs'
import { encodePayload, serverFnId } from '../packages/cli/src/wire.mjs'

const URL_BASE = 'http://127.0.0.1:8000'
const PREPARED = { key: 'sk-or-v1-test', source: 'env', credit: { kind: 'unknown' } }
const BEFORE = { state: initialSetupState(0), say: text => assert.fail(text) }

async function advice(token, response) {
  const ctx = { env: {}, err: () => {}, request: async () => response }
  const conn = { url: URL_BASE, origin: URL_BASE, token }
  const saved = await saveOpenRouter(ctx, conn, PREPARED, BEFORE)
  assert.equal(saved.kind, 'blocked')
  return saved.remediation.map(({ command }) => command)
}
const answer = (status, body) => ({
  status,
  headers: {},
  text: JSON.stringify(encodePayload(body).t),
})

test('a CLI without a session, or with one the server refuses, is told to sign in', async () => {
  assert.deepEqual(await advice(undefined, answer(200, {})), ['kovo login'])
  assert.deepEqual(await advice('token', answer(401, {})), ['kovo login'])
})

test('a server error that only quotes a 401 is not a missing sign-in', async () => {
  const quoted = answer(500, { error: { message: 'The model provider said HTTP 401.' } })
  assert.deepEqual(await advice('token', quoted), ['kovo status'])
  assert.deepEqual(await advice('token', answer(403, {})), ['kovo status'])
})

test('a key is not saved while the server does not say which models it has, and can be tried again', async () => {
  const refuse = answer(500, { error: { message: 'Busy.' } })
  for (const [failing, said, answered] of [
    ['listModels', refuse, false],
    // One that does not know the question.
    ['listModels', answer(404, {}), false],
    ['listModels', answer(200, { result: null }), false],
    ['saveModel', refuse, true],
  ]) {
    const asked = []
    const request = async url => {
      const name = ['listModels', 'saveModel'].find(fn => url.includes(serverFnId(fn)))
      asked.push(name)
      return name === failing ? said : answer(200, { result: [] })
    }
    const ctx = { env: {}, err: () => {}, request }
    const conn = { url: URL_BASE, origin: URL_BASE, token: 'token' }
    const saved = await saveOpenRouter(ctx, conn, PREPARED, BEFORE)
    assert.deepEqual([saved.kind, saved.answered, asked.at(-1)], ['blocked', answered, failing])
    assert.ok(!JSON.stringify(saved).includes(PREPARED.key))
  }
})
