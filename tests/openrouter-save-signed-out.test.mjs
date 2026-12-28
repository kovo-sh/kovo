// When Kovo cannot save the OpenRouter key, only a CLI that is not signed in is sent to `kovo login`: the kind of the failure
// decides, never words in a message that the server wrote.
import assert from 'node:assert/strict'
import test from 'node:test'
import { saveOpenRouter } from '../packages/cli/src/openrouter-auth.mjs'
import { encodePayload } from '../packages/cli/src/wire.mjs'

const URL_BASE = 'http://127.0.0.1:8000'
const PREPARED = { key: 'sk-or-v1-test', source: 'env', credit: { kind: 'unknown' } }

async function advice(token, response) {
  const ctx = { env: {}, err: () => {}, request: async () => response }
  const saved = await saveOpenRouter(ctx, { url: URL_BASE, origin: URL_BASE, token }, PREPARED)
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
