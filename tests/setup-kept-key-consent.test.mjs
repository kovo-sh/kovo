// `--found-key yes` is about one key: the one setup asked about. Another found key, of whatever provider, needs a question of its own.
// Hermetic: the setup harness with temp homes, the providers answered here, made-up keys.
import assert from 'node:assert/strict'
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { harness, signInUrl, waitingSignIn } from './helpers/cli-setup-harness.ts'

const TOOL = 'sk-or-v1-made-up-opencode-ocd3'
const TOGETHER = 'made-up-together-key-0123456789-tog5'
const ASKS_TOOL =
  'Kovo found an OpenRouter key that OpenCode saved (ends in …ocd3). Use it for Kovo?'
const ASKS_TOGETHER =
  'Kovo found a Together key from TOGETHER_API_KEY (ends in …tog5). Use it for Kovo?'
const REFUSED =
  'OpenRouter refused the key that OpenCode saved (ends in …ocd3), so Kovo does not use it.'

/** Setup with a key OpenCode saved, one of Together in the environment, and an OpenRouter that refuses the first. */
function withBoth(t) {
  const h = harness(t)
  const authFile = join(dirname(h.home), '.local', 'share', 'opencode', 'auth.json')
  mkdirSync(dirname(authFile), { recursive: true })
  writeFileSync(authFile, JSON.stringify({ openrouter: { type: 'api', key: TOOL } }))
  const sent = []
  const saved = []
  h.setup.browserSignIn = waitingSignIn
  h.setup.prepareOpenRouter = undefined // The real one.
  h.setup.saveOpenRouter = async (_ctx, _conn, { key, source, credit }) => {
    saved.push(key)
    return { ...h.model, source, credit }
  }
  h.setup.listSavedModels = async () => []
  const request = async (_url, { headers }) => {
    const key = headers.authorization.replace('Bearer ', '')
    sent.push(key)
    return { status: key === TOOL ? 401 : 200, headers: {}, text: '{"data":{}}' }
  }
  const readTextFile = path => readFileSync(path, 'utf8')
  const ports = { env: { TOGETHER_API_KEY: TOGETHER }, request, readTextFile }
  const agent = (...more) => h.cli(['setup', '--json', ...more], ports)
  return { agent, sent, saved, authFile }
}

test('after a yes to a key that is refused, the key of another provider gets its own question and its own yes', async t => {
  const h = withBoth(t)
  assert.equal((await h.agent()).data.message, ASKS_TOOL)
  const next = await h.agent('--found-key', 'yes')
  assert.equal(next.envelope.status, 'needs_human')
  assert.equal(next.data.message, `${REFUSED} ${ASKS_TOGETHER}`)
  assert.deepEqual([h.sent, h.saved], [[TOOL], []], 'nothing is sent to Together before the answer')
  // The second yes is about Together's key, and does not bring the refused one back.
  const used = await h.agent('--found-key', 'yes')
  assert.equal(used.data.next.step, 'app', used.stdout)
  assert.deepEqual(h.saved, [TOGETHER])
  assert.ok(!h.sent.slice(1).includes(TOOL))
})

test('a yes that comes without a question before it is about one key, too', async t => {
  const h = withBoth(t)
  assert.equal((await h.agent('--found-key', 'yes')).data.message, `${REFUSED} ${ASKS_TOGETHER}`)
  assert.deepEqual([h.sent, h.saved], [[TOOL], []])
})

test('when the key of the question is gone, the yes does not go over to another one', async t => {
  const h = withBoth(t)
  assert.equal((await h.agent()).data.message, ASKS_TOOL)
  rmSync(h.authFile)
  assert.equal((await h.agent('--found-key', 'yes')).data.message, ASKS_TOGETHER)
  assert.deepEqual([h.sent, h.saved], [[], []])
  const no = await h.agent('--found-key', 'no')
  assert.equal(no.data.signInUrl, signInUrl)
  assert.deepEqual([h.sent, h.saved], [[], []])
})
