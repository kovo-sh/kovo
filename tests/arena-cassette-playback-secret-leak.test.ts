/**
 * Arena cassette playback counts the persona credentials it is given on the replay wire: a model request carrying a
 * persona's bearer token or cookie fails the cell (`cassette_secret_leak_detected`), while a request that only names
 * public persona facts (id, tenant selector, target origin) replays clean. Real recorder, Store and Synth-LLM loopback
 * listener.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import {
  ArenaCassetteError,
  CASSETTE_SECRET_LEAK,
  cellCassettePath,
  openArenaCellCassette,
} from '../scripts/lib/arena-cassette.mts'
import { parsePersonaMap, personaSecrets } from '../scripts/lib/arena-cell-runtime.ts'
import { parseResponsesRequest } from '../scripts/lib/synth-llm/world-tracker.ts'
import { startReplayLlm } from '../scripts/lib/warm-farm-llm-replay.ts'
import { createCassetteRecorder } from '../src/server/engine/cassette.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-arena-leak-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const ORIGIN = 'http://127.0.0.1:41003'
const BEARER = 'tok-Zq81mVx04LrT7pWc'
const COOKIE = 'sess-9fKd27QhXb63NwYe'
const SECRETS = personaSecrets(
  parsePersonaMap({
    'org-a-admin': {
      authKind: 'bearer',
      secret: BEARER,
      tenantRef: 'tenant-acme',
      headers: { 'X-Tenant': 'tenant-acme', Origin: ORIGIN },
    },
    'org-a-member': { authKind: 'cookie', secret: `sid=${COOKIE}` },
  }),
)

/** Record one turn for a prompt, play it back over the wire with the same prompt, and close the cell. */
async function playback(target: string, prompt: string, { url = ORIGIN, secrets = SECRETS } = {}) {
  const body = {
    model: 'kovo-synth',
    input: [{ role: 'user', content: prompt }],
    tools: [{ type: 'function', name: 'http_send', parameters: { type: 'object' } }],
  }
  const view = parseResponsesRequest({ body, keyOrigins: [url] })
  createCassetteRecorder(cellCassettePath(dir, 'solo', target), {
    manifest: { app: target },
  }).recordWireTurn(
    { messages: [] },
    {
      assetKey: view.sessionKey.split(':').at(-1)!,
      turnIndex: view.conversationTurn + 1,
      text: '',
      toolCalls: [{ name: 'http_send', arguments: {} }],
      stopReason: 'tool_calls',
    },
  )
  let endpoint = ''
  const cell = await openArenaCellCassette({
    mode: 'playback',
    dir,
    engineId: 'solo',
    target,
    origins: [url],
    secrets,
    startReplay: async input => {
      const replay = await startReplayLlm(input)
      endpoint = replay.endpoint
      return replay
    },
  })
  try {
    const res = await fetch(`${endpoint}/responses`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    })
    assert.equal(res.status, 200)
    await res.text()
  } finally {
    await cell.close()
  }
  return cell
}

for (const [name, leaked] of [
  ['framed bearer', `Bearer ${BEARER}`],
  ['bare bearer token', BEARER],
  ['cookie', COOKIE],
] as const) {
  test(`playback fails the cell when a ${name} reaches a model request`, async () => {
    const cell = await playback(name.replaceAll(' ', '-'), `scan with ${leaked}`)
    assert.throws(
      () => cell.finalSummary(),
      (err: unknown) => {
        assert.ok(err instanceof ArenaCassetteError)
        assert.equal(err.code, CASSETTE_SECRET_LEAK)
        assert.ok(!err.message.includes(leaked), 'the error never echoes the credential')
        return true
      },
    )
  })
}

test('playback stays clean when the request names only public persona facts', async () => {
  const cell = await playback('clean', `scan ${ORIGIN}/ as org-a-admin of tenant-acme`)
  const { cassetteTelemetry } = cell.finalSummary()
  assert.equal(cassetteTelemetry?.served, 1)
  assert.equal(cassetteTelemetry?.secretLeaksDetected, 0)
})

const extraHeaderSecrets = (headers: Record<string, string>) =>
  personaSecrets(parsePersonaMap({ admin: { authKind: 'bearer', secret: BEARER, headers } }))

for (const [name, url, origin] of [
  ['trailing-slash', `${ORIGIN}/`, ORIGIN],
  ['base-path', `${ORIGIN}/app`, ORIGIN],
  ['default-port', 'http://app-a.example.test:80/', 'http://app-a.example.test'],
] as const) {
  const secrets = extraHeaderSecrets({ Origin: origin, Referer: `${origin}/login` })

  test(`a target URL with a ${name} still exempts its own public origin`, async () => {
    const cell = await playback(`url-${name}`, `scan ${origin}/login`, { url, secrets })
    assert.equal(cell.finalSummary().cassetteTelemetry?.secretLeaksDetected, 0)
  })

  test(`a target URL with a ${name} still fails on the bearer token`, async () => {
    const cell = await playback(`leak-${name}`, `scan ${origin} with ${BEARER}`, { url, secrets })
    assert.throws(() => cell.finalSummary(), { code: CASSETTE_SECRET_LEAK })
  })
}

for (const [name, referer] of [
  ['query', `${ORIGIN}/cb?token=rt-7Hs2kQ9vLx4B`],
  ['fragment', `${ORIGIN}/cb#token=rt-7Hs2kQ9vLx4B`],
  ['userinfo', 'http://qa:rt-7Hs2kQ9vLx4B@127.0.0.1:41003/cb'],
] as const) {
  test(`a same-origin Referer with a credential in its ${name} stays a registered secret`, async () => {
    const secrets = extraHeaderSecrets({ Referer: referer })
    const cell = await playback(`referer-${name}`, `open ${referer}`, { secrets })
    assert.throws(() => cell.finalSummary(), { code: CASSETTE_SECRET_LEAK })
  })
}
