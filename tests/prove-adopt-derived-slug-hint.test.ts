/**
 * `adoptRecordedValue` of a server-derived slug (`<xid>-<slugified-title>`) built from a minted title stays refused (the
 * custody check never relaxes), and the refusal says what to do next for that shape: keep mints out of slug-source
 * fields or adopt the id. A mint-free id beside it still adopts.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  adoptRecordedValue,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const PLAINTEXT = 'kovomint7f3a9c'
const SLUG = `d4k2m9-${PLAINTEXT}-thread`
const body = { id: 'd4k2m9', slug: SLUG, title: PLAINTEXT }

const created: RecordedProveExchange = {
  exchangeId: 'create',
  seq: 1,
  origin: 'http://app.test',
  method: 'POST',
  path: '/api/threads',
  pathAndQuery: '/api/threads',
  query: {},
  rawRequestUrl: '/api/threads',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
  actorPersona: 'org_a',
  actorTenant: 'tenant-a',
  actorRole: 'owner',
  credentialFingerprint: 'fp-a',
  usedHandles: [],
}

function adopter() {
  const bindings = newProveRoundBindings()
  const ports = {
    maskMinted: (t: string) => t.split(PLAINTEXT).join('__KOVO_MINT_0000000000000001__'),
    carriesMint: (t: string) => t.includes(PLAINTEXT),
    onCounter: () => {},
  }
  return {
    bindings,
    adopt: (pointer: string) =>
      adoptRecordedValue(bindings, [created], 'create', pointer, undefined, ports),
  }
}

test('a derived slug embedding a minted handle is refused with slug-source / id guidance', () => {
  const { adopt, bindings } = adopter()
  let message = ''
  assert.throws(
    () => adopt('/slug'),
    (e: unknown) => e instanceof ProveSandboxApiMisuseError && ((message = e.message), true),
  )
  assert.ok(
    message.includes(
      'server-derived value embeds a minted handle; keep mints out of slug-source fields (title/name) or bind /id',
    ),
    message,
  )
  assert.ok(!message.includes(PLAINTEXT), 'the refusal never echoes the minted plaintext')
  assert.equal(bindings.adopted.length, 0, 'nothing is adopted on refusal')
})

test('the bare minted value is still refused and the mint-free id still adopts', () => {
  const { adopt, bindings } = adopter()
  assert.throws(
    () => adopt('/title'),
    /reflects a host-minted value; omit the bind when it is the bare/,
  )
  assert.equal(adopt('/id'), 'd4k2m9')
  assert.deepEqual(bindings.adopted, [{ value: 'd4k2m9', exchangeId: 'create', pointer: '/id' }])
})
