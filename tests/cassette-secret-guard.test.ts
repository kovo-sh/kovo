/**
 * Cassette fail-closed secret guard on truncated input (`< 1s`): `redact()` masks only closed PEM private-key blocks,
 * so a capped tool/wire body that cuts a key off before its END marker must still be refused by the recorder instead
 * of being written to disk verbatim.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { createCassetteRecorder, hasSecretLeak } from '../src/server/engine/cassette.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-cassette-secret-guard-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const KEY_BODY = 'MIIEowIBAAKCAQEAsyntheticfixturekeymaterialonly0123456789'
const TRUNCATED_PEM = `-----BEGIN RSA PRIVATE KEY-----\n${KEY_BODY}\n`

test('hasSecretLeak flags an unclosed private-key block (BEGIN marker, key body, no END marker)', () => {
  assert.equal(hasSecretLeak(TRUNCATED_PEM), true)
  assert.equal(hasSecretLeak(`-----BEGIN PRIVATE KEY-----\n${KEY_BODY}`), true)
  assert.equal(
    hasSecretLeak(`-----BEGIN EC PRIVATE KEY-----\n${KEY_BODY}\n-----END EC PRIVATE KEY-----`),
    true,
  )
  assert.equal(
    hasSecretLeak(`-----BEGIN CERTIFICATE-----\n${KEY_BODY}`),
    false,
    'public certificate is not a secret',
  )
})

test('cassette recorder refuses to persist a truncated private-key block', () => {
  const file = join(dir, 'truncated-pem.jsonl')
  const recorder = createCassetteRecorder(file, { manifest: { app: 'fixture' } })
  const turn = {
    assetKey: 'a',
    turnIndex: 0,
    text: `tool output capped: ${TRUNCATED_PEM}`,
    toolCalls: [],
    stopReason: 'stop',
  }
  assert.throws(
    () => recorder.recordWireTurn({ messages: [] }, turn),
    /refused to persist unredacted secret material/,
  )
  const onDisk = readFileSync(file, 'utf8')
  assert.equal(onDisk.includes(KEY_BODY), false, 'key material must never reach the cassette file')
  assert.equal(onDisk.trim().split('\n').length, 1, 'only the manifest line is written')
})
