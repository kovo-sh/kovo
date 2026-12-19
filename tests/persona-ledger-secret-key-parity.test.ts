/**
 * Persona ledger <-> Plane-1 vault secret-key parity: the ledger's id extractor and the `CapturedWireVault` body scrub
 * read ONE secret-field key contract (`CAPTURED_WIRE_SECRET_FIELD_KEY_RE`, `core/ports/run-graph.ts`). A key the vault
 * redacts is never harvested as an entity id, and an FK-shaped key the vault keeps verbatim is harvested.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { CAPTURED_WIRE_SECRET_FIELD_KEY_RE } from '../src/server/core/ports/run-graph.ts'
import { scrubWireJsonValue } from '../src/server/engine/captured-wire-vault.ts'
import { extractDeepEntityIds } from '../src/server/engine/persona-object-ledger.ts'

const ID = '7c9e6679-7425-40de-944b-e07fc1f90ae7'

/** FK-shaped (`<stem>Id` / `<stem>_id`) probe keys spanning every secret fragment plus benign entity stems. */
const PROBE_KEYS: readonly string[] = [
  'passwordId',
  'passwdId',
  'secretId',
  'tokenRefId',
  'apikeyId',
  'api_key_id',
  'cookieId',
  'authorizationId',
  'bearerId',
  'jwtId',
  'private_key_id',
  'signing_key_id',
  'hmacId',
  'saltId',
  'csrfTokenId',
  'xsrfTokenId',
  'credentialId',
  'signatureId',
  'projectId',
  'organization_id',
  'invoiceId',
  'teamId',
  'documentId',
  'workspace_id',
]

const ledgerHarvests = (key: string): boolean =>
  extractDeepEntityIds({ data: { [key]: ID } }, { path: '/api/things' }).some(
    e => e.resourceId === ID,
  )

const vaultRedacts = (key: string): boolean => {
  const scrubbed = scrubWireJsonValue({ [key]: ID }).value as Record<string, unknown>
  return scrubbed[key] !== ID
}

test('ledger id harvest and vault JSON scrub agree with the canonical secret-field key contract', () => {
  const secretKeys = PROBE_KEYS.filter(k => CAPTURED_WIRE_SECRET_FIELD_KEY_RE.test(k))
  assert.ok(secretKeys.length >= 18, 'every secret fragment has a probe key')
  for (const key of PROBE_KEYS) {
    const secret = CAPTURED_WIRE_SECRET_FIELD_KEY_RE.test(key)
    assert.equal(vaultRedacts(key), secret, `vault redaction parity for ${key}`)
    assert.equal(ledgerHarvests(key), !secret, `ledger harvest parity for ${key}`)
  }
})

test('secret-keyed subtrees are skipped wholesale at any nesting depth', () => {
  const payload = {
    result: {
      data: { json: { credentials: { projectId: ID }, items: [{ authorizationId: ID }] } },
    },
  }
  assert.deepEqual(extractDeepEntityIds(payload, { path: '/api/trpc/project.get' }), [])
})
