/**
 * Persistence custody of `finding_prove_artifacts.artifact_json`: a synthetic persona password (and auth header /
 * bearer value) a confirming proof carried in its script source, `kovo.args`, role premise or a nested JSON string
 * never reaches SQLite in plaintext, the stored blob stays a valid, display-only artifact (seal over the original
 * script, never replayed), and a row written by a caller that bypassed the serializer is still scrubbed at the
 * storage boundary.
 */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import {
  loadFindingProveArtifact,
  recordFindingProveArtifact,
} from '../src/server/storage/repos/finding-prove-artifacts.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
  validatePersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'

const PASSWORD = 'Syn-Persona-Pw-7f3a91c2'
const BEARER = 'syntok_4b8e2d6f0a1c3e5g'
const RUN_ID = 'run-custody'
const ORIGIN = 'http://127.0.0.1:4010'

function memoryDb(t: test.TestContext): DatabaseSync {
  const db = new DatabaseSync(':memory:')
  db.exec('CREATE TABLE runs (id TEXT PRIMARY KEY)')
  db.prepare('INSERT INTO runs (id) VALUES (?)').run(RUN_ID)
  t.after(() => db.close())
  return db
}

function storedJson(db: DatabaseSync, findingId: string): string {
  const row = db
    .prepare(
      'SELECT artifact_json AS j FROM finding_prove_artifacts WHERE run_id = ? AND finding_id = ?',
    )
    .get(RUN_ID, findingId) as { j: string } | undefined
  assert.ok(row, 'row persisted')
  return row.j
}

test('serialized prove artifact scrubs persona password from script, args, premise and nested JSON', t => {
  const db = memoryDb(t)
  const script = [
    "await kovo.http('anonymous', { method: 'POST', url: '/api/auth/login',",
    `  body: JSON.stringify({ auth: 'alice', password: '${PASSWORD}' }) });`,
    `await kovo.http('alice', { method: 'GET', url: '/api/projects', headers: { Authorization: 'Bearer ${BEARER}' } });`,
  ].join('\n')
  const artifact = buildPersistedProveArtifact({
    proof: {
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script,
      hypothesis: 'custody canary',
      args: {
        login: { username: 'alice', password: PASSWORD },
        replayBody: JSON.stringify({ user: { name: 'alice', password: PASSWORD } }),
        note: `password=${PASSWORD}`,
        headers: { authorization: `Bearer ${BEARER}` },
      },
    },
    targetOrigin: ORIGIN,
    personas: [
      { id: 'alice', tenant: 'org-a', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    createdAt: 1_000,
  })
  recordFindingProveArtifact(db, RUN_ID, 'finding-1', proveArtifactStorageRow(artifact))

  const json = storedJson(db, 'finding-1')
  assert.equal(json.includes(PASSWORD), false, 'persona password never persists')
  assert.equal(json.includes(BEARER), false, 'bearer token never persists')

  // The stored blob re-validates as a display-only copy: the seal stays over the original script (never re-minted
  // over the scrubbed text), so a retest refuses it instead of replaying the placeholders.
  const loaded = loadFindingProveArtifact(db, RUN_ID, 'finding-1')
  assert.ok(loaded)
  const stored = validatePersistedProveArtifact(JSON.parse(loaded.artifactJson))
  assert.equal(stored.replay, 'redacted_display_only')
  assert.equal(stored.scriptSha256, artifact.scriptSha256)
  assert.equal(stored.oracle, 'query_differential')
  assert.equal(stored.mode, 'sqli_boolean')
  assert.equal(stored.targetOrigin, ORIGIN)
  assert.equal(stored.createdAt, 1_000)
  assert.deepEqual(stored.roleBindings.personas, artifact.roleBindings.personas)
  assert.ok(
    stored.scriptSource.includes("url: '/api/auth/login'"),
    'non-secret script structure kept',
  )
  assert.deepEqual((stored.args?.['login'] as Record<string, unknown>)['username'], 'alice')
  assert.ok(stored.mintSpecs.length > 0, 'mint specs kept')

  // Re-persisting the already-scrubbed row is byte-stable (the storage scrub is a no-op on clean JSON).
  recordFindingProveArtifact(db, RUN_ID, 'finding-1', loaded)
  assert.equal(storedJson(db, 'finding-1'), json)
})

test('storage boundary scrubs a prove artifact row written without the serializer', t => {
  const db = memoryDb(t)
  const raw = JSON.stringify({
    password: PASSWORD,
    nested: { deeper: [{ credentials: { pw: PASSWORD } }] },
    body: JSON.stringify({ password: PASSWORD }),
    header: `Authorization: Bearer ${BEARER}`,
    keep: 'alpha-record',
  })
  recordFindingProveArtifact(db, RUN_ID, 'finding-raw', {
    version: 1,
    artifactJson: raw,
    createdAt: 5,
  })
  const json = storedJson(db, 'finding-raw')
  assert.equal(json.includes(PASSWORD), false)
  assert.equal(json.includes(BEARER), false)
  assert.equal((JSON.parse(json) as Record<string, unknown>)['keep'], 'alpha-record')
  assert.throws(
    () =>
      recordFindingProveArtifact(db, RUN_ID, 'finding-bad', {
        version: 1,
        artifactJson: 'not json',
        createdAt: 6,
      }),
    SyntaxError,
    'non-JSON artifact blobs fail closed instead of persisting unscrubbed',
  )
})
