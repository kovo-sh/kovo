/**
 * Guard: the per-run persona redaction keyring record (`run_persona_keyring`) is append-only. No run write (scope
 * edit, raw `updateRun`) can remove an id from it, direct row mutations are refused while the run exists, and run /
 * project deletion still clears it. An id that can no longer be resolved fails the keyring closed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { newRun } from '../src/domain.ts'
import {
  createProjectPersona,
  deleteProjectPersona,
  loadRunPersonaKeyring,
} from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://keyring-guard.example.test'

function setup(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-keyring-guard-'))
  let storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Keyring guard',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const persona = (handle: string) =>
    createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle,
      roleLabel: handle,
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      secret: `keyring-guard-fixture-${handle}-${randomUUID()}`,
      canaryMarkers: [],
    }).id
  const personaA = persona('member_a')
  const personaB = persona('member_b')
  const { id: runId } = storage.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId,
      goal: 'Keyring guard',
      sourceMode: 'public',
      capabilityTier: 2,
      approvedPersonaIds: [personaA],
    }),
  )
  const reopen = () => {
    storage.close()
    storage = new Store(dir)
    return storage
  }
  return { storage: () => storage, reopen, projectId, personaA, personaB, runId }
}

test('run writes only ever append to the keyring record', t => {
  const { storage, personaA, personaB, runId } = setup(t)
  assert.deepEqual(storage().boundaryRows.runKeyringPersonaIds(runId), [personaA])
  storage().updateRun(runId, { approvedPersonaIds: [personaB] })
  storage().updateRun(runId, { approvedPersonaIds: [], capabilityTier: 1 })
  assert.deepEqual(storage().boundaryRows.runKeyringPersonaIds(runId), [personaA, personaB])
  assert.deepEqual(storage().run(runId).approvedPersonaIds, [])
  const keyring = loadRunPersonaKeyring(storage(), storage().run(runId))
  assert.equal(keyring.kind, 'loaded')
  assert.equal(keyring.kind === 'loaded' && keyring.secrets.length >= 2, true)
})

test('direct keyring row update/delete is refused while the run exists', t => {
  const { storage, runId } = setup(t)
  const client = storage().client
  assert.throws(
    () => client.prepare('DELETE FROM run_persona_keyring WHERE run_id = ?').run(runId),
    /RUN_PERSONA_KEYRING_APPEND_ONLY/,
  )
  assert.throws(
    () =>
      client.prepare(`UPDATE run_persona_keyring SET persona_id = 'x' WHERE run_id = ?`).run(runId),
    /RUN_PERSONA_KEYRING_APPEND_ONLY/,
  )
})

test('an unresolvable ever-approved persona fails the keyring closed', t => {
  const { storage, personaA, runId } = setup(t)
  storage().updateRun(runId, { approvedPersonaIds: [] })
  storage().boundaryRows.deletePersona(personaA)
  assert.equal(loadRunPersonaKeyring(storage(), storage().run(runId)).kind, 'load_error')
})

test('clean twin: run deletion clears the record and frees the persona; project deletion cascades', t => {
  const { storage, projectId, personaA, runId } = setup(t)
  storage().updateRun(runId, { approvedPersonaIds: [] })
  assert.deepEqual(storage().deleteRun(runId), { deleted: true, projectId, runId, leftOnDisk: [] })
  assert.deepEqual(storage().boundaryRows.runKeyringPersonaIds(runId), [])
  deleteProjectPersona(storage(), { requestId: randomUUID(), projectId, personaId: personaA })

  const second = setup(t)
  assert.equal(second.storage().deleteProject(second.projectId).deleted, true)
  const left = second
    .storage()
    .client.prepare('SELECT count(*) AS n FROM run_persona_keyring')
    .get() as { n: number }
  assert.equal(left.n, 0)
})

test('store open backfills the record from approved personas of pre-existing runs', t => {
  const { storage, reopen, personaA, runId } = setup(t)
  storage().client.exec('DROP TABLE run_persona_keyring')
  assert.deepEqual(reopen().boundaryRows.runKeyringPersonaIds(runId), [personaA])
})
