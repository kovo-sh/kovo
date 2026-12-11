/**
 * Run redaction keyrings never silently shrink when a persona disappears.
 *
 * Read-time redaction (worker sessions, run files, exports) rebuilds a run's persona keyring from
 * `run.approvedPersonaIds`. Deleting a persona a run still approves would drop its secret needles
 * from every later read, so `deleteProjectPersona` refuses while any run references the persona,
 * and the shared run keyring loader fails closed (`load_error`) when an approved persona is missing.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { loadExportRedactionPolicy } from '../src/server/app/export/export-redaction-policy.ts'
import {
  createProjectPersona,
  deleteProjectPersona,
  listProjectPersonas,
  loadRunPersonaKeyring,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { RedactionUnavailableError } from '../src/server/core/result/stage-result.ts'
import { redact } from '../src/server/redact.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://keyring-retention.example.test'
const PERSONA_SECRET = 'keyring-retention-bearer-7f3a9c21e4b8d605'

function setup(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-delete-keyring-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Keyring retention',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'owner_a',
    roleLabel: 'Owner A',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    secret: PERSONA_SECRET,
    canaryMarkers: [],
  })
  const createRun = (approvedPersonaIds: string[]) =>
    storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Keyring retention run',
      sourceMode: 'public',
      capabilityTier: 2,
      approvedPersonaIds,
      budgetUsd: 1,
      budgetRequests: 0,
      maxRpsPerOrigin: 5,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    }).id
  return { storage, projectId, personaId: persona.id, createRun }
}

function exportRedacts(storage: Store, runId: string, text: string): string {
  const run = storage.run(runId)
  const policy = loadExportRedactionPolicy(storage, run, {
    zdr: false,
    extraSecrets: [],
    context: 'test export',
  })
  return redact(text, policy.secrets)
}

test('deleting a persona a run still approves is refused and the run keeps redacting its secret', t => {
  const { storage, projectId, personaId, createRun } = setup(t)
  const runId = createRun([personaId])
  const transcript = `login ok {"access_token":"${PERSONA_SECRET}"}`
  assert.ok(!exportRedacts(storage, runId, transcript).includes(PERSONA_SECRET))

  assert.throws(
    () => deleteProjectPersona(storage, { requestId: randomUUID(), projectId, personaId }),
    (error: Error) =>
      error.message.includes('PERSONA_REFERENCED_BY_RUNS') && error.message.includes(runId),
  )
  assert.equal(listProjectPersonas(storage, projectId).length, 1)
  assert.ok(!exportRedacts(storage, runId, transcript).includes(PERSONA_SECRET))

  // Clean twin: once the referencing run is deleted the persona deletes normally (files removed).
  const secretPath = resolveRunPersonas(storage, projectId, [personaId]).get('owner_a')?.secretPath
  assert.ok(secretPath && existsSync(secretPath))
  storage.deleteRun(runId)
  deleteProjectPersona(storage, { requestId: randomUUID(), projectId, personaId })
  assert.deepEqual(listProjectPersonas(storage, projectId), [])
  assert.equal(existsSync(secretPath), false)
})

test('a persona no run approves deletes normally', t => {
  const { storage, projectId, personaId, createRun } = setup(t)
  createRun([])
  deleteProjectPersona(storage, { requestId: randomUUID(), projectId, personaId })
  assert.deepEqual(listProjectPersonas(storage, projectId), [])
})

test('run keyring fails closed when an approved persona row is missing (legacy deletion)', t => {
  const { storage, personaId, createRun } = setup(t)
  const runId = createRun([personaId])
  // Simulate a persona removed before the reference guard existed.
  storage.boundaryRows.deletePersona(personaId)

  const load = loadRunPersonaKeyring(storage, storage.run(runId))
  assert.equal(load.kind, 'load_error')
  assert.throws(() => exportRedacts(storage, runId, PERSONA_SECRET), RedactionUnavailableError)
})

test('run keyring with no approved personas is legitimately empty; approved persona loads', t => {
  const { storage, personaId, createRun } = setup(t)
  const emptyRun = createRun([])
  assert.equal(loadRunPersonaKeyring(storage, storage.run(emptyRun)).kind, 'empty')
  assert.equal(exportRedacts(storage, emptyRun, 'plain text'), 'plain text')

  const approvedRun = createRun([personaId])
  const load = loadRunPersonaKeyring(storage, storage.run(approvedRun))
  assert.equal(load.kind, 'loaded')
})
