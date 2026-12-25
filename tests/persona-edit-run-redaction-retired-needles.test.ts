/**
 * Editing a persona must not shrink the redaction keyring of runs that approved it.
 *
 * Read-time redaction (worker sessions, run files, exports) rebuilds a run's persona keyring from the
 * persona's current credential files. An edit unlinks the minted `.session` file (always) and the old
 * credential file (on rotation), so a run that approved the persona must keep those retired values as
 * needles. Clean twin: a persona no run approves keeps no retired values on disk.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { loadExportRedactionPolicy } from '../src/server/app/export/export-redaction-policy.ts'
import { createPersona, updatePersona } from '../src/domain.ts'
import {
  createProjectPersona,
  deleteProjectPersona,
  resolveRunPersonas,
  updateProjectPersona,
  commitPersonaSessionSnapshot,
} from '../src/server/boundary/custody/vault.ts'
import { redact } from '../src/server/redact.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://edit-keyring.example.test'
const OLD_PASSWORD = 'fixture-old-password-4c1e9a7b2d'
const NEW_PASSWORD = 'fixture-new-password-8f0b3e6a15'
const SESSION_VALUE = 'fixture-minted-session-value-6a2f9c0e1b7d'
const SCRUB_TOKEN = 'fixture-refresh-scrub-token-3e8d1a5c9f02'
const OLD_BEARER = 'fixture-old-bearer-value-91c4e7a0d35b'
const NEW_BEARER = 'fixture-new-bearer-value-2b7f0e9c46a1'

function setup(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-edit-keyring-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Edit keyring retention',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const createRun = (approvedPersonaIds: string[]) =>
    storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Edit keyring retention run',
      sourceMode: 'public',
      capabilityTier: 2,
      approvedPersonaIds,
      budgetUsd: 1,
      budgetRequests: 0,
      maxRpsPerOrigin: 5,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    }).id
  return { storage, projectId, createRun }
}

function createLoginPersona(storage: Store, projectId: string): string {
  const created = createProjectPersona(
    storage,
    createPersona.parse({
      requestId: randomUUID(),
      projectId,
      handle: 'login_member',
      roleLabel: 'Member',
      originAllowlist: [ORIGIN],
      authKind: 'login',
      loginConfig: { adapter: 'json', email: 'member@example.test', loginUrl: `${ORIGIN}/login` },
      secret: OLD_PASSWORD,
    }),
  )
  // A session minted during a run: its value and scrub tokens live only in the `.session` file.
  const sessionPath = resolveRunPersonas(storage, projectId, [created.id]).get(
    'login_member',
  )?.sessionPath
  assert.ok(sessionPath)
  commitPersonaSessionSnapshot(sessionPath, {
    headerType: 'bearer',
    value: SESSION_VALUE,
    adapterUsed: 'json',
    scrubTokens: [SCRUB_TOKEN],
  })
  return created.id
}

function editLogin(
  storage: Store,
  projectId: string,
  personaId: string,
  extra: { secret?: string } = {},
) {
  updateProjectPersona(
    storage,
    updatePersona.parse({
      requestId: randomUUID(),
      projectId,
      personaId,
      roleLabel: 'Member (renamed)',
      tenantRef: '',
      privilege: null,
      originAllowlist: [ORIGIN],
      authKind: 'login',
      loginConfig: { adapter: 'json', email: 'member@example.test' },
      ...extra,
    }),
  )
}

function exportRedacts(storage: Store, runId: string, text: string): string {
  const policy = loadExportRedactionPolicy(storage, storage.run(runId), {
    zdr: false,
    extraSecrets: [],
    context: 'test export',
  })
  return redact(text, policy.secrets)
}

const transcript = `token ${SESSION_VALUE} refresh ${SCRUB_TOKEN} pw ${OLD_PASSWORD}`

test('role-label edit keeps a run-approved login persona session values redacted', t => {
  const { storage, projectId, createRun } = setup(t)
  const personaId = createLoginPersona(storage, projectId)
  const runId = createRun([personaId])
  const before = exportRedacts(storage, runId, transcript)
  for (const needle of [SESSION_VALUE, SCRUB_TOKEN, OLD_PASSWORD])
    assert.ok(!before.includes(needle))

  editLogin(storage, projectId, personaId)

  const after = exportRedacts(storage, runId, transcript)
  for (const needle of [SESSION_VALUE, SCRUB_TOKEN, OLD_PASSWORD]) {
    assert.ok(
      !after.includes(needle),
      'retired session value must stay a needle for the approving run',
    )
  }
})

test('password rotation keeps the retired password redacted and the new one too', t => {
  const { storage, projectId, createRun } = setup(t)
  const personaId = createLoginPersona(storage, projectId)
  const runId = createRun([personaId])

  editLogin(storage, projectId, personaId, { secret: NEW_PASSWORD })

  const after = exportRedacts(storage, runId, `${transcript} ${NEW_PASSWORD}`)
  for (const needle of [SESSION_VALUE, SCRUB_TOKEN, OLD_PASSWORD, NEW_PASSWORD]) {
    assert.ok(!after.includes(needle))
  }
})

test('bearer rotation retires the old value for approving runs, survives a second rotation, deletes cleanly', t => {
  const { storage, projectId, createRun } = setup(t)
  const created = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'bearer_a',
    roleLabel: 'Bearer A',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    secret: OLD_BEARER,
    canaryMarkers: [],
  })
  const runId = createRun([created.id])
  const rotate = (secret: string) =>
    updateProjectPersona(
      storage,
      updatePersona.parse({
        requestId: randomUUID(),
        projectId,
        personaId: created.id,
        roleLabel: 'Bearer A',
        originAllowlist: [ORIGIN],
        authKind: 'bearer',
        secret,
      }),
    )
  rotate(NEW_BEARER)
  rotate('fixture-third-bearer-value-5d1c8e2a7b90')
  const out = exportRedacts(storage, runId, `${OLD_BEARER} ${NEW_BEARER}`)
  assert.ok(!out.includes(OLD_BEARER) && !out.includes(NEW_BEARER))

  const path = resolveRunPersonas(storage, projectId, [created.id]).get('bearer_a')?.secretPath
  assert.ok(path && existsSync(`${path}.retired`))
  storage.deleteRun(runId)
  deleteProjectPersona(storage, { requestId: randomUUID(), projectId, personaId: created.id })
  assert.equal(existsSync(`${path}.retired`), false)
})

test('clean twin: a persona no run approves keeps no retired values on disk', t => {
  const { storage, projectId, createRun } = setup(t)
  const personaId = createLoginPersona(storage, projectId)
  createRun([])
  editLogin(storage, projectId, personaId, { secret: NEW_PASSWORD })
  const resolved = resolveRunPersonas(storage, projectId, [personaId]).get('login_member')
  assert.ok(resolved?.secretPath)
  assert.equal(existsSync(`${resolved.secretPath}.retired`), false)
  assert.deepEqual(resolved.secretHistory, [NEW_PASSWORD])
})
