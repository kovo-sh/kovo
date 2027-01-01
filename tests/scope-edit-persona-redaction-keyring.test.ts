/**
 * A mid-run scope edit must not silently shrink the run's persona redaction keyring.
 *
 * Read-time redaction (worker sessions, run files, exports) rebuilds the keyring from
 * `run.approvedPersonaIds`, and persona delete/rotate guards find referencing runs the same way.
 * Once a run has used a persona, a scope edit that drops it (deselect, or lowering the tier below 2)
 * must either be refused or keep that persona's needles, so earlier transcripts stay redacted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { newRun, runCommand } from '../src/domain.ts'
import { loadExportRedactionPolicy } from '../src/server/app/export/export-redaction-policy.ts'
import {
  createProjectPersona,
  deleteProjectPersona,
  loadRunPersonaKeyring,
} from '../src/server/boundary/custody/vault.ts'
import { redact } from '../src/server/redact.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'

const ORIGIN = 'https://scope-keyring.example.test'
const PERSONA_SECRET = 'scope-keyring-bearer-4c19e7a2b05d83f6'
// Free text: no JSON key or header shape, so only the persona keyring can mask the value.
const TRANSCRIPT = `worker echoed ${PERSONA_SECRET} in a page body`

function setupInvestigatingRun(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-scope-keyring-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Scope keyring',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const { id: personaId } = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'owner_a',
    roleLabel: 'Owner A',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    secret: PERSONA_SECRET,
    canaryMarkers: [],
  })
  const { id: runId } = storage.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId,
      goal: 'Scope keyring retention',
      sourceMode: 'public',
      capabilityTier: 2,
      approvedPersonaIds: [personaId],
    }),
  )
  storage.command(
    runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }),
  )
  const discovered = storage.run(runId)
  storage.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      capabilityTier: 2,
      approvedPersonaIds: [personaId],
    }),
  )
  placeRun(storage, runId, { phase: 'investigation', status: 'running' })
  return { storage, projectId, personaId, runId }
}

function exportRedacts(storage: Store, runId: string, text: string): string {
  const policy = loadExportRedactionPolicy(storage, storage.run(runId), {
    zdr: false,
    extraSecrets: [],
    context: 'test export',
  })
  return redact(text, policy.secrets)
}

/** Apply a scope edit; a refusal is an acceptable (fail-closed) outcome. */
function tryScopeEdit(
  storage: Store,
  runId: string,
  edit: { capabilityTier: 1 | 2; approvedPersonaIds: string[] },
) {
  const run = storage.run(runId)
  try {
    storage.command(
      runCommand.parse({
        requestId: randomUUID(),
        runId,
        action: 'scope',
        assetIds: run.approved,
        expectedScopeRevision: run.scopeRevision,
        consent: true,
        ...edit,
      }),
    )
    return 'applied'
  } catch (error) {
    return `refused: ${(error as Error).message}`
  }
}

for (const [label, edit] of [
  ['deselecting the persona', { capabilityTier: 2, approvedPersonaIds: [] }],
  ['lowering the tier below 2', { capabilityTier: 1, approvedPersonaIds: [] }],
] as const) {
  test(`mid-run scope edit ${label} keeps the persona secret redacted and the persona delete-guarded`, t => {
    const { storage, projectId, personaId, runId } = setupInvestigatingRun(t)
    assert.ok(
      !exportRedacts(storage, runId, TRANSCRIPT).includes(PERSONA_SECRET),
      'baseline redacts',
    )

    const outcome = tryScopeEdit(storage, runId, {
      ...edit,
      approvedPersonaIds: [...edit.approvedPersonaIds],
    })

    const keyring = loadRunPersonaKeyring(storage, storage.run(runId))
    assert.ok(
      keyring.kind === 'load_error' ||
        keyring.secrets.some(secret => secret.value === PERSONA_SECRET),
      `run keyring silently dropped the persona secret after scope edit (${outcome}): kind=${keyring.kind}`,
    )
    assert.ok(
      !exportRedacts(storage, runId, TRANSCRIPT).includes(PERSONA_SECRET),
      `persona secret rendered unredacted after scope edit (${outcome})`,
    )
    assert.throws(
      () => deleteProjectPersona(storage, { requestId: randomUUID(), projectId, personaId }),
      (error: Error) => error.message.includes('PERSONA_REFERENCED_BY_RUNS'),
      `persona deletable after scope edit (${outcome}) though the run's transcripts hold its secret`,
    )
  })
}

test('clean twin: a scope edit that keeps the persona leaves redaction intact', t => {
  const { storage, personaId, runId } = setupInvestigatingRun(t)
  assert.equal(
    tryScopeEdit(storage, runId, { capabilityTier: 2, approvedPersonaIds: [personaId] }),
    'applied',
  )
  assert.ok(!exportRedacts(storage, runId, TRANSCRIPT).includes(PERSONA_SECRET))
})
