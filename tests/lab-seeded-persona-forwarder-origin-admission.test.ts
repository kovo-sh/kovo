/**
 * Rung-1 hermetic guard: a lab seed-command persona is bound to the host-minted loopback forwarder origin of that lab
 * boot (`http://127.0.0.1:<OS-chosen ephemeral port>`), which no project scope anchor can pre-declare. Operator persona
 * creation stays admitted against the project scope, but lab seeding must not throw "outside the project scope" (that
 * tore down every local-lab boot with a `seedCommand`). The host-attested entry still fails closed on a non-loopback
 * origin, so it cannot be used to smuggle an out-of-scope public origin past scope admission.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import {
  createLabForwarderPersona,
  createProjectPersona,
  listProjectPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { Store } from '../src/server/store.ts'

const SEED_ORIGIN = 'https://lab-scope.example'
const FORWARDER_ORIGIN = 'http://127.0.0.1:54873'

class SeedProbeLabRunner extends LabRunner {
  seed(params: Parameters<LabRunner['runSeedCommand']>[0]) {
    return this.runSeedCommand(params)
  }
}

function labProject(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-seed-origin-'))
  const store = new Store(dir, { ftsMode: 'preview' })
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Lab Seed Origin Project',
    seeds: [SEED_ORIGIN],
    environment: 'public',
  })
  return { dir, store, project }
}

const seededStdout = JSON.stringify({
  personas: [
    {
      handle: 'alice',
      roleLabel: 'member',
      authKind: 'bearer',
      secret: 'lab_seed_bearer_token_1234567890',
    },
  ],
})

test('lab seedCommand persona binds the ephemeral loopback forwarder origin outside the project scope', async t => {
  const { dir, store, project } = labProject(t)
  const runner = new SeedProbeLabRunner({
    docker: async () => seededStdout,
    stateDir: join(dir, 'state'),
    env: {},
  })
  const seeded = await runner.seed({
    seedCommand: 'seed-users',
    containerName: 'kovo-lab-seed-probe',
    origin: FORWARDER_ORIGIN,
    storage: store,
    projectId: project.id,
  })
  assert.equal(seeded.length, 1)
  assert.ok(seeded[0].personaId, 'seeded persona is persisted')
  const personas = listProjectPersonas(store, project.id)
  assert.deepEqual(
    personas.map(p => [p.handle, p.originAllowlist]),
    [['alice', [FORWARDER_ORIGIN]]],
  )
})

test('operator personas stay scope-admitted; the lab forwarder entry rejects non-loopback origins', t => {
  const { store, project } = labProject(t)
  const base = {
    requestId: randomUUID(),
    projectId: project.id,
    handle: 'operator',
    roleLabel: 'member',
    authKind: 'bearer' as const,
    secret: 'operator_bearer_token_1234567890',
    canaryMarkers: [],
  }
  assert.throws(
    () => createProjectPersona(store, { ...base, originAllowlist: [FORWARDER_ORIGIN] }),
    /outside the project scope/,
  )
  assert.throws(
    () =>
      createLabForwarderPersona(
        store,
        { ...base, handle: 'public' },
        'https://unrelated-host.example',
      ),
    /not a loopback HTTP\(S\) origin/,
  )
  assert.deepEqual(listProjectPersonas(store, project.id), [])
})
