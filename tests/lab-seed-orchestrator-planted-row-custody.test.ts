/**
 * DB-plant row-handle custody on the `kovo seed` lab path: `publishDbPlantedCanaries` persists the host-attested
 * `{ table, pk }` of every planted marker into the generation's custody `personas.json`, `loadCliSeedGeneration` reads
 * it back as the owner's `plantedRows`, and `admitCliSeedPersonas` vaults it, so `resolveRunPersonas` carries the same
 * planted-row handles the `kovo-db-plant --auto` persona-bundle path does (one custody capability, both paths).
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { admitCliSeedPersonas, loadCliSeedGeneration } from '../scripts/lib/cli-lab-seed.ts'
import {
  readPersonaPlantedRowsFile,
  writePersonaPlantedRowsFile,
} from '../src/server/boundary/custody/persona-planted-rows.ts'
import { resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { publishDbPlantedCanaries } from '../src/server/runtime/lab/lab-seed-orchestrator.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app.example.test'
const RECIPE_SHA = createHash('sha256').update('{"recipe":"fixture"}\n').digest('hex')
const PERSONAS = [
  { handle: 'alice', tenantRef: 'acme', principalId: 'u1' },
  { handle: 'bob', tenantRef: 'globex', principalId: 'u2' },
] as const
const ALICE_ROW = { plaintext: 'kovo-dbplant-alice-1', table: 'notes', pk: '41' }
const BOB_ROW = { plaintext: 'kovo-dbplant-bob-1', table: 'notes', pk: '42' }

const dir = mkdtempSync(join(tmpdir(), 'kovo-seed-planted-rows-'))
after(() => rmSync(dir, { recursive: true, force: true }))

function writeGeneration(bootGenerationId: string): string {
  const gen = join(dir, `gen-${randomUUID()}`)
  mkdirSync(gen, { mode: 0o700 })
  const manifest = {
    version: 1,
    bootGenerationId,
    recipeSha256: RECIPE_SHA,
    pin: { baseTreeSha256: 'a'.repeat(64) },
    personas: PERSONAS.map(p => ({
      handle: p.handle,
      roleLabel: 'member',
      authKind: 'cookie',
      tenantRef: p.tenantRef,
      privilege: 'member',
      principalId: p.principalId,
    })),
    objects: [],
    counters: {},
  }
  const custody = {
    version: 1,
    bootGenerationId,
    recipeSha256: RECIPE_SHA,
    personas: PERSONAS.map((p, i) => ({
      handle: p.handle,
      tenantRef: p.tenantRef,
      origin: ORIGIN,
      cookies: [{ name: 'sid', value: `s${i}` }],
      headers: {},
    })),
    canaries: [
      { tenant: 'acme', slug: 'n1', ownerHandle: 'alice', canary: 'kovo-canary-alice-n1' },
    ],
  }
  writeFileSync(join(gen, 'seed-manifest.json'), JSON.stringify(manifest), { mode: 0o600 })
  writeFileSync(join(gen, 'personas.json'), JSON.stringify(custody), { mode: 0o600 })
  chmodSync(join(gen, 'personas.json'), 0o600)
  return gen
}

const plantedOutcome = {
  kind: 'planted' as const,
  databases: [],
  plantedRowsByPersona: new Map([
    ['alice', [ALICE_ROW]],
    ['bob', [BOB_ROW]],
  ]),
  telemetry: {
    rowsPlanted: 2,
    rowsRefused: 0,
    wave2RowsPlanted: 0,
    rowsWithCustody: 2,
    sequencesBumped: 0,
    engines: [],
  },
}

/** C106 M2: a lab-startup plant's lossless row custody (pk + marker columns, owner FK edge). */
const CAROL_ROW = {
  plaintext: 'kovo-dbplant-alice-2',
  table: 'notes',
  pkCol: 'id',
  markerCol: 'body',
  pk: '43',
  fkParents: [{ fkCol: 'account_id', parentTable: 'accounts', parentPkCol: 'id', parentPk: '7' }],
}

test('publishDbPlantedCanaries keeps the full PlantedRowCustody of every marker (no field dropped)', async () => {
  const boot = randomUUID()
  const gen = writeGeneration(boot)
  const outcome = { ...plantedOutcome, plantedRowsByPersona: new Map([['alice', [CAROL_ROW]]]) }
  assert.equal(await publishDbPlantedCanaries(gen, boot, outcome), 1)
  const custody = JSON.parse(readFileSync(join(gen, 'personas.json'), 'utf8')) as {
    canaries: Record<string, unknown>[]
  }
  const { plaintext, ...row } = CAROL_ROW
  assert.deepEqual(custody.canaries.at(-1), {
    provenance: 'db_plant',
    ownerHandle: 'alice',
    tenant: 'acme',
    canary: plaintext,
    ...row,
  })
})

test('the planted-row sidecar round-trips custody rows (v2) and fails closed on a v1 file carrying custody', () => {
  const cred = join(dir, `cred-${randomUUID()}`)
  writePersonaPlantedRowsFile(cred, [CAROL_ROW, ALICE_ROW])
  assert.equal((JSON.parse(readFileSync(`${cred}.planted-rows`, 'utf8')) as { v: number }).v, 2)
  assert.deepEqual(readPersonaPlantedRowsFile(cred, [CAROL_ROW.plaintext, ALICE_ROW.plaintext]), [
    CAROL_ROW,
    ALICE_ROW,
  ])
  const legacy = join(dir, `cred-${randomUUID()}`)
  writeFileSync(`${legacy}.planted-rows`, JSON.stringify({ v: 1, rows: [ALICE_ROW] }), {
    mode: 0o600,
  })
  assert.deepEqual(readPersonaPlantedRowsFile(legacy, [ALICE_ROW.plaintext]), [ALICE_ROW])
  const forged = join(dir, `cred-${randomUUID()}`)
  writeFileSync(`${forged}.planted-rows`, JSON.stringify({ v: 1, rows: [CAROL_ROW] }), {
    mode: 0o600,
  })
  assert.throws(() => readPersonaPlantedRowsFile(forged, [CAROL_ROW.plaintext]), /malformed/)
  const partial = join(dir, `cred-${randomUUID()}`)
  const { fkParents: _dropped, ...noEdges } = CAROL_ROW
  writeFileSync(`${partial}.planted-rows`, JSON.stringify({ v: 2, rows: [noEdges] }), {
    mode: 0o600,
  })
  assert.throws(() => readPersonaPlantedRowsFile(partial, [CAROL_ROW.plaintext]), /malformed/)
})

test('seed-path DB-plant row handles survive publish -> load -> vault (parity with the bundle path)', async () => {
  const boot = randomUUID()
  const gen = writeGeneration(boot)
  assert.equal(await publishDbPlantedCanaries(gen, boot, plantedOutcome), 2)

  const generation = await loadCliSeedGeneration({
    dir: gen,
    observeBoot: () => Promise.resolve(boot),
    origins: [ORIGIN],
    localLab: false,
  })
  const alice = generation.personas.find(p => p.config.handle === 'alice')!.config
  const bob = generation.personas.find(p => p.config.handle === 'bob')!.config
  assert.deepEqual(alice.canaryMarkers, ['kovo-canary-alice-n1', ALICE_ROW.plaintext])
  assert.deepEqual(alice.plantedRows, [ALICE_ROW])
  assert.deepEqual(bob.plantedRows, [BOB_ROW])

  const storage = new Store(join(dir, 'data'), { autoRecover: false })
  after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'seed planted rows',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const seeded = admitCliSeedPersonas(storage, projectId, generation)
  const resolved = resolveRunPersonas(
    storage,
    projectId,
    seeded.map(p => p.personaId ?? ''),
  )
  const byHandle = new Map([...resolved.values()].map(p => [p.handle, p]))
  assert.deepEqual(byHandle.get('alice')?.plantedRows, [ALICE_ROW])
  assert.deepEqual(byHandle.get('bob')?.plantedRows, [BOB_ROW])
})

test('a lossless PlantedRowCustody row survives publish -> load -> vault whole (no column / FK edge dropped)', async () => {
  const boot = randomUUID()
  const gen = writeGeneration(boot)
  const outcome = {
    ...plantedOutcome,
    plantedRowsByPersona: new Map([['alice', [CAROL_ROW, ALICE_ROW]]]),
  }
  assert.equal(await publishDbPlantedCanaries(gen, boot, outcome), 2)
  const generation = await loadCliSeedGeneration({
    dir: gen,
    observeBoot: () => Promise.resolve(boot),
    origins: [ORIGIN],
    localLab: false,
  })
  const alice = generation.personas.find(p => p.config.handle === 'alice')!.config
  assert.deepEqual(alice.plantedRows, [CAROL_ROW, ALICE_ROW])

  const storage = new Store(join(dir, 'data-custody'), { autoRecover: false })
  after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'seed planted custody rows',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const seeded = admitCliSeedPersonas(storage, projectId, generation)
  const resolved = resolveRunPersonas(
    storage,
    projectId,
    seeded.map(p => p.personaId ?? ''),
  )
  const byHandle = new Map([...resolved.values()].map(p => [p.handle, p]))
  assert.deepEqual(byHandle.get('alice')?.plantedRows, [CAROL_ROW, ALICE_ROW])
})

test('a DB-planted canary whose row handle is partial or carries a stray field fails closed at load', async () => {
  const { plaintext: _p, fkParents: _f, ...noEdges } = CAROL_ROW
  const { plaintext: _q, ...whole } = CAROL_ROW
  for (const row of [noEdges, { ...whole, owner: 'bob' }]) {
    const boot = randomUUID()
    const gen = writeGeneration(boot)
    const path = join(gen, 'personas.json')
    const custody = JSON.parse(readFileSync(path, 'utf8')) as { canaries: unknown[] }
    custody.canaries.push({ provenance: 'db_plant', ownerHandle: 'alice', canary: 'm', ...row })
    writeFileSync(path, JSON.stringify(custody), { mode: 0o600 })
    await assert.rejects(
      loadCliSeedGeneration({
        dir: gen,
        observeBoot: () => Promise.resolve(boot),
        origins: [ORIGIN],
        localLab: false,
      }),
    )
  }
})

test('a DB-planted custody canary without its row handle fails closed at load', async () => {
  const boot = randomUUID()
  const gen = writeGeneration(boot)
  const path = join(gen, 'personas.json')
  const custody = JSON.parse(readFileSync(path, 'utf8')) as { canaries: unknown[] }
  custody.canaries.push({
    provenance: 'db_plant',
    ownerHandle: 'bob',
    tenant: 'globex',
    canary: 'm',
  })
  writeFileSync(path, JSON.stringify(custody), { mode: 0o600 })
  await assert.rejects(
    loadCliSeedGeneration({
      dir: gen,
      observeBoot: () => Promise.resolve(boot),
      origins: [ORIGIN],
      localLab: false,
    }),
  )
})
