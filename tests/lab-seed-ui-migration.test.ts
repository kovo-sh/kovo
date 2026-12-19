import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { eq } from 'drizzle-orm'
import {
  LAB_SEED_COMMAND_RETIRED,
  LabSeedCommandRetiredError,
  labConfigSchema,
  legacyLabSeedCommandMigration,
} from '../src/domain.ts'
import type { LabConfig } from '../src/domain.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import type { ActionContext } from '../src/server/app/action-context.ts'
import { projectsRpc } from '../src/server/app/rpc/projects.ts'
import * as tables from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'

const RECIPE = 'lab/seed-recipe.json'

function withLabStore(t: test.TestContext): { storage: Store; dir: string } {
  const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-seed-migration-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
  })
  return { storage, dir }
}

function createLabProject(storage: Store, labConfig: LabConfig): string {
  return storage.createProject({
    requestId: randomUUID(),
    name: 'Seed recipe lab',
    seeds: ['http://localhost:3000'],
    environment: 'local-lab',
    labConfig,
  }).id
}

function retiredEvents(storage: Store, projectId: string) {
  return storage.db
    .select()
    .from(tables.events)
    .where(eq(tables.events.kind, 'project.lab_seed_command_retired'))
    .all()
    .filter(row => row.detail.projectId === projectId)
}

test('seedRecipe round-trips through labConfigSchema, createProject, and updateProjectLabConfig', t => {
  const { storage } = withLabStore(t)
  const projectId = createLabProject(
    storage,
    labConfigSchema.parse({ enabled: true, seedRecipe: ` ${RECIPE} ` }),
  )
  assert.equal(storage.project(projectId).labConfig?.seedRecipe, RECIPE)
  assert.equal(legacyLabSeedCommandMigration(storage.project(projectId).labConfig), null)

  const saved = storage.updateProjectLabConfig({
    requestId: randomUUID(),
    projectId,
    labConfig: labConfigSchema.parse({ enabled: true, seedRecipe: 'seeds/v2.json' }),
  })
  assert.equal(saved.labConfig?.seedRecipe, 'seeds/v2.json')
  assert.equal(storage.project(projectId).labConfig?.seedRecipe, 'seeds/v2.json')
  // Clean twin: a recipe-only row never emits retirement guidance.
  storage.session.flushPendingWrites()
  assert.deepEqual(retiredEvents(storage, projectId), [])
})

test('labConfigSchema rejects non-recipe paths and any seedCommand with typed LAB_SEED_COMMAND_RETIRED', () => {
  for (const seedRecipe of ['/abs/seed-recipe.json', 'seed.sh', ''])
    assert.equal(labConfigSchema.safeParse({ seedRecipe }).success, false, seedRecipe)

  const legacy = labConfigSchema.safeParse({ seedRecipe: RECIPE, seedCommand: 'node seed.mjs' })
  assert.equal(legacy.success, false)
  const issue = legacy.error?.issues[0]
  assert.deepEqual(issue?.path, ['seedCommand'])
  assert.equal(issue?.code, 'custom')
  assert.equal(
    (issue as { params?: { code?: string } } | undefined)?.params?.code,
    LAB_SEED_COMMAND_RETIRED,
  )
  assert.match(issue?.message ?? '', /^LAB_SEED_COMMAND_RETIRED: /)
  assert.doesNotMatch(issue?.message ?? '', /seed\.mjs/)
})

test('persisted legacy seedCommand row yields typed migration guidance and is never executed', t => {
  const { storage, dir } = withLabStore(t)
  const sentinel = join(dir, 'seed-command-ran')
  const legacyCommand = `touch ${sentinel}`
  const projectId = createLabProject(storage, labConfigSchema.parse({ enabled: true }))
  // Simulate a pre-cutover row: the JSON column still carries the retired shell string.
  storage.db
    .update(tables.projects)
    .set({
      labConfig: {
        enabled: true,
        healthPath: '/',
        seedCommand: legacyCommand,
      } as unknown as LabConfig,
    })
    .where(eq(tables.projects.id, projectId))
    .run()

  const loaded = storage.project(projectId).labConfig
  const guidance = legacyLabSeedCommandMigration(loaded)
  assert.equal(guidance?.code, LAB_SEED_COMMAND_RETIRED)
  assert.match(guidance?.guidance ?? '', /seed-recipe\.json/)
  assert.doesNotMatch(JSON.stringify(guidance), /touch|seed-command-ran/)

  // A config write that still carries the retired key fails closed at the store boundary.
  assert.throws(
    () =>
      storage.updateProjectLabConfig({
        requestId: randomUUID(),
        projectId,
        labConfig: { ...loaded, seedCommand: legacyCommand } as unknown as LabConfig,
      }),
    (err: unknown) =>
      err instanceof LabSeedCommandRetiredError && err.code === LAB_SEED_COMMAND_RETIRED,
  )
  assert.throws(
    () =>
      createLabProject(storage, {
        enabled: false,
        healthPath: '/',
        seedCommand: 'x',
      } as unknown as LabConfig),
    LabSeedCommandRetiredError,
  )

  // Migrating save: the loaded legacy row emits typed guidance and the saved row is recipe-only.
  storage.updateProjectLabConfig({
    requestId: randomUUID(),
    projectId,
    labConfig: labConfigSchema.parse({ ...loaded, seedCommand: undefined, seedRecipe: RECIPE }),
  })
  storage.session.flushPendingWrites()
  const events = retiredEvents(storage, projectId)
  assert.equal(events.length, 1)
  assert.equal(events[0]?.detail.code, LAB_SEED_COMMAND_RETIRED)
  assert.doesNotMatch(JSON.stringify(events), /touch|seed-command-ran/)
  const migrated = storage.project(projectId).labConfig
  assert.equal(migrated?.seedRecipe, RECIPE)
  assert.equal(legacyLabSeedCommandMigration(migrated), null)
  assert.equal(Object.hasOwn(migrated ?? {}, 'seedCommand'), false)
  assert.equal(existsSync(sentinel), false)
})

test('the client projectData projection still surfaces legacy seedCommand guidance without echoing the command', t => {
  const { storage } = withLabStore(t)
  const legacyCommand = 'node legacy-seed-canary-4b2d.mjs'
  const projectId = createLabProject(
    storage,
    labConfigSchema.parse({ enabled: true, seedRecipe: RECIPE }),
  )
  const twinId = createLabProject(
    storage,
    labConfigSchema.parse({ enabled: true, seedRecipe: RECIPE }),
  )
  storage.db
    .update(tables.projects)
    .set({
      labConfig: {
        enabled: true,
        healthPath: '/',
        seedCommand: legacyCommand,
      } as unknown as LabConfig,
    })
    .where(eq(tables.projects.id, projectId))
    .run()
  const ctx = createActionContext({
    store: () => storage,
    execution: () => ({}) as unknown as ReturnType<ActionContext['execution']>,
    vcs: { authStatus: () => ({ configured: false }) } as unknown as ActionContext['vcs'],
  })

  // ProjectGuardrailsTab reads `project` from this exact RPC result.
  const client = projectsRpc.projectData(ctx, { projectId }).project
  assert.equal(legacyLabSeedCommandMigration(client.labConfig)?.code, LAB_SEED_COMMAND_RETIRED)
  assert.doesNotMatch(JSON.stringify(client), /legacy-seed-canary-4b2d/)
  const listed = projectsRpc.workspaceData(ctx).projects.find(p => p.id === projectId)
  assert.equal(legacyLabSeedCommandMigration(listed?.labConfig)?.code, LAB_SEED_COMMAND_RETIRED)
  assert.doesNotMatch(JSON.stringify(listed), /legacy-seed-canary-4b2d/)
  // Clean twin: a recipe-only row projects no guidance.
  assert.equal(
    legacyLabSeedCommandMigration(
      projectsRpc.projectData(ctx, { projectId: twinId }).project.labConfig,
    ),
    null,
  )
  // Resubmitting the projected config verbatim fails closed instead of persisting the mask.
  assert.equal(labConfigSchema.safeParse(client.labConfig).success, false)
})
