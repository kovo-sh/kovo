import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { eq } from 'drizzle-orm'
import { labConfigSchema, newRun } from '../src/domain.ts'
import type { LabConfig } from '../src/domain.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import type { ActionContext } from '../src/server/app/action-context.ts'
import { labRpc } from '../src/server/app/rpc/lab.ts'
import { projectsRpc } from '../src/server/app/rpc/projects.ts'
import { runProjectionRpc } from '../src/server/app/rpc/run-projection.ts'
import * as tables from '../src/server/storage/schema.ts'
import { LAB_ENV_VALUE_MASK, toClientProject } from '../src/server/storage/store-projects-core.ts'
import { Store } from '../src/server/store.ts'

const TOP_SECRET = 'postgres://app:top-canary-7f3a@db/app'
const SERVICE_SECRET = 'svc-canary-9c1e'
const CANARY_RE = /top-canary-7f3a|svc-canary-9c1e/

function rpcContext(storage: Store, launched: LabConfig[]): ActionContext {
  const labRunner = {
    getTarget: () => undefined,
    startLabTarget: async (input: { runId: string; labConfig: LabConfig }) => {
      launched.push(input.labConfig)
      return { targetId: 't', runId: input.runId, origin: 'http://127.0.0.1:1', healthPath: '/' }
    },
    stopLabTarget: async () => {},
  }
  return createActionContext({
    store: () => storage,
    execution: () => ({ labRunner }) as unknown as ReturnType<ActionContext['execution']>,
    vcs: { authStatus: () => ({ configured: false }) } as unknown as ActionContext['vcs'],
  })
}

test('write-only lab env is masked on every client read, round-trips on save, and reaches the lab launch in plaintext', async t => {
  const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-env-projection-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
  })
  const launched: LabConfig[] = []
  const ctx = rpcContext(storage, launched)

  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'Lab env projection',
    seeds: ['http://localhost:3000'],
    environment: 'local-lab',
    labConfig: labConfigSchema.parse({
      enabled: true,
      env: { DATABASE_URL: TOP_SECRET },
      services: [
        { name: 'db', image: 'postgres:16', env: { POSTGRES_PASSWORD: SERVICE_SECRET } },
        { name: 'cache', image: 'redis:7' },
      ],
    }),
  })
  // Clean twin: lab config without any env is unchanged by the client projection.
  const twin = storage.createProject({
    requestId: randomUUID(),
    name: 'Lab env projection twin',
    seeds: ['http://localhost:3001'],
    environment: 'local-lab',
    labConfig: labConfigSchema.parse({
      enabled: true,
      services: [{ name: 'cache', image: 'redis:7' }],
    }),
  })

  const assertMasked = (lab: LabConfig | null | undefined, where: string) => {
    assert.deepEqual(lab?.env, { DATABASE_URL: LAB_ENV_VALUE_MASK }, where)
    assert.deepEqual(lab?.services?.[0]?.env, { POSTGRES_PASSWORD: LAB_ENV_VALUE_MASK }, where)
    assert.equal(lab?.services?.[1]?.env, undefined, where)
  }

  // Workspace summary (root loader).
  const workspace = projectsRpc.workspaceData(ctx)
  assertMasked(workspace.projects.find(p => p.id === project.id)?.labConfig, 'workspaceData')
  assert.doesNotMatch(JSON.stringify(workspace), CANARY_RE)
  assert.deepEqual(
    workspace.projects.find(p => p.id === twin.id)?.labConfig,
    storage.project(twin.id).labConfig,
  )

  // Project detail.
  const detail = projectsRpc.projectData(ctx, { projectId: project.id })
  assertMasked(detail.project.labConfig, 'projectData')
  assert.doesNotMatch(JSON.stringify(detail), CANARY_RE)
  assert.deepEqual(
    projectsRpc.projectData(ctx, { projectId: twin.id }).project,
    storage.project(twin.id),
  )
  assert.deepEqual(toClientProject(storage.project(twin.id)), storage.project(twin.id))

  // Run detail / bounded run projection.
  const run = storage.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify write-only lab env projection',
      sourceMode: 'public',
      capabilityTier: 1,
      approvalPolicy: 'auto_review',
      budgetUsd: 1,
      budgetRequests: 50,
      maxRpsPerOrigin: 1,
    }),
  )
  const runView = runProjectionRpc.runData(ctx, { runId: run.id })
  assertMasked(runView.project.labConfig, 'runData')
  assert.doesNotMatch(JSON.stringify(runView), CANARY_RE)

  // Round-trip save of the masked config (plus one edit): result + idempotency record masked, storage plaintext.
  const requestId = randomUUID()
  const masked = detail.project.labConfig!
  const saveInput = {
    requestId,
    projectId: project.id,
    labConfig: labConfigSchema.parse({
      ...masked,
      repo: 'acme/web',
      env: { ...masked.env, EXTRA: '1' },
    }),
  }
  const saved = projectsRpc.updateProjectLabConfig(ctx, saveInput)
  assert.deepEqual(saved.labConfig?.env, {
    DATABASE_URL: LAB_ENV_VALUE_MASK,
    EXTRA: LAB_ENV_VALUE_MASK,
  })
  assert.deepEqual(saved.labConfig?.services?.[0]?.env, { POSTGRES_PASSWORD: LAB_ENV_VALUE_MASK })
  assert.doesNotMatch(JSON.stringify(saved), CANARY_RE)
  const record = storage.db
    .select()
    .from(tables.operations)
    .where(eq(tables.operations.id, requestId))
    .get()
  assert.ok(record)
  assert.doesNotMatch(record.result, CANARY_RE)
  assert.doesNotMatch(JSON.stringify(projectsRpc.updateProjectLabConfig(ctx, saveInput)), CANARY_RE)
  const stored = storage.project(project.id).labConfig
  assert.equal(stored?.repo, 'acme/web')
  assert.deepEqual(stored?.env, { DATABASE_URL: TOP_SECRET, EXTRA: '1' })
  assert.deepEqual(stored?.services?.[0]?.env, { POSTGRES_PASSWORD: SERVICE_SECRET })

  // A masked per-service value with no stored value (renamed service) fails closed.
  assert.throws(
    () =>
      projectsRpc.updateProjectLabConfig(ctx, {
        requestId: randomUUID(),
        projectId: project.id,
        labConfig: labConfigSchema.parse({
          ...masked,
          services: [
            { name: 'db2', image: 'postgres:16', env: { POSTGRES_PASSWORD: LAB_ENV_VALUE_MASK } },
          ],
        }),
      }),
    /POSTGRES_PASSWORD" \(service "db2"\) has no stored value/,
  )
  assert.deepEqual(storage.project(project.id).labConfig?.services?.[0]?.env, {
    POSTGRES_PASSWORD: SERVICE_SECRET,
  })

  // The lab launch path keeps reading the stored plaintext.
  await labRpc.startRunLab(ctx, { runId: run.id })
  await labRpc.stopRunLab(ctx, { runId: run.id })
  assert.equal(launched.length, 1)
  assert.equal(launched[0]?.env?.DATABASE_URL, TOP_SECRET)
  assert.equal(launched[0]?.services?.[0]?.env?.POSTGRES_PASSWORD, SERVICE_SECRET)
})
