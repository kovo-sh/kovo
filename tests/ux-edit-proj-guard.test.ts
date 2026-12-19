import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import ts from 'typescript-v6'
import { labConfigSchema } from '../src/domain.ts'
import { LAB_ENV_VALUE_MASK, toClientProject } from '../src/server/storage/store-projects-core.ts'
import { Store } from '../src/server/store.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')

function readSrc(relPath: string): string {
  return readFileSync(join(REPO_ROOT, relPath), 'utf8')
}

function evalExportedFunction<T>(relPath: string, fnName: string): T {
  const src = readSrc(relPath)
  const sf = ts.createSourceFile(relPath, src, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TSX)
  const decl = sf.statements.find(
    (stmt): stmt is ts.FunctionDeclaration => ts.isFunctionDeclaration(stmt) && stmt.name?.text === fnName,
  )
  assert.ok(decl, `Expected export function ${fnName} in ${relPath}`)
  const snippet = src.slice(decl.getStart(sf), decl.end).replace(/^export\s+/, '')
  const js = ts.transpileModule(snippet, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
  }).outputText
  return new Function(`${js}\nreturn ${fnName};`)() as T
}

function withTempStore(fn: (ctx: { dir: string; store: Store }) => Promise<void> | void) {
  return async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ux-edit-proj-guard-'))
    const store = new Store(dir, { ftsMode: 'preview' })
    try {
      await fn({ dir, store })
    } finally {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

test('updateProject updates name, environment, seeds, defaultScope, projectAssets, and clears labConfig when switching to public', async t => {
  const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
  })

  await withTempStore(({ store }) => {
    const created = store.createProject({
      requestId: randomUUID(),
      name: 'Original Project',
      seeds: ['https://app.northstar.example'],
      environment: 'public',
    })

    // Rejects HTTP origin on public project
    assert.throws(() => store.projectsRepo.updateProject({
      requestId: randomUUID(),
      projectId: created.id,
      seeds: ['http://localhost:3000'],
    }), /Enter a hostname or HTTPS origin/)

    // Switch to local-lab with localhost seed and enable labConfig
    const reqId = randomUUID()
    const switchedToLab = store.projectsRepo.updateProject({
      requestId: reqId,
      projectId: created.id,
      name: 'Renamed Lab Project',
      environment: 'local-lab',
      seeds: ['http://localhost:3000', 'http://localhost:3001'],
    })
    assert.equal(switchedToLab.name, 'Renamed Lab Project')
    assert.equal(switchedToLab.environment, 'local-lab')
    assert.deepEqual(switchedToLab.seeds, ['http://localhost:3000', 'http://localhost:3001'])
    assert.deepEqual(switchedToLab.defaultScope, ['http://localhost:3000', 'http://localhost:3001'])

    // Idempotent replay with same requestId
    assert.deepEqual(
      store.projectsRepo.updateProject({
        requestId: reqId,
        projectId: created.id,
        name: 'Renamed Lab Project',
        environment: 'local-lab',
        seeds: ['http://localhost:3000', 'http://localhost:3001'],
      }),
      switchedToLab,
    )

    const detailLab = store.projectDetail(created.id)
    assert.ok(detailLab.assets.some(a => a.origin === 'http://localhost:3000'))
    assert.ok(detailLab.assets.some(a => a.origin === 'http://localhost:3001'))

    store.updateProjectLabConfig({
      requestId: randomUUID(),
      projectId: created.id,
      labConfig: {
        enabled: true,
        healthPath: '/health',
        repo: 'acme/web',
        startCommand: 'npm start',
        memoryLimit: '512m',
        cpus: '1.0',
        pidsLimit: 128,
        env: { NODE_ENV: 'test' },
      },
    })
    assert.equal(store.project(created.id).labConfig?.enabled, true)

    // Switching back to public without updating localhost seeds fails validation
    assert.throws(() => store.projectsRepo.updateProject({
      requestId: randomUUID(),
      projectId: created.id,
      environment: 'public',
    }), /Enter a hostname or HTTPS origin/)

    // Switching back to public with valid HTTPS seeds succeeds and clears labConfig
    const backToPublic = store.projectsRepo.updateProject({
      requestId: randomUUID(),
      projectId: created.id,
      environment: 'public',
      seeds: ['https://prod.northstar.example'],
    })
    assert.equal(backToPublic.environment, 'public')
    assert.deepEqual(backToPublic.seeds, ['https://prod.northstar.example'])
    assert.equal(store.project(created.id).labConfig, null)
  })()
})

test('updateWorkspaceName updates DB and in-memory workspace summary', withTempStore(({ store }) => {
  const initial = store.listWorkspace()
  assert.equal(initial.workspace.name, 'Personal workspace')

  const renamed = store.projectsRepo.updateWorkspaceName({
    requestId: randomUUID(),
    workspaceId: initial.workspace.id,
    name: 'Acme Security Team',
  })
  assert.deepEqual(renamed, { id: initial.workspace.id, name: 'Acme Security Team' })
  assert.equal(store.listWorkspace().workspace.name, 'Acme Security Team')
  assert.equal(store.workspaceSummary().workspace.name, 'Acme Security Team')

  assert.throws(() => store.projectsRepo.updateWorkspaceName({
    requestId: randomUUID(),
    workspaceId: randomUUID(),
    name: 'Wrong Workspace',
  }), /Workspace not found/)

  assert.throws(() => store.projectsRepo.updateWorkspaceName({
    requestId: randomUUID(),
    name: '   ',
  }))
}))

test('updateProjectAsset and clearProjectAssetAccessPolicy enforce scope, collision, and policy cleanup', withTempStore(({ store }) => {
  const created = store.createProject({
    requestId: randomUUID(),
    name: 'Asset Edit Project',
    seeds: ['https://app.northstar.example'],
    environment: 'public',
    includeSubdomains: true,
  })
  const added = store.addProjectAsset({
    requestId: randomUUID(),
    projectId: created.id,
    origin: 'https://docs.northstar.example',
    source: 'Manual entry',
    thirdParty: false,
    includeSubdomains: true,
  })

  // Import an access policy onto the asset
  store.importProjectAccessPolicy({
    requestId: randomUUID(),
    projectId: created.id,
    snapshot: {
      origin: 'https://docs.northstar.example',
      recordedAt: new Date().toISOString(),
      expected: [{ caseId: 'case-1', decision: 'allow', role: 'member', capability: 'read' }],
      observed: [],
    },
  })
  assert.ok(store.projectDetail(created.id).assets.find(a => a.id === added.id)?.accessPolicy)

  // Updating asset origin + source + thirdParty updates project assets and disables includeSubdomains
  const updated = store.projectsRepo.updateProjectAsset({
    requestId: randomUUID(),
    projectId: created.id,
    assetId: added.id,
    origin: 'https://help.northstar.example',
    source: 'Partner portal',
    thirdParty: true,
  })
  assert.equal(updated.origin, 'https://help.northstar.example')
  assert.equal(updated.source, 'Partner portal')
  assert.equal(updated.thirdParty, true)
  assert.equal(updated.includeSubdomains, false)

  // Origin collision with existing seed throws
  assert.throws(() => store.projectsRepo.updateProjectAsset({
    requestId: randomUUID(),
    projectId: created.id,
    assetId: added.id,
    origin: 'https://app.northstar.example',
  }), /already exists/)

  // Clear access policy
  const cleared = store.projectsRepo.clearProjectAssetAccessPolicy({
    requestId: randomUUID(),
    projectId: created.id,
    assetId: added.id,
  })
  assert.equal(cleared.cleared, true)
  assert.equal(store.projectDetail(created.id).assets.find(a => a.id === added.id)?.accessPolicy ?? null, null)
}))

test('Guardrails parseLabEnv/formatLabEnv and UI CRUD stream 1 wiring', () => {
  const formatLabEnv = evalExportedFunction<(env: Record<string, string> | undefined) => string>(
    'src/components/project/ProjectGuardrailsTab.tsx',
    'formatLabEnv',
  )
  const parseLabEnv = evalExportedFunction<(raw: string) => Record<string, string> | undefined>(
    'src/components/project/ProjectGuardrailsTab.tsx',
    'parseLabEnv',
  )

  assert.equal(formatLabEnv(undefined), '')
  assert.equal(formatLabEnv({ NODE_ENV: 'test', PORT: '8080' }), 'NODE_ENV=test\nPORT=8080')
  assert.equal(parseLabEnv('   '), undefined)
  assert.deepEqual(parseLabEnv('# comment\nNODE_ENV=test\nAPI_URL=http://localhost:3000/v1=a'), {
    NODE_ENV: 'test',
    API_URL: 'http://localhost:3000/v1=a',
  })
  assert.deepEqual(parseLabEnv('{"NODE_ENV":"test"}'), { NODE_ENV: 'test' })
  assert.throws(() => parseLabEnv('NO_EQUALS'), /Expected KEY=VALUE/)
  // Key/value rules come from labConfigSchema, not a hand-copied client regex.
  const badKey = labConfigSchema.safeParse({ env: parseLabEnv('bad_key=1') })
  assert.equal(badKey.success, false)
  assert.deepEqual(badKey.error?.issues[0]?.path, ['env', 'bad_key'])

  const actionsSrc = readSrc('src/actions.ts')
  const projectRouteSrc = readSrc('src/routes/projects.$projectId.tsx')
  const editModalSrc = readSrc('src/components/project/ProjectEditModal.tsx')
  const settingsSrc = readSrc('src/routes/settings.tsx')
  const guardrailsSrc = readSrc('src/components/project/ProjectGuardrailsTab.tsx')
  const inventorySrc = readSrc('src/components/project/ProjectInventoryTab.tsx')

  // 1. Project edit + removeProjectAsset moved to actions.ts
  assert.match(actionsSrc, /export const updateProjectAction\s*=/)
  assert.match(actionsSrc, /export const removeProjectAsset\s*=/)
  assert.doesNotMatch(projectRouteSrc, /createServerFn/)
  assert.match(projectRouteSrc, /Edit project/)
  assert.match(projectRouteSrc, /<ProjectEditModal\b/)
  assert.match(editModalSrc, /updateProjectAction/)

  // 2. Workspace rename in actions.ts + settings.tsx
  assert.match(actionsSrc, /export const updateWorkspaceAction\s*=/)
  assert.match(settingsSrc, /updateWorkspaceAction/)
  assert.match(settingsSrc, /name="workspaceName"/)

  // 3. Guardrails inline edit + advanced lab settings + clear lab config
  assert.match(guardrailsSrc, /name="editAllowOrigin"/)
  assert.match(guardrailsSrc, /name="editAllowMethod"/)
  assert.match(guardrailsSrc, /name="editAllowPathPattern"/)
  assert.match(guardrailsSrc, /Advanced lab settings/)
  for (const field of ['repo', 'startCommand', 'dockerfile', 'image', 'env', 'memoryLimit', 'cpus', 'pidsLimit']) {
    assert.match(guardrailsSrc, new RegExp(`name="${field}"`))
  }
  assert.match(guardrailsSrc, /Reset \/ Clear lab config/)
  assert.match(guardrailsSrc, /labConfig:\s*null/)

  // 4. Host/Asset edit + clear access policy
  assert.match(actionsSrc, /export const updateProjectAssetAction\s*=/)
  assert.match(actionsSrc, /export const clearProjectAssetAccessPolicyAction\s*=/)
  assert.match(inventorySrc, /updateProjectAssetAction/)
  assert.match(inventorySrc, /clearProjectAssetAccessPolicyAction/)
  assert.match(inventorySrc, /Clear policy/)
  assert.match(inventorySrc, /Edit host/)
})

test('lab settings save keeps hidden opt-outs, masks env in the client projection, and keeps rule source', async t => {
  const prevLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (prevLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prevLab
  })

  await withTempStore(({ store }) => {
    const created = store.createProject({
      requestId: randomUUID(),
      name: 'Lab Opt-out Project',
      seeds: ['http://localhost:3000'],
      environment: 'local-lab',
      labConfig: labConfigSchema.parse({
        enabled: true,
        buildTimeoutMs: 120_000,
        allowPublicRegistryDeps: false,
        env: { DATABASE_URL: 'postgres://app:canary-secret@db/app', NODE_ENV: 'test' },
      }),
      sandboxWriteAllowlist: [
        { origin: 'http://localhost:3000', method: 'POST', pathPattern: '/api/admin/**', source: 'operator_explicit' },
      ],
    })

    // The client projection never ships stored env values to the browser.
    const detail = { project: toClientProject(store.projectDetail(created.id).project) }
    assert.deepEqual(detail.project.labConfig?.env, { DATABASE_URL: LAB_ENV_VALUE_MASK, NODE_ENV: LAB_ENV_VALUE_MASK })
    assert.doesNotMatch(JSON.stringify(detail), /canary-secret/)

    // The Guardrails form spreads the stored config beneath its own fields before schema validation.
    const guardrailsSrc = readSrc('src/components/project/ProjectGuardrailsTab.tsx')
    assert.match(guardrailsSrc, /candidate = \{[^}]*\.\.\.project\.labConfig,\s*enabled: labEnabled,/)
    assert.match(guardrailsSrc, /labConfigSchema\.safeParse\(candidate\)/)

    // Emulate that save: unrelated edit + untouched (masked) env text.
    const parseLabEnv = evalExportedFunction<(raw: string) => Record<string, unknown> | undefined>(
      'src/components/project/ProjectGuardrailsTab.tsx',
      'parseLabEnv',
    )
    const formatLabEnv = evalExportedFunction<(env: Record<string, string> | undefined) => string>(
      'src/components/project/ProjectGuardrailsTab.tsx',
      'formatLabEnv',
    )
    const saved = labConfigSchema.parse({
      ...detail.project.labConfig,
      enabled: true,
      repo: 'acme/web',
      env: parseLabEnv(`${formatLabEnv(detail.project.labConfig?.env)}\nEXTRA=1`),
    })
    store.updateProjectLabConfig({ requestId: randomUUID(), projectId: created.id, labConfig: saved })
    const stored = store.project(created.id).labConfig
    assert.equal(stored?.allowPublicRegistryDeps, false)
    assert.equal(stored?.buildTimeoutMs, 120_000)
    assert.equal(stored?.repo, 'acme/web')
    assert.deepEqual(stored?.env, {
      DATABASE_URL: 'postgres://app:canary-secret@db/app',
      NODE_ENV: 'test',
      EXTRA: '1',
    })

    // A masked value for a key with nothing stored fails closed instead of persisting the mask.
    assert.throws(() => store.updateProjectLabConfig({
      requestId: randomUUID(),
      projectId: created.id,
      labConfig: labConfigSchema.parse({ env: { RENAMED_URL: LAB_ENV_VALUE_MASK } }),
    }), /RENAMED_URL" has no stored value/)
    assert.equal(store.project(created.id).labConfig?.env?.DATABASE_URL, 'postgres://app:canary-secret@db/app')

    // Re-sending the rule list (as add/edit/remove does) keeps each rule's source.
    const rules = store.project(created.id).sandboxWriteAllowlist
    const updated = store.updateProjectSandboxWriteAllowlist({
      requestId: randomUUID(),
      projectId: created.id,
      sandboxWriteAllowlist: [...rules, { origin: 'http://localhost:3000', method: 'PUT', pathPattern: '/api/items' }],
    })
    assert.equal(updated.sandboxWriteAllowlist[0]?.source, 'operator_explicit')
    assert.equal(updated.sandboxWriteAllowlist[1]?.source, undefined)
    assert.equal(store.project(created.id).sandboxWriteAllowlist[0]?.source, 'operator_explicit')
  })()
})
