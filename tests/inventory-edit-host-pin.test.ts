// Behavioral guard: saving the Inventory "Edit host" dialog must not pin a discovery-classified row
// unless the operator actually changed its third-party classification. A pinned row is skipped by
// `reconcileAssetClassification` (operator_owned), which would disable the automatic removal of a
// now-third-party host from the project's default scan scope.
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import ts from 'typescript-v6'
import type { DnsSource } from '../src/domain.ts'
import { OPERATOR_CLASSIFIED_SOURCE_PREFIX } from '../src/server/storage/store-projects.ts'
import { Store } from '../src/server/store.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const APEX = 'acme.example'
const SEED = `https://${APEX}`

type EditHostPatch = (
  target: { thirdParty?: boolean },
  edit: { origin: string; source: string; thirdParty: boolean },
) => { origin: string; source: string; thirdParty?: boolean }

/** Loads the module-private `editHostPatch` from the Inventory tab (the dialog's only payload builder). */
function loadEditHostPatch(): EditHostPatch {
  const relPath = 'src/components/project/ProjectInventoryTab.tsx'
  const src = readFileSync(join(REPO_ROOT, relPath), 'utf8')
  const sf = ts.createSourceFile(relPath, src, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TSX)
  const decl = sf.statements.find(
    (stmt): stmt is ts.FunctionDeclaration =>
      ts.isFunctionDeclaration(stmt) && stmt.name?.text === 'editHostPatch',
  )
  assert.ok(decl, `Expected function editHostPatch in ${relPath}`)
  const js = ts.transpileModule(src.slice(decl.getStart(sf), decl.end), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
  }).outputText
  return new Function(`${js}\nreturn editHostPatch;`)() as EditHostPatch
}

function firstPartyDns(): DnsSource {
  return { zone: APEX, recordTypes: ['A'], externalAliases: [] }
}
function thirdPartyDns(alias: string): DnsSource {
  return { zone: APEX, recordTypes: ['A', 'CNAME'], externalAliases: [alias] }
}

function withStore(fn: (store: Store) => void) {
  return () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-edit-host-pin-'))
    const store = new Store(dir)
    try {
      fn(store)
    } finally {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

/** A discovery-classified first-party host approved into the project's default scope. */
function discoveredHostInDefaultScope(store: Store, origin: string) {
  const proj = store.createProject({
    requestId: randomUUID(),
    name: 'Edit host pin',
    seeds: [SEED],
    environment: 'public',
    includeSubdomains: false,
  })
  const created = store.createRun({
    requestId: randomUUID(),
    projectId: proj.id,
    goal: 'Assess the acme example app',
    sourceMode: 'public',
    capabilityTier: 1,
    budgetUsd: 5,
    budgetRequests: 0,
    maxRpsPerOrigin: 3,
    workerConcurrency: 2,
    workerMaxTurns: 20,
  })
  store.command({ requestId: randomUUID(), runId: created.id, action: 'discover', consent: true })
  store.suggestCandidateHost(
    store.run(created.id),
    origin,
    'subdomain_discovery',
    false,
    firstPartyDns(),
  )
  const assetId = assetRow(store, proj.id, origin).id
  store.updateProjectAssetScope({
    requestId: randomUUID(),
    projectId: proj.id,
    assetId,
    approveInDefaultScope: true,
  })
  assert.ok(store.project(proj.id).defaultScope.includes(origin))
  return { projectId: proj.id, assetId }
}

function assetRow(store: Store, projectId: string, origin: string) {
  const row = store.projectDetail(projectId).assets.find(a => a.origin === origin)
  assert.ok(row, `expected project asset ${origin}`)
  return row
}

test('edit-host dialog sends thirdParty only when the operator changed it', () => {
  const editHostPatch = loadEditHostPatch()
  const unchanged = editHostPatch(
    { thirdParty: false },
    { origin: ' https://a.example ', source: '', thirdParty: false },
  )
  assert.deepEqual(unchanged, { origin: 'https://a.example', source: 'Manual entry' })
  assert.equal('thirdParty' in unchanged, false)
  assert.equal(
    'thirdParty' in
      editHostPatch({}, { origin: 'https://a.example', source: 'x', thirdParty: false }),
    false,
  )
  // Clean twin: an actual re-classification is still sent.
  assert.deepEqual(
    editHostPatch(
      { thirdParty: false },
      { origin: 'https://a.example', source: 'Label', thirdParty: true },
    ),
    { origin: 'https://a.example', source: 'Label', thirdParty: true },
  )
  assert.equal(
    editHostPatch(
      { thirdParty: true },
      { origin: 'https://a.example', source: 'L', thirdParty: false },
    ).thirdParty,
    false,
  )
})

test(
  'a no-op save with an unchanged thirdParty does not pin a discovery row; a later third-party CNAME still leaves default scope',
  withStore(store => {
    const origin = `https://auth.${APEX}`
    const { projectId, assetId } = discoveredHostInDefaultScope(store, origin)
    const before = assetRow(store, projectId, origin)

    store.projectsRepo.updateProjectAsset({
      requestId: randomUUID(),
      projectId,
      assetId,
      origin,
      source: before.source,
      thirdParty: false,
    })
    const saved = assetRow(store, projectId, origin)
    assert.equal(saved.source, before.source)
    assert.equal(saved.source.startsWith(OPERATOR_CLASSIFIED_SOURCE_PREFIX), false)

    const res = store.projectsRepo.reconcileAssetClassification(projectId, origin, {
      thirdParty: true,
      dnsSource: thirdPartyDns('tenant.auth-saas.example.net'),
    })
    assert.equal(res.changed, true)
    assert.equal(assetRow(store, projectId, origin).thirdParty, true)
    assert.equal(store.project(projectId).defaultScope.includes(origin), false)
  }),
)

test(
  'clean twin: an operator re-classification (value differs) still pins the row against discovery',
  withStore(store => {
    const origin = `https://sso.${APEX}`
    const { projectId, assetId } = discoveredHostInDefaultScope(store, origin)

    store.projectsRepo.updateProjectAsset({
      requestId: randomUUID(),
      projectId,
      assetId,
      thirdParty: true,
    })
    const pinned = assetRow(store, projectId, origin)
    assert.ok(pinned.source.startsWith(OPERATOR_CLASSIFIED_SOURCE_PREFIX))
    assert.equal(pinned.thirdParty, true)

    const res = store.projectsRepo.reconcileAssetClassification(projectId, origin, {
      thirdParty: false,
      dnsSource: firstPartyDns(),
    })
    assert.equal(res.changed, false)
    assert.equal(!res.changed && res.reason, 'operator_owned')
    assert.equal(assetRow(store, projectId, origin).thirdParty, true)
  }),
)
