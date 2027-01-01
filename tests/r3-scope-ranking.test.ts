// @kernel @fixes R3-H-8
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { and, desc, eq, inArray, lt, sql } from 'drizzle-orm'
import { buildBoundedRunProjection } from '../src/server/app/rpc/run-projection.ts'
import { computeServerScopeRanking, personaScopeOrigins } from '../src/server/app/rpc/scope-ranking.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import * as tables from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const START_VIEW_PATHS = ['consent.tsx', 'start-model.ts'].map(f => join(REPO_ROOT, 'src', 'components', 'run', 'views', f))

const PROJECTION_DEPS = {
  tables,
  and,
  desc,
  eq,
  inArray,
  lt,
  sql,
}

const SEED = 'http://web.app-a.localhost:3000'
const API = 'http://api.app-a.localhost:3000'

test('a lab without a saved scope: every named first-party host is pre-selected, never third-party or discovered rows', () => {
  const candidates = [
    { id: 'vendor', origin: 'https://login.vendor.example', source: 'Manual entry', thirdParty: true },
    { id: 'api', origin: API, source: 'kovo lab address', thirdParty: false },
    { id: 'seed', origin: SEED, source: 'Project seed', thirdParty: false },
    // Rows an earlier version stored: R3-H-8 sibling tenants stay unchecked until the operator picks them.
    { id: 'sibling', origin: 'https://tenant-b.saas.example', source: 'subdomain_discovery', thirdParty: false, dnsSource: { zone: 'saas.example' } },
  ]
  const project = { seeds: [SEED], defaultScope: [] }
  const fresh = computeServerScopeRanking({ scopeRevision: 0, approved: [], candidates }, project)
  assert.deepEqual(fresh.recommendedScopeAssetIds, ['api', 'seed'])
  assert.deepEqual(fresh.highSignalScopeAssetIds, ['api', 'seed'])
  assert.deepEqual(fresh.rankedScopeAssetIds, ['seed', 'api', 'sibling', 'vendor'], 'every candidate stays visible')

  // A saved scope is the recommendation; high-signal still offers the lab's other hosts.
  const saved = computeServerScopeRanking({ scopeRevision: 0, approved: [], candidates }, { ...project, defaultScope: [`${SEED}/`] })
  assert.deepEqual(saved.recommendedScopeAssetIds, ['seed'])
  assert.deepEqual(saved.highSignalScopeAssetIds, ['seed', 'api'])

  // A third-party host the operator saved into the scope stays selected.
  const withVendor = computeServerScopeRanking(
    { scopeRevision: 0, approved: [], candidates },
    { ...project, defaultScope: [SEED, 'https://login.vendor.example'] },
  )
  assert.deepEqual(withVendor.recommendedScopeAssetIds, ['vendor', 'seed'])
})

test('declared-surface source tier is an exact enum member, never a substring of free-form text', () => {
  const candidates = [
    { id: 'free-text', origin: 'http://yy.app-a.localhost', source: 'noted while reading the github repo_ast', thirdParty: false },
    { id: 'declared', origin: 'http://zz.app-a.localhost', source: 'repo_ast', thirdParty: false },
    { id: 'inherited-key', origin: 'http://xx.app-a.localhost', source: 'constructor', thirdParty: false },
  ]
  const { rankedScopeAssetIds } = computeServerScopeRanking({ scopeRevision: 0, approved: [], candidates }, { seeds: [], defaultScope: [] })
  assert.deepEqual(rankedScopeAssetIds, ['declared', 'free-text', 'inherited-key'])
})

test('approved Inventory hosts and bound persona starting hosts are always pre-selected (default + high-signal), never 3P persona hosts', () => {
  const candidates = [
    { id: 'seed', origin: 'https://app.dyad-like.example', source: 'Project seed', thirdParty: false },
    { id: 'api', origin: 'https://api.dyad-like.example', source: 'phase0_ct_discovery', thirdParty: false, dnsSource: { zone: 'dyad-like.example' } },
    { id: 'academy', origin: 'https://academy.dyad-like.example', source: 'phase0_ct_discovery', thirdParty: false, dnsSource: { zone: 'dyad-like.example' } },
    { id: 'tasky', origin: 'https://tasky.dyad-like.example', source: 'phase0_ct_discovery', thirdParty: false, dnsSource: { zone: 'dyad-like.example' } },
    { id: 'clerk', origin: 'https://clerk.dyad-like.example', source: 'phase0_ct_discovery', thirdParty: true, dnsSource: { zone: 'dyad-like.example' } },
  ]
  const run = { scopeRevision: 0, approved: [] as string[], candidates }
  const personaOrigins = personaScopeOrigins(
    [
      {
        id: 'p1',
        originAllowlist: ['https://tasky.dyad-like.example', 'https://clerk.dyad-like.example'],
        loginConfig: { loginUrl: 'https://clerk.dyad-like.example/v1/client/sign_ins', verifyOrigin: 'https://tasky.dyad-like.example' },
      },
      { id: 'p2-unbound', originAllowlist: ['https://api.dyad-like.example'], loginConfig: null },
    ],
    ['p1'],
  )
  assert.deepEqual(personaOrigins, ['https://clerk.dyad-like.example', 'https://tasky.dyad-like.example'])
  // No bound personas yet (consent phase) -> every project persona is a starting-host source.
  assert.ok(personaScopeOrigins([{ id: 'p2', originAllowlist: ['https://api.dyad-like.example'] }], []).includes('https://api.dyad-like.example'))

  // Discovered siblings are all unchecked; the
  // approved Inventory host (academy) and the persona host (tasky) must still be selected.
  const ranking = computeServerScopeRanking(
    run,
    { seeds: ['https://app.dyad-like.example'], defaultScope: ['https://app.dyad-like.example', 'https://academy.dyad-like.example/'], personaOrigins },
  )
  for (const ids of [ranking.recommendedScopeAssetIds, ranking.highSignalScopeAssetIds]) {
    assert.ok(ids.includes('seed'))
    assert.ok(ids.includes('academy'), 'approved Inventory host must be pre-selected')
    assert.ok(ids.includes('tasky'), 'bound persona starting host must be pre-selected')
    assert.equal(ids.includes('clerk'), false, 'third-party persona IdP host is never pre-selected')
    assert.equal(ids.includes('api'), false, 'un-approved discovered sibling stays unchecked')
  }
  // A confirmed scope revision is authoritative and never re-pinned.
  const revised = computeServerScopeRanking(
    { scopeRevision: 1, approved: ['seed'], candidates },
    { seeds: ['https://app.dyad-like.example'], defaultScope: ['https://academy.dyad-like.example'], personaOrigins },
  )
  assert.deepEqual(revised.recommendedScopeAssetIds, ['seed'])
})

test('buildBoundedRunProjection pre-selects a bound persona starting host discovered as a subdomain', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-r3-persona-scope-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const db = new Store(dir, { ftsMode: 'preview' })
  t.after(() => db.close())

  const proj = db.createProject({
    requestId: randomUUID(),
    name: 'Persona Scope',
    seeds: ['https://dyad-like.example'],
    environment: 'public',
    includeSubdomains: false,
  })
  createProjectPersona(db, {
    requestId: randomUUID(),
    projectId: proj.id,
    handle: 'member_a',
    roleLabel: 'Member',
    originAllowlist: ['https://academy.dyad-like.example'],
    authKind: 'login',
    loginConfig: { adapter: 'json', email: 'member@dyad-like.example', loginUrl: 'https://academy.dyad-like.example/api/login' },
    secret: 'fixture-secret-not-real',
    canaryMarkers: [],
  })
  const run = db.createRun({
    requestId: randomUUID(),
    projectId: proj.id,
    goal: 'Verify persona starting host pre-selection',
    sourceMode: 'public',
    capabilityTier: 1,
    approvalPolicy: 'auto_review',
    budgetUsd: 5,
    budgetRequests: 500,
    maxRpsPerOrigin: 5,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  db.suggestCandidateHost(db.run(run.id), 'https://dyad-like.example', 'Project seed', false)
  db.suggestCandidateHost(db.run(run.id), 'https://academy.dyad-like.example', 'phase0_ct_discovery', false)
  db.suggestCandidateHost(db.run(run.id), 'https://blog.dyad-like.example', 'phase0_ct_discovery', false)

  const projected = buildBoundedRunProjection(db, run.id, PROJECTION_DEPS)
  const idOf = (origin: string) => projected.run.candidates.find(c => c.origin === origin)!.id
  assert.deepEqual(projected.scopePersonaOrigins, ['https://academy.dyad-like.example'])
  for (const ids of [projected.recommendedScopeAssetIds, projected.highSignalScopeAssetIds]) {
    assert.ok(ids.includes(idOf('https://academy.dyad-like.example')), 'persona starting host must be pre-selected')
  }
  assert.equal(projected.recommendedScopeAssetIds.includes(idOf('https://blog.dyad-like.example')), false)
})

test('the start sheet consumes the server ranking and derives none of its own', () => {
  const consentSrc = START_VIEW_PATHS.map(f => readFileSync(f, 'utf8')).join('\n')
  assert.match(consentSrc, /detail\.recommendedScopeAssetIds/)
  assert.equal(/\b(?:registrableApex|computeServerScopeRanking\()/.test(consentSrc), false)
})
