/**
 * Why a scan may not start is a named answer, and every way into a scan gives the same one. Each case runs the real store,
 * commands, execution, run session, prove host and kernel against a small app on this computer that counts its requests. Its
 * engine is scripted: it sends the one proof that confirms a finding in that app, so a refused start that went on anyway
 * would show. The twin of each way starts, and confirms it.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import fs, { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { runRetestCli } from '../scripts/lib/cli-retest.ts'
import { createRunInReview } from '../src/server/app/rpc/runs.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { Execution } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { holdEnv } from './helpers/env-hold.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { placeRun } from './helpers/place-run.ts'
import { mountSourceRepo, SOURCE_REPO_DIR } from './helpers/source-repo.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { startJsonFixture, type LoopbackPersona } from './helpers/universal-prove-loopback.ts'

const OUTSIDE = 'https://app-a.example'
const NOT_A_LAB =
  `Not started: Kovo scans only an app on this computer or in a local lab, not ${OUTSIDE}. ` +
  'Start the app with `kovo lab boot` and scan that address.'
const NO_SOURCE =
  "Not started: this project has no source code. Add the app's repository to the project, then start a new scan."

const ACCOUNTS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
}))

/** A note needs an account to be made, and its owner's to be read, except by a visitor who has none. */
async function notesApp(t: TestContext) {
  const notes = new Map<string, { id: string; owner: string; body: string }>()
  const app = { requests: 0, onRequest: () => {} }
  const origin = await startJsonFixture(t, ACCOUNTS, ({ actor, method, url, json }) => {
    app.requests++
    app.onRequest()
    if (method === 'POST') {
      if (actor === null) return [401, { error: 'unauthorized' }]
      const note = {
        ...{ id: `note_${randomBytes(12).toString('hex')}`, owner: actor },
        body: String(json['body']),
      }
      notes.set(note.id, note)
      return [201, note]
    }
    const note = notes.get(url.pathname.split('/')[3] ?? '')
    if (note === undefined) return [404, { error: 'not_found' }]
    return actor === null || note.owner === actor ? [200, note] : [403, { error: 'forbidden' }]
  })
  return Object.assign(app, { origin })
}

const PROOF = {
  ...{ oracle: 'tenancy_canary', mode: 'read' },
  hypothesis: 'a signed-out visitor reads a note that is not theirs',
  script: `
  const canary = kovo.mint('victimCanary')
  const made = await kovo.setup(() =>
    kovo.user('bob').fetch('/api/notes', { method: 'POST', json: { body: canary } }))
  const path = '/api/notes/' + (await made.json()).id
  await kovo.user('anonymous').fetch('/api/notes', { method: 'POST', json: { body: 'draft' } })
  await kovo.user('alice').fetch(path)
  await kovo.probe(() => kovo.user('anonymous').fetch(path))
`,
} as const

/** A project on the app with source and two accounts, and the execution that scans it. */
async function kovo(t: TestContext) {
  const env = holdEnv({
    ...{ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' },
    DOCKER_HOST: 'unix:///nonexistent/kovo-test-docker.sock',
  })
  const app = await notesApp(t)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-intake-refusal-'))
  const store = openPrimedStore(join(dir, 'data'))
  const proofs: string[] = []
  const engine: KovoEngine = {
    id: 'one-proof',
    run: async ({ kernel }, { target }) => {
      const { confirmed, hint } = await kernel.runProofScript(PROOF)
      proofs.push(confirmed ? 'confirmed' : String(hint))
      return {
        ...{ engineId: 'one-proof', target, confirmedCount: Number(confirmed) },
        ...{ nonAuthzConfirmedCount: 0, confirmedByOracle: {}, distinct2xxOps: 1, twoXxRate: 1 },
        ...{ turnsUsed: 0, spendUsd: 0, elapsedSec: 0 },
      }
    },
  }
  const execution = new Execution(store, {
    ...{ deterministicOnly: true, backend: new LocalJqBackend(), engine },
  })
  t.after(async () => {
    await execution.stop()
    store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'App A', seeds: [app.origin] },
  })
  mountSourceRepo(store.directory, projectId)
  const approvedPersonaIds = ACCOUNTS.map(
    ({ handle, tenant, role, token }) =>
      createProjectPersona(store, {
        ...{ requestId: randomUUID(), projectId, handle, roleLabel: role, tenantRef: tenant },
        ...{ originAllowlist: [app.origin], authKind: 'header', headerName: 'X-Fixture-Session' },
        ...{ secret: token, canaryMarkers: [] },
      }).id,
  )
  const create = () =>
    createRunInReview(store, {
      ...{ requestId: randomUUID(), projectId, goal: 'g', capabilityTier: 3, approvedPersonaIds },
      ...{ approvalPolicy: 'auto_review', budgetUsd: 5, budgetRequests: 500, maxRpsPerOrigin: 50 },
      ...{ workerConcurrency: 1, workerMaxTurns: 5, multiTrialEnabled: true },
    })
  const { id: runId, reviewError } = create()
  assert.equal(reviewError, null)
  const loseSource = () =>
    rmSync(projectReposDir(store.directory, projectId), { recursive: true, force: true })
  const addOutside = () => {
    const asset = { id: randomUUID(), origin: OUTSIDE, source: 'Older Kovo', thirdParty: false }
    const { candidates } = store.run(runId)
    store.updateRun(runId, { candidates: [...candidates, asset] })
  }
  const approveAll = () => store.run(runId).candidates.map(asset => asset.id)

  /** Each way into a scan, up to the end of the wake that starts it. */
  const ways = {
    'a new run': () => {
      const inLab = store.run(runId).candidates.filter(({ origin }) => origin !== OUTSIDE)
      store.command({
        ...{ requestId: randomUUID(), runId, action: 'scope', expectedScopeRevision: 0 },
        ...{ consent: true, assetIds: inLab.map(asset => asset.id) },
        ...{ capabilityTier: 3, approvedPersonaIds },
      })
      // Today's approval takes no address outside the labs; an older Kovo stored some.
      store.updateRun(runId, { approved: approveAll() })
    },
    'a resumed run': () => {
      placeRun(store, runId, { status: 'paused', phase: 'threat_model', approved: approveAll() })
      store.updateRun(runId, { approvedPersonaIds })
      store.command({ requestId: randomUUID(), runId, action: 'resume' })
    },
    'a verification': () =>
      placeRun(store, runId, { status: 'running', phase: 'verification', approved: approveAll() }),
  }
  const start = (way: keyof typeof ways) => {
    ways[way]()
    execution.wake()
  }
  const settled = async () => {
    const busy = () => execution.active.size + execution.threatModeling.size
    for (let turn = 0; busy() > 0; turn++) {
      assert.ok(turn < 6000, 'the run never ended')
      await new Promise(resolve => setTimeout(resolve, 5))
    }
  }
  const events = (kind: string) => store.eventsAfter(runId, 0, 10_000).filter(e => e.kind === kind)
  const confirmed = () =>
    store.queryFindings(runId, {}).filter(({ status }) => status === 'confirmed').length
  /** The run ended with this refusal, whole and named, and with nothing confirmed. */
  const assertRefused = (code: string, message: string) => {
    assert.deepEqual(
      events('threat_model.failed').map(e => [e.message, e.detail]),
      [[message, { code }]],
    )
    assert.equal(store.run(runId).status, 'failed')
    assert.equal(confirmed(), 0)
    assert.deepEqual(proofs, [], 'no proof was tried')
  }
  return {
    ...{ app, store, projectId, runId, create, loseSource, addOutside, start, settled },
    ...{ confirmed, assertRefused, proofs },
  }
}

for (const way of ['a new run', 'a resumed run'] as const) {
  test(`${way} sends nothing when one approved address is outside the labs`, async t => {
    const k = await kovo(t)
    k.addOutside()
    k.start(way)
    await k.settled()
    k.assertRefused('target_not_local_lab', NOT_A_LAB)
    assert.equal(k.app.requests, 0)
  })

  test(`${way} sends nothing without source`, async t => {
    const k = await kovo(t)
    k.loseSource()
    k.start(way)
    await k.settled()
    k.assertRefused('source_missing', NO_SOURCE)
    assert.equal(k.app.requests, 0)
  })

  test(`${way} whose source goes away before its first request says the same, and sends nothing`, async t => {
    const k = await kovo(t)
    k.start(way)
    k.loseSource() // the wake found it; the run's task, which syncs the repository first, asks again
    await k.settled()
    k.assertRefused('source_missing', NO_SOURCE)
    assert.equal(k.app.requests, 0)
  })

  test(`${way} whose source goes away during Phase 0 opens no session and says the same`, async t => {
    const k = await kovo(t)
    k.app.onRequest = k.loseSource
    k.start(way)
    await k.settled()
    assert.ok(k.app.requests > 0, 'Phase 0 asked the app')
    const phases = k.store.workerList(k.runId).map(w => w.phase)
    assert.ok(!phases.includes('investigation'), 'the worker of a session is its first record')
    k.assertRefused('source_missing', NO_SOURCE)
  })

  test(`twin: ${way} with source and lab addresses confirms the finding`, async t => {
    const k = await kovo(t)
    k.start(way)
    await k.settled()
    assert.deepEqual(k.proofs, ['confirmed'])
    assert.equal(k.confirmed(), 1)
    assert.ok(k.app.requests > 0)
  })
}

test('no run is created for a project with an address outside the labs, or without source', async t => {
  const k = await kovo(t)
  const runs = () => k.store.client.prepare('SELECT count(*) AS n FROM runs').get()!.n
  k.store.client
    .prepare('UPDATE projects SET seeds = ? WHERE id = ?')
    .run(JSON.stringify([k.app.origin, OUTSIDE]), k.projectId)
  assert.throws(k.create, { code: 'target_not_local_lab', message: NOT_A_LAB })
  k.store.client
    .prepare('UPDATE projects SET seeds = ? WHERE id = ?')
    .run(JSON.stringify([k.app.origin]), k.projectId)
  k.loseSource()
  assert.throws(k.create, { code: 'source_missing', message: NO_SOURCE })
  assert.equal(runs(), 1, 'only the run that was there')
  assert.equal(k.app.requests, 0)
})

test('a verification is refused for an address outside the labs; without source its check fails and says so', async t => {
  const outside = await kovo(t)
  outside.addOutside()
  outside.start('a verification')
  await outside.settled()
  outside.assertRefused('target_not_local_lab', NOT_A_LAB)
  const checks = outside.store.workerList(outside.runId).filter(w => w.phase === 'verification')
  assert.deepEqual(checks, [], 'no check was queued')

  for (const hasSource of [false, true]) {
    const k = await kovo(t)
    if (!hasSource) k.loseSource()
    k.start('a verification')
    await k.settled()
    const [check] = k.store.workerList(k.runId).filter(w => w.phase === 'verification')
    assert.equal(check?.status, hasSource ? 'complete' : 'failed', check?.outcome ?? '')
    if (!hasSource) assert.match(check?.outcome ?? '', /^This project has no source code\./)
    assert.equal(k.confirmed(), 0)
    assert.equal(k.app.requests, 0, 'it compares what is stored')
  }
})

// --- `kovo retest` ---

/** Retests the proof from the command line, over the source in `repo`. */
async function retest(t: TestContext, repo: string, at?: string) {
  const env = holdEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = await notesApp(t)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-intake-retest-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const origin = at ?? app.origin
  const accounts = ACCOUNTS.map(({ handle, tenant, role, token }) => ({
    ...{ handle, roleLabel: role, tenantRef: tenant, originAllowlist: [origin], secret: token },
    ...{ authKind: 'header' as const, headerName: 'X-Fixture-Session' },
  }))
  const personas = new Map(
    accounts.map(a => [a.handle, { ...a, id: a.handle, canaryMarkers: [] } as ResolvedPersona]),
  )
  const artifact = buildPersistedProveArtifact({
    ...{ proof: PROOF, receipt: { round1: { queryEvidence: 'wire_windows' } }, createdAt: 1 },
    ...{ targetOrigin: app.origin, personas: provePersonasOfGrant({ personas }) },
  })
  const file = (name: string, content: unknown) => {
    writeFileSync(join(dir, name), JSON.stringify(content), { mode: 0o600 })
    return join(dir, name)
  }
  const said: string[] = []
  const log = t.mock.method(console, 'log', (line: string) => void said.push(line))
  const error = t.mock.method(console, 'error', (line: string) => void said.push(line))
  const exit = await runRetestCli([
    ...['--artifact', file('finding.json', artifact), '--origin', origin, '--repo', repo],
    ...['--personas', file('personas.json', { version: 1, personas: accounts }), '--json'],
  ])
  for (const method of [log, error]) method.mock.restore()
  const { status, reasonCode } = JSON.parse(said.at(-1) ?? '') as Record<string, unknown>
  return { exit, status, reasonCode, said: said.join('\n'), requests: app.requests }
}

test('a retest sends nothing outside the labs or without source, and names why', async t => {
  const empty = mkdtempSync(join(tmpdir(), 'kovo-intake-empty-'))
  t.after(() => rmSync(empty, { recursive: true, force: true }))
  for (const [repo, at, code, why] of [
    [SOURCE_REPO_DIR, OUTSIDE, 'retest_setup_error', 'Enter an allowed local-lab'],
    [empty, undefined, 'source_missing', `--repo ${empty}: Not started: the checkout of local/`],
    [join(empty, 'gone'), undefined, 'source_unreadable', 'Repository directory does not exist'],
  ] as const) {
    const { said, ...result } = await retest(t, repo, at)
    assert.deepEqual(result, { exit: 2, status: 'inconclusive', reasonCode: code, requests: 0 })
    assert.ok(said.includes(why), said)
  }
})

test('a fault of the throwaway store of a retest is not blamed on the source', async t => {
  const mkdir = fs.mkdirSync
  t.mock.method(fs, 'mkdirSync', (...args: Parameters<typeof mkdir>) => {
    if (/\/repos\/[^/]+\/local$/.test(String(args[0])))
      throw Object.assign(new Error('ENOSPC: no space left on device'), {
        ...{ code: 'ENOSPC', syscall: 'mkdir' },
      })
    return mkdir(...args)
  })
  syncBuiltinESMExports()
  const { said, ...result } = await retest(t, SOURCE_REPO_DIR).finally(() => {
    t.mock.restoreAll()
    syncBuiltinESMExports()
  })
  assert.deepEqual(result, {
    ...{ exit: 2, status: 'inconclusive', reasonCode: 'retest_setup_error', requests: 0 },
  })
  assert.match(said, /retest: ENOSPC: no space left on device/)
})

test('twin: a retest with source asks the app and reproduces the finding', async t => {
  const { said, requests, ...result } = await retest(t, SOURCE_REPO_DIR)
  assert.deepEqual(result, { exit: 1, status: 'reproduced', reasonCode: result.reasonCode }, said)
  assert.ok(requests > 0)
})
