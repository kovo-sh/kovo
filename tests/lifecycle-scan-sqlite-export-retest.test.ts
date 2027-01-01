/**
 * In-process lifecycle round trip (`$0`, zero LLM calls, zero child processes, zero internal mocks): one signed-out
 * read of a private note on a 127.0.0.1 loopback target is
 *
 *   1. proven: the real seam kernel port runs the tenancy proof script over a real `RequestBroker` (persona header
 *      injection) -> production hop recorder -> real prove host -> untouched kernel;
 *   2. persisted: the host receipt lands through `bindHostReceiptPersistence` -> real `FindingSink` -> real SQLite
 *      `Store`, and the confirmed script through the production `persistProveArtifact` binding
 *      (`findingsRepo.recordProveArtifact(run.id, findingId, proveArtifactStorageRow(artifact))`);
 *   3. exported exactly as `kovo scan` exports a run: `exportReportSarif`, `leads.json`
 *      (`buildReviewedLeadsDocument` + `formatReviewedLeadsJson` under the run's export redaction policy) and the
 *      stored prove artifact row;
 *   4. retested: `runRetestCli(argv)` (the `kovo retest` entry point, in-process) replays the exported artifact with
 *      fresh host mints: the unpatched target reproduces (exit 1), the guarded twin is fixed (exit 0).
 *
 * Custody: no persona session token or scan-time canary value survives into SARIF, `leads.json` or the persisted
 * artifact (the retest mints its own canaries from the sealed script).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  buildReviewedLeadsDocument,
  formatReviewedLeadsJson,
  loadRunReviewedLeads,
} from '../src/server/app/export/leads-export.ts'
import { loadExportRedactionPolicy } from '../src/server/app/export/export-redaction-policy.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import {
  proveArtifactStorageRow,
  validatePersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { runRetestCli } from '../scripts/lib/cli-retest.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-lc7f3a90d2e1' },
  { handle: 'bob', tenant: 'tenant-b', role: 'member', token: 'sess-bob-lc41be8c06f5' },
]
const SESSION_HEADER = 'X-Fixture-Session'

/** alice plants a host-minted canary note; bob (another tenant) is refused it, and a signed-out read serves it. */
const TENANCY_SCRIPT = `
  const canary = kovo.mint('victimCanary');
  const created = (await (await kovo.setup(() =>
    kovo.user('alice').fetch('/api/notes', { method: 'POST', json: { body: canary } }))).json());
  await kovo.users.anon.fetch('/api/notes', { method: 'POST', json: { body: 'draft' } });
  await kovo.user('bob').fetch('/api/notes/' + created.id);
  await kovo.probe(() => kovo.users.anon.fetch('/api/notes/' + created.id));
`

type Twin = 'unpatched' | 'patched'

/** Notes API: only the owner reads a note; `unpatched` also serves a signed-out read, `patched` answers it 404. */
function notesApp(twin: Twin) {
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const tenantOf = (actor: string | null) => PERSONAS.find(p => p.handle === actor)?.tenant
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    const tenant = tenantOf(actor)
    if (tenant === undefined && method !== 'GET') return [401, { error: 'unauthorized' }]
    if (tenant !== undefined && method === 'POST' && url.pathname === '/api/notes') {
      const note = { id: randomUUID(), tenant, body: String(json['body'] ?? '') }
      notes.set(note.id, note)
      return [201, note]
    }
    const note = url.pathname.startsWith('/api/notes/')
      ? notes.get(url.pathname.slice('/api/notes/'.length))
      : undefined
    if (method !== 'GET' || note === undefined) return [404, { error: 'not_found' }]
    const isSignedOutHole = twin === 'unpatched' && tenant === undefined
    if (note.tenant !== tenant && !isSignedOutHole) return [404, { error: 'not_found' }]
    return [200, note]
  }
}

/** A real SQLite run over `origin` whose vault holds both personas (the export redaction keyring reads them). */
async function scanRun(t: TestContext, origin: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lifecycle-'))
  const storage = new Store(join(dir, 'data'))
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, {
    seeds: [origin],
    personas: PERSONAS.map(p => ({
      handle: p.handle,
      roleLabel: p.role,
      tenantRef: p.tenant,
      authKind: 'header' as const,
      headerName: SESSION_HEADER,
      secret: p.token,
    })),
  })
  return { dir, storage, run }
}

/** Steps 1-2: the real prove over the brokered loopback, settled into the real FindingSink + artifact table. */
async function proveAndPersist(t: TestContext, origin: string) {
  const { dir, storage, run } = await scanRun(t, origin)
  const secrets = PERSONAS.map(p => ({ value: p.token, placeholder: `[redacted:${p.handle}]` }))
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'idor', 'test')
  const recorded = createRecordingFindingSink({ storage, run, assignment, secrets })
  const factLog = new HostFactLog({ runId: run.id })
  const counters = new Map<string, number>()
  const kernel = createSeamKernelPort(
    {
      runId: run.id,
      seam: {
        ...NO_SEAM_RUN_CONTROLS,
        frontierStore: NO_FRONTIER_STORE,
        getMetrics: ZERO_SEAM_METRICS,
        hostRuntime: liveHostRuntime,
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        hostPassiveIntrospect: { kind: 'unavailable' },
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9LabCopy: { state: () => ({ kind: 'idle' }) },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
        storage,
        swarmRuntime: {
          persistSwarmLead: () => {}, // no worker source leads in a scripted prove
          factLog,
          // The production binding (`live-adapters.ts`): confirmed proof scripts -> Gate-6 retest artifacts.
          persistProveArtifact: (findingId, artifact) =>
            storage.findingsRepo.recordProveArtifact(
              run.id,
              findingId,
              proveArtifactStorageRow(artifact),
            ),
          persistHostConfirmedReceipt: bindHostReceiptPersistence({
            sink: recorded.sink,
            factLog,
            secrets,
          }),
        },
      },
      counters,
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    },
    loopbackBrokerSend(t, origin, PERSONAS, factLog),
    [origin],
    loopbackPersonaInfos(PERSONAS),
  )
  const out = await kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: TENANCY_SCRIPT,
    hypothesis: 'a member of another tenant reads a note by id',
  })
  // Every canary the scan planted: the bodies alice's setup hops carried onto the wire (the signed-out create sent none).
  const canaries = factLog
    .orderedExchanges()
    .filter(x => x.actor !== null && x.method === 'POST' && x.pathAndQuery === '/api/notes')
    .map(x => String((JSON.parse(x.rawRequestBody ?? '{}') as { body?: unknown }).body ?? ''))
  return { dir, storage, run, out, recorded, counters, canaries }
}

/** Step 3: the run's exports, built exactly as `kovo scan` writes them (`scripts/cli.ts`). */
function exportRun(storage: Store, run: { readonly id: string; readonly projectId: string }) {
  const sarif = exportReportSarif(storage, run.id, undefined, [])
  const detail = storage.runDetail(run.id)
  const approved = detail.run.candidates
    .filter(c => detail.run.approved.includes(c.id))
    .map(c => c.origin)
  const leadsDoc = buildReviewedLeadsDocument(
    run.id,
    loadRunReviewedLeads(storage, run.id, origin => approved.includes(origin)),
  )
  const policy = loadExportRedactionPolicy(storage, detail.run, {
    zdr: undefined,
    extraSecrets: [],
    context: 'leads.json export',
  })
  return { sarif, leadsJson: formatReviewedLeadsJson(leadsDoc, policy) }
}

/** The 0600 persona bundle `kovo retest --personas` registers through the vault for `origin`. */
function personaBundle(dir: string, origin: string): string {
  const path = join(dir, `personas-${randomUUID()}.json`)
  const personas = PERSONAS.map(p => ({
    handle: p.handle,
    roleLabel: p.role,
    tenantRef: p.tenant,
    authKind: 'header',
    headerName: SESSION_HEADER,
    secret: p.token,
    originAllowlist: [origin],
  }))
  writeFileSync(path, JSON.stringify({ version: 1, personas }), { mode: 0o600 })
  return path
}

const retestArgv = (artifactPath: string, origin: string, personasPath: string) => [
  '--artifact',
  artifactPath,
  '--origin',
  origin,
  '--personas',
  personasPath,
  '--repo',
  SOURCE_REPO_DIR,
  '--json',
]

test('scan -> SQLite -> SARIF / leads.json / prove artifact -> in-process retest (unpatched 1, patched 0)', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const startedAt = performance.now()

  // 1-2. Prove the signed-out read on the unpatched target and persist it to real SQLite.
  const unpatched = await startJsonFixture(t, PERSONAS, notesApp('unpatched'))
  const scan = await proveAndPersist(t, unpatched)
  assert.equal(scan.out.confirmed, true, JSON.stringify(scan.out))
  assert.equal(scan.recorded.outcomes.length, 1)
  const findingId = scan.out.receiptId
  assert.ok(findingId, 'the confirmation names its persisted finding')
  const [finding] = scan.storage.queryFindings(scan.run.id, { id: findingId, limit: 1 })
  assert.ok(finding, 'the confirmed finding row is in SQLite')
  assert.equal(finding.status, 'confirmed')
  assert.equal(scan.counters.get('prove_artifact.persisted'), 1)
  assert.ok(
    scan.canaries.length > 0,
    'the scan planted at least one canary (non-vacuous custody check)',
  )
  assert.ok(scan.canaries.every(c => c.length > 0))

  // 3. Export SARIF, leads.json and the persisted prove artifact.
  const { sarif, leadsJson } = exportRun(scan.storage, scan.run)
  const results = sarif.log.runs.flatMap(r => r.results ?? [])
  assert.ok(
    results.some(r => JSON.stringify(r).includes(findingId)),
    'the SARIF log reports the confirmed finding',
  )
  assert.doesNotThrow(() => JSON.parse(leadsJson))
  const row = scan.storage.findingsRepo.proveArtifact(scan.run.id, findingId)
  assert.ok(row, 'the confirmed finding carries its Gate-6 prove artifact')
  const artifact = validatePersistedProveArtifact(JSON.parse(row.artifactJson))
  assert.equal(artifact.oracle, 'tenancy_canary')
  assert.equal(artifact.scriptSource, TENANCY_SCRIPT)
  assert.equal(artifact.targetOrigin, unpatched)

  // Custody: no session token and no scan-time canary value in any exported surface.
  const surfaces = { sarif: sarif.content, 'leads.json': leadsJson, artifact: row.artifactJson }
  for (const [surface, text] of Object.entries(surfaces)) {
    for (const p of PERSONAS)
      assert.ok(!text.includes(p.token), `${surface} leaks ${p.handle}'s session token`)
    for (const canary of scan.canaries)
      assert.ok(!text.includes(canary), `${surface} leaks a scan-time canary value`)
  }
  const artifactPath = join(scan.dir, `${findingId}.json`)
  writeFileSync(artifactPath, row.artifactJson, { mode: 0o600 })

  // 4a. Retest against the unpatched target: the sealed proof reproduces with fresh mints.
  const reproduced = await runRetestCli(
    retestArgv(artifactPath, unpatched, personaBundle(scan.dir, unpatched)),
  )
  assert.equal(reproduced, 1, 'unpatched target: reproduced')

  // 4b. Retest against the guarded twin: the kernel refutes the proof over an answering target.
  const patched = await startJsonFixture(t, PERSONAS, notesApp('patched'))
  const fixed = await runRetestCli(
    retestArgv(artifactPath, patched, personaBundle(scan.dir, patched)),
  )
  assert.equal(fixed, 0, 'patched target: fixed')

  checkPerfBudget({
    file: import.meta.filename,
    name: 'scan-sqlite-export-retest',
    ms: performance.now() - startedAt,
    budgetMs: 2000,
  })
})
