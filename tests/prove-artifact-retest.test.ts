/**
 * Persisted prove artifact -> `retestProveScript` -> pure Gate-6 baseline decision (real-process loopback, < 5s).
 *
 * A `query_differential` proof script is confirmed through the real seam kernel port (real `CodingProveHost`, real
 * broker send to a 127.0.0.1 target); its `PersistedProveArtifact` lands in the run's SQLite next to a historical
 * finding that has none. The artifact is then re-executed with fresh host mints: `reproduced` on the vulnerable
 * handler, `fixed` after the handler is patched in memory. The host-confirmed receipt persists directly through the
 * run's FindingSink (`bindHostReceiptPersistence` over the seam fact log); only the sink's row write is stubbed and
 * `verifyFinding` is never reached.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import {
  createSeamKernelPort,
  type SeamProveSend,
} from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { evaluateGate6BaselineDecision } from '../src/server/remediation/patch-workflow-gate6-baseline.ts'
import { Store } from '../src/server/store.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
  type PersistedProveArtifact,
  validatePersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { NO_ROLE_DENIAL_WITNESSES } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import {
  ProveHttpTransportError,
  settlementTransportRejection,
} from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { disposeRunVaultPoolSlots } from '../src/server/verify/coding-prove/prove-disposable-pool.ts'
import type { ProveExchangeCustodyStamps } from '../src/server/verify/coding-prove/prove-exchange-custody.ts'
import {
  retestProveScript,
  type RetestProveScriptDeps,
} from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Script body only routes host-minted handles; the host owns every operand value.
const PROOF_SCRIPT = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  await kovo.control('baseline', () => kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(bp.base)));
  await kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(bp.trueArm));
  await kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(bp.falseArm));
`

async function loopbackTarget(t: test.TestContext) {
  const state = { patched: false, seen: [] as string[] }
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost')
    if (url.pathname !== '/rows') return void res.writeHead(404).end()
    const raw = url.searchParams.get('id') ?? ''
    state.seen.push(raw)
    // Vulnerable: the filter evaluates an equality embedded in the parameter. Patched: the id is a bound literal.
    const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
    const matches = state.patched ? raw === '1' : !eq || Number(eq[1]) === Number(eq[2])
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] }))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => srv.close(() => resolve())))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  return { origin: `http://127.0.0.1:${addr.port}`, state }
}

type SentPairArm = Extract<
  ProveExchangeCustodyStamps,
  { hostBooleanPair: unknown }
>['hostBooleanPair']

/** The `true` arm text of each distinct host mint, in the order the mints were first sent. */
const pairTextsOf = (sent: readonly SentPairArm[]): string[] => [
  ...new Map(sent.map(s => [s.challengeId, s.trueValue])).values(),
]

/**
 * The confirming phase's mints that `later` replays. `ids`: a host mint identity (random UUID) seen in both phases.
 * `runs`: two consecutive pair texts of `earlier` sent consecutively again, i.e. stored values re-issued under new
 * identities. One pair text is one of only 81,000, so a single repeat is chance (about 2% per run of this test) and is
 * not reported; a consecutive two-pair repeat by chance is about 2 in 10 million.
 */
function replayedMints(earlier: readonly SentPairArm[], later: readonly SentPairArm[]) {
  const ids = new Set(earlier.map(s => s.challengeId))
  const runsOf = (sent: readonly SentPairArm[]) =>
    pairTextsOf(sent).flatMap((text, i, all) => (i === 0 ? [] : [`${all[i - 1]} | ${text}`]))
  const runs = new Set(runsOf(earlier))
  return {
    ids: [...new Set(later.map(s => s.challengeId))].filter(id => ids.has(id)),
    runs: runsOf(later).filter(run => runs.has(run)),
  }
}

function upsertConfirmedFinding(
  storage: Store,
  runId: string,
  origin: string,
  title: string,
): string {
  const run = storage.run(runId)
  const id = randomUUID()
  storage.upsertFindingRecord({
    runId,
    assetId: origin,
    goalRevision: run.goalRevision,
    findingId: id,
    checkId: 'hsts',
    caseId: `case-${id}`,
    findingKind: 'baseline_check',
    sourceOrigins: [origin],
    verificationTier: 'baseline_confirmed',
    verificationClass: 'runtime_confirmed',
    finding: {
      id,
      origin,
      title,
      status: 'confirmed',
      severity: 'low',
      reason: title,
      remediation: 'n/a',
      evidenceIds: [],
      scopeRevision: run.scopeRevision,
      findingKind: 'baseline_check',
      verificationTier: 'baseline_confirmed',
    },
  })
  return id
}

test('confirmed proof script persists its artifact, retests reproduced -> fixed with fresh mints', async t => {
  const target = await loopbackTarget(t)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-c42-artifact-'))
  const dataDir = join(dir, 'data')
  let storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage, {
    seeds: [target.origin],
    environment: 'local-lab',
  })
  const legacyId = upsertConfirmedFinding(storage, runId, target.origin, 'Historical finding')

  const rt = await createSeamScanRuntime({ target: target.origin })
  t.after(() => rt.dispose())
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1) =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  let sinkFindingId: string | null = null
  const sunk: ConfirmedOutcome[] = []
  // The seam fact log: every broker hop is recorded under its broker exchange id with its host custody stamp.
  const factLog = createHostFactLog()
  const confirmSent: SentPairArm[] = []
  const proveSend: SeamProveSend = async (persona, req, _signal, custody) => {
    const res = await rt.broker.send(persona, req)
    const exchangeId = res.headers['x-kovo-exchange-id']
    assert.ok(exchangeId, 'the broker assigns an exchange id')
    const url = new URL(req.url, target.origin)
    const wire = {
      exchangeId,
      origin: url.origin,
      method: req.method,
      pathAndQuery: `${url.pathname}${url.search}`,
    }
    const stamps = custody?.({ ...wire, requestBody: req.body ?? null })
    if (stamps && 'hostBooleanPair' in stamps) confirmSent.push(stamps.hostBooleanPair)
    factLog.recordExchange({
      ...stamps,
      ...wire,
      status: res.status,
      rawResponseBody: res.body,
      actor: persona,
    })
    return res
  }
  const kernel = createSeamKernelPort(
    {
      runId,
      counters: new Map(),
      bump,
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
        storage: {
          event() {},
          recordProofAttempt: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {}, // no durable run board in this harness
          factLog,
          // The run's FindingSink: persists a confirmed finding row and reports its id.
          persistHostConfirmedReceipt: bindHostReceiptPersistence({
            sink: {
              confirm: outcome => {
                sunk.push(outcome)
                sinkFindingId = upsertConfirmedFinding(
                  storage,
                  runId,
                  target.origin,
                  `Confirmed ${outcome.vulnClass}`,
                )
                return { findingId: sinkFindingId, created: true }
              },
              confirmedPersisted: 0,
            },
            factLog,
            secrets: [],
          }),
          // Production wiring (live-adapters.ts): the run's findings repo sidecar table.
          persistProveArtifact: (findingId, artifact) =>
            storage.findingsRepo.recordProveArtifact(
              runId,
              findingId,
              proveArtifactStorageRow(artifact),
            ),
        },
      },
    },
    proveSend,
    [target.origin],
    rt.personas.map(p => ({ ...p, routingHeaders: {} })),
  )

  const confirmed = await kernel.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: PROOF_SCRIPT,
    hypothesis: 'numeric filter evaluates an embedded equality',
  })
  assert.equal(confirmed.confirmed, true, JSON.stringify(confirmed))
  assert.ok(sinkFindingId)
  assert.equal(confirmed.receiptId, sinkFindingId)
  assert.deepEqual(
    sunk.map(c => c.vulnClass),
    ['sqli_boolean'],
    'persisted once under the host-settled class',
  )
  assert.equal(counters.get('prove_artifact.persisted'), 1)
  const confirmMints = target.state.seen.filter(v => v !== '1')
  assert.ok(confirmMints.length >= 4)

  // Reopen the data dir: schema verification still passes with the sidecar table, legacy rows load cleanly.
  storage.close()
  storage = new Store(dataDir)
  assert.equal(storage.findingsRepo.proveArtifact(runId, legacyId), null)
  const row = storage.findingsRepo.proveArtifact(runId, sinkFindingId)
  assert.ok(row)
  assert.equal(row.version, 2)
  const artifact = validatePersistedProveArtifact(JSON.parse(row.artifactJson))
  assert.equal(artifact.oracle, 'query_differential')
  assert.equal(artifact.mode, 'sqli_boolean')
  assert.equal(artifact.scriptSource, PROOF_SCRIPT)
  assert.equal(
    artifact.replay,
    'sealed',
    'a credential-free script persists verbatim and replayable',
  )
  assert.equal(
    artifact.queryEvidence,
    'wire_windows',
    'the seam records what confirmed the finding',
  )
  assert.equal(artifact.targetOrigin, target.origin)
  assert.ok(artifact.mintSpecs.length > 0)
  assert.ok(artifact.mintSpecs.every(s => s.mintKinds.includes('booleanPair')))
  // No minted value of the confirming rounds is ever persisted.
  for (const minted of confirmMints) assert.equal(row.artifactJson.includes(minted), false)

  // The retest's hops, observed through the same host custody stamper as the confirming ones.
  const retestSent: SentPairArm[] = []
  const retestSend: RetestProveScriptDeps['send'] = async (persona, req, _signal, custody) => {
    const res = await rt.broker.send(persona, req)
    const exchangeId = res.headers['x-kovo-exchange-id']
    assert.ok(exchangeId, 'the broker assigns an exchange id')
    const { origin, pathname, search } = new URL(req.url, target.origin)
    const stamps = custody?.({
      ...{ exchangeId, origin, method: req.method, pathAndQuery: `${pathname}${search}` },
      requestBody: req.body ?? null,
    })
    if (stamps && 'hostBooleanPair' in stamps) retestSent.push(stamps.hostBooleanPair)
    return res
  }
  const deps = {
    ...proveHostTestPorts(),
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    runId,
    send: retestSend,
    personas: rt.personas.map(p => ({ ...p, routingHeaders: {} })),
    onCounter: bump,
    positiveControl: { kind: 'none', reason: 'test_no_unpatched_baseline' } as const,
  }
  const reproduced = await retestProveScript(artifact, deps)
  assert.equal(reproduced.verdict, 'reproduced', JSON.stringify(reproduced))
  const retestMints = target.state.seen.filter(v => v !== '1').slice(confirmMints.length)
  assert.ok(retestMints.length >= 4)
  // Every minted value on either phase's wire has a host mint identity, so no replayed value escapes the comparison.
  const armTexts = (sent: readonly SentPairArm[]) =>
    sent.filter(s => s.arm !== 'baseline').map(s => s.mintedValue)
  assert.deepEqual(armTexts(confirmSent).sort(), [...confirmMints].sort())
  assert.deepEqual(armTexts(retestSent).sort(), [...retestMints].sort())
  assert.deepEqual(
    replayedMints(confirmSent, retestSent),
    { ids: [], runs: [] },
    'retest mints fresh values',
  )
  // The comparison sees a replay: of one stored mint, and of one round's values under new identities.
  const oneMint = confirmSent.filter(s => s.challengeId === confirmSent[0]!.challengeId)
  assert.equal(replayedMints(confirmSent, [...retestSent, ...oneMint]).ids.length, 1)
  const oneRound = confirmSent
    .slice(0, confirmSent.length / 2)
    .map(s => ({ ...s, challengeId: `reissued-${s.challengeId}` }))
  const reissued = replayedMints(confirmSent, [...retestSent, ...oneRound])
  assert.deepEqual(reissued.ids, [])
  assert.equal(reissued.runs.length, pairTextsOf(oneRound).length - 1)

  target.state.patched = true
  const fixed = await retestProveScript(artifact, deps)
  assert.equal(fixed.verdict, 'fixed', JSON.stringify(fixed))
  assert.equal(fixed.settled?.confirmed, false)
  assert.equal(fixed.reasonCode, 'kernel_refuted:true_not_baseline_equivalent')
  assert.equal(counters.get('retest.prove_script.settled'), 2)

  // The same refutation is `fixed` for a journal-confirmed or legacy (unmarked) SQL finding only behind the control.
  const { queryEvidence: _recorded, ...unmarked } = artifact
  const legacy = validatePersistedProveArtifact(unmarked)
  assert.equal(legacy.queryEvidence, 'unrecorded')
  for (const a of [legacy, { ...artifact, queryEvidence: 'statement_journal' as const }]) {
    const open = await retestProveScript(a, { ...deps, runId: `${runId}-${a.queryEvidence}` })
    assert.deepEqual(
      [open.verdict, open.reasonCode],
      ['inconclusive', 'retest_statement_journal_unavailable'],
    )
    const controlled = await retestProveScript(a, {
      ...deps,
      runId: `${runId}-${a.queryEvidence}-control`,
      positiveControl: { kind: 'unpatched_reproduced', reasonCode: 'prove_script_reproduced' },
    })
    assert.equal(controlled.verdict, 'fixed', controlled.reasonCode)
  }

  // Fail closed: a tampered script seal or drifted persona binding is inconclusive, never `fixed`.
  const tampered = { ...artifact, scriptSource: `${artifact.scriptSource}\n// edited` }
  const sealed = await retestProveScript(tampered, deps)
  assert.deepEqual(
    [sealed.verdict, sealed.reasonCode],
    ['inconclusive', 'prove_artifact_script_seal_mismatch'],
  )
  const drifted: PersistedProveArtifact = {
    ...artifact,
    roleBindings: {
      ...artifact.roleBindings,
      personas: [{ id: 'ghost', tenant: 't1', role: 'admin', authenticated: true }],
    },
  }
  const drift = await retestProveScript(drifted, deps)
  assert.deepEqual([drift.verdict, drift.reasonCode], ['inconclusive', 'role_binding_drift'])
  // DJ-GFT S2: a persona reparented since confirmation (vault `parentTenantRef` changed) is drift too.
  const reparented: PersistedProveArtifact = validatePersistedProveArtifact({
    ...artifact,
    roleBindings: {
      ...artifact.roleBindings,
      personas: artifact.roleBindings.personas.map((b, i) =>
        i === 0 ? { ...b, parentTenant: 'hq-z' } : b,
      ),
    },
  })
  assert.equal(reparented.roleBindings.personas[0]?.parentTenant, 'hq-z', 'the binding round-trips')
  const reparentDrift = await retestProveScript(reparented, deps)
  assert.deepEqual(
    [reparentDrift.verdict, reparentDrift.reasonCode],
    ['inconclusive', 'role_binding_drift'],
  )

  // pmr-586b7ec0bf3b: a run with one vault pool persona. The script never reads `kovo.users.disposableUser`, so no round
  // of any retest drains the pool: the retests settle on the kernel verdict, never `retest_disposable_pool_exhausted`.
  const poolRunId = `${runId}-pool`
  const poolDeps = {
    ...deps,
    runId: poolRunId,
    personas: [
      ...deps.personas,
      { ...deps.personas[0]!, id: 'pool-1', lifecycle: 'round_owned_disposable' as const },
    ],
  }
  const vaultCountersFrom = counters.size
  const poolFixed = await retestProveScript(artifact, poolDeps)
  assert.deepEqual([poolFixed.verdict, poolFixed.reasonCode], ['fixed', fixed.reasonCode])
  target.state.patched = false
  const poolReproduced = await retestProveScript(artifact, poolDeps)
  assert.equal(poolReproduced.verdict, 'reproduced', JSON.stringify(poolReproduced))
  assert.deepEqual(
    [...counters.keys()]
      .slice(vaultCountersFrom)
      .filter(c => c.startsWith('coding_prove.disposable.vault_')),
    [],
    'no pool slot allocated, retired or found empty without a disposableUser read',
  )
  disposeRunVaultPoolSlots(poolRunId)
})

test('Gate-4/6 baseline decision truth table: before/after replay decides caller compatibility', () => {
  const d = (
    retestVerdict: 'reproduced' | 'fixed' | 'inconclusive',
    observed: boolean,
    before: boolean,
    after: boolean,
  ) =>
    evaluateGate6BaselineDecision({
      retestVerdict,
      baselineObserved: observed,
      baselineHealthyBefore: before,
      baselineHealthy: after,
      baselineAfterProbeError: false,
    })
  // healthy -> healthy: fixed, caller-compatible
  assert.deepEqual(d('fixed', true, true, true), {
    outcome: 'fixed',
    dynamicRetestVerdict: 'fixed',
    gatePassed: true,
    reasonCode: 'fixed_baseline_healthy',
    callerCompatibility: 'attacker_only',
  })
  // missing baseline: never pass Gate 6 on an unproven baseline, Gate 4 undecided
  assert.deepEqual(d('fixed', false, false, false), {
    outcome: 'withheld',
    dynamicRetestVerdict: 'skipped',
    gatePassed: false,
    reasonCode: 'baseline_missing',
    callerCompatibility: null,
  })
  // healthy -> unhealthy: the patch breaks legitimate callers
  assert.deepEqual(d('fixed', true, true, false), {
    outcome: 'rejected',
    dynamicRetestVerdict: 'skipped',
    gatePassed: false,
    reasonCode: 'baseline_regressed',
    callerCompatibility: 'breaks_callers',
  })
  // unhealthy BEFORE the patch: environment drift, never blamed on the patch
  assert.deepEqual(d('fixed', true, false, false), {
    outcome: 'withheld',
    dynamicRetestVerdict: 'skipped',
    gatePassed: false,
    reasonCode: 'baseline_precondition_changed',
    callerCompatibility: null,
  })
  for (const [observed, before, after] of [
    [true, true, true],
    [true, true, false],
    [false, false, false],
  ] as const) {
    assert.equal(d('reproduced', observed, before, after).outcome, 'rejected')
    assert.equal(d('reproduced', observed, before, after).dynamicRetestVerdict, 'reproduced')
    assert.equal(d('inconclusive', observed, before, after).gatePassed, false)
  }
  assert.equal(d('inconclusive', true, true, true).outcome, 'withheld')
  assert.equal(d('inconclusive', false, false, false).outcome, 'withheld')
  // A caller-breaking patch that also breaks the retest's control is still a Gate-4 rejection, never masked as drift.
  assert.deepEqual(d('inconclusive', true, true, false), {
    outcome: 'rejected',
    dynamicRetestVerdict: 'skipped',
    gatePassed: false,
    reasonCode: 'baseline_regressed',
    callerCompatibility: 'breaks_callers',
  })
  assert.equal(d('reproduced', true, true, false).callerCompatibility, 'breaks_callers')
})

/** Notes API: only the owner reads a note; `vulnerable` also serves a signed-out read; `setupStatus` breaks the create. */
async function tenantNotesTarget(t: test.TestContext) {
  const state = { mode: 'vulnerable' as 'vulnerable' | 'clean', setupStatus: 201 }
  const sessions: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const json = (res: ServerResponse, status: number, value: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  }
  const handle = (req: IncomingMessage, res: ServerResponse, body: string) => {
    const tenant = sessions[String(req.headers['x-session'] ?? '')]
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (!tenant && req.method !== 'GET') return json(res, 401, { error: 'unauthorized' })
    if (tenant && url.pathname === '/api/notes' && req.method === 'POST') {
      if (state.setupStatus !== 201) return json(res, state.setupStatus, { error: 'unavailable' })
      const note = { id: randomUUID(), tenant, body: String(JSON.parse(body || '{}').body ?? '') }
      notes.set(note.id, note)
      return json(res, 201, note)
    }
    const m = /^\/api\/notes\/([^/]+)$/.exec(url.pathname)
    const note = m ? notes.get(m[1]!) : undefined
    if (!note) return json(res, 404, { error: 'not_found' })
    const isHole = state.mode === 'vulnerable' && !tenant
    if (!isHole && note.tenant !== tenant) return json(res, 403, { error: 'forbidden' })
    return json(res, 200, note)
  }
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => handle(req, res, body))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => srv.close(() => resolve())))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  return { origin: `http://127.0.0.1:${addr.port}`, state }
}

const TENANCY_SCRIPT = `
  const canary = kovo.mint('victimCanary');
  const created = (await (await kovo.setup(() =>
    kovo.user('org_a').fetch('/api/notes', { method: 'POST', json: { body: canary } }))).json());
  await kovo.users.anon.fetch('/api/notes', { method: 'POST', json: { body: 'draft' } });
  await kovo.user('org_b').fetch('/api/notes/' + created.id);
  await kovo.probe(() => kovo.users.anon.fetch('/api/notes/' + created.id));
`

test('retest: a 503 victim setup settles inconclusive (glue), never `fixed`; clean twin still refutes', async t => {
  const target = await tenantNotesTarget(t)
  const rt = await createSeamScanRuntime({
    target: target.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  t.after(() => rt.dispose())
  const artifact = buildPersistedProveArtifact({
    proof: { oracle: 'tenancy_canary', mode: 'read', script: TENANCY_SCRIPT, hypothesis: 'idor' },
    targetOrigin: target.origin,
    personas: rt.personas.map(p => ({ ...p, routingHeaders: {} })),
    createdAt: 1,
  })
  const deps = {
    ...proveHostTestPorts(),
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    runId: 'run-retest-setup-503',
    send: rt.broker.send,
    personas: rt.personas.map(p => ({ ...p, routingHeaders: {} })),
    positiveControl: { kind: 'none', reason: 'test_no_unpatched_baseline' } as const,
  }
  const reproduced = await retestProveScript(artifact, deps)
  assert.equal(reproduced.verdict, 'reproduced', JSON.stringify(reproduced))

  // The target is now "patched" AND the setup hop is down: the kernel never judges the probe.
  target.state.mode = 'clean'
  target.state.setupStatus = 503
  const broken = await retestProveScript(artifact, deps)
  assert.equal(broken.settled?.reasonCode, 'setup_rejected_non2xx', JSON.stringify(broken))
  assert.deepEqual([broken.verdict, broken.reasonCode], ['inconclusive', 'retest_rejected_glue'])

  // Clean twin with a healthy setup: a genuine kernel refutation is still `fixed` (the guard is not over-broad).
  target.state.setupStatus = 201
  const fixed = await retestProveScript(artifact, deps)
  assert.equal(fixed.verdict, 'fixed', JSON.stringify(fixed))
  assert.equal(fixed.settled?.confirmed, false)
  assert.equal(fixed.reasonCode, 'kernel_refuted:probe_not_ok_or_empty_data')
})

test('retest: a formatted slug seed artifact reproduces on fresh mints, then is `fixed` on the clean twin', async t => {
  const target = await tenantNotesTarget(t)
  const rt = await createSeamScanRuntime({
    target: target.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  t.after(() => rt.dispose())
  const script = TENANCY_SCRIPT.replace(
    "kovo.mint('victimCanary')",
    "kovo.mint('victimCanary', { format: 'slug' })",
  )
  assert.notEqual(script, TENANCY_SCRIPT)
  const artifact = buildPersistedProveArtifact({
    proof: { oracle: 'tenancy_canary', mode: 'read', script, hypothesis: 'idor' },
    targetOrigin: target.origin,
    personas: rt.personas.map(p => ({ ...p, routingHeaders: {} })),
    createdAt: 1,
  })
  const deps = {
    ...proveHostTestPorts(),
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    runId: 'run-retest-formatted-slug',
    send: rt.broker.send,
    personas: rt.personas.map(p => ({ ...p, routingHeaders: {} })),
    positiveControl: { kind: 'none', reason: 'test_no_unpatched_baseline' } as const,
  }
  const reproduced = await retestProveScript(artifact, deps)
  assert.equal(reproduced.verdict, 'reproduced', JSON.stringify(reproduced))
  target.state.mode = 'clean'
  const fixed = await retestProveScript(artifact, deps)
  assert.equal(fixed.verdict, 'fixed', JSON.stringify(fixed))
  assert.equal(fixed.reasonCode, 'kernel_refuted:probe_not_ok_or_empty_data')
})

test('every prove-host setup / canary-plumbing / transport settlement code is glue, never a refutation', () => {
  const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
    exchangeId: 'x',
    seq: 1,
    origin: 'http://o',
    method: 'POST',
    path: '/api/notes',
    pathAndQuery: '/api/notes',
    query: {},
    rawRequestUrl: '/api/notes',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 201,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'anonymous',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
    ...over,
  })
  const owner = { actorPersona: 'org_a', actorTenant: 't-a', credentialFingerprint: 'fa' }
  const seed: ProveCanaryMint[] = [{ handle: 'h1', kind: 'victimCanary', plaintext: 'p1' }]
  // A uuid (below the 128-bit seed bar) is the one formatted mint write mode never binds (CFVC).
  const uuid = '3f9a1c7e-5b2d-4086-a1e9-c3b75d20f4e8'
  const slug: ProveCanaryMint[] = [
    { handle: uuid, kind: 'victimCanary', plaintext: uuid, format: 'uuid' },
  ]
  const prgSetup = ex({
    ...owner,
    roleTag: 'victimSetup',
    method: 'POST',
    status: 303,
    responseHeaders: { location: '/n/created-1' },
    usedHandles: ['h1'],
  })
  const rows: ReadonlyArray<readonly [ProveCanaryMint[], RecordedProveExchange[]]> = [
    [seed, [ex({ ...owner, roleTag: 'victimSetup', status: 503, usedHandles: ['h1'] })]],
    [seed, [ex({ ...owner, roleTag: 'victimSetup', status: 429, usedHandles: ['h1'] })]],
    [seed, [prgSetup]],
    [seed, [ex({})]],
    [seed, [ex({ usedHandles: ['h1'] })]],
    [seed, [ex({ actorPersona: 'svc', credentialFingerprint: 'fs', usedHandles: ['h1'] })]],
    [slug, [ex({ ...owner, usedHandles: [uuid] })]],
    [[], [ex({ ...owner })]],
  ]
  const codes: string[] = rows.map(([c, e]) => missingOwnerCanaryDiagnostic(c, e).reasonCode)
  codes.push(
    settlementTransportRejection(
      new ProveHttpTransportError('reset', 'ECONNRESET'),
      '/x',
      undefined,
    ).reasonCode,
  )
  assert.deepEqual([...new Set(codes)].sort(), [
    'missing_host_victim_canary',
    'settlement_transport_error',
    'setup_prg_readback_missing',
    'setup_rejected_non2xx',
    'victim_canary_handle_not_transmitted',
    'victim_canary_not_owner_sent',
    'victim_owner_not_tenant_attributed',
  ])
  for (const code of codes) {
    assert.equal(classifyKernelRejectCode(code), 'glue', code)
    assert.equal(isKernelRefutation(code), false, code)
  }
  // Unknown codes are inconclusive (never a lead, never a refutation), so a retest never reads them as `fixed`.
  assert.equal(classifyKernelRejectCode('definitely_not_a_kernel_code'), 'inconclusive')
  assert.equal(isKernelRefutation('definitely_not_a_kernel_code'), false)
  assert.equal(isKernelRefutation('oob_no_connection_hit'), true)
})
