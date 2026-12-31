/**
 * C3-P1 (Council 3 Phase 1): S6 redacted request bodies + Kernel-Input Snapshots (KIS) + offline counterfactual
 * kernel diffing + `scripts/kovo-why.ts`.
 *
 * Every counterfactual verdict here comes from the REAL, unchanged kernel (`flow-canary`, `tenancy-canary`);
 * the TP fixtures are recorded exchanges, degraded one host capability at a time
 * so the solver must rediscover exactly that capability (single edits) or the minimal pair.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { newRun } from '../src/domain.ts'
import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryInput,
  type FlowCanaryMint,
} from '../src/server/kernel/index.ts'
import { collectDirectArtifactIdsForRun, collectProtectedEvidenceIdsForRun } from '../src/server/evidence-citations.ts'
import { Store } from '../src/server/store.ts'
import {
  analyzeCounterfactuals, applyCounterfactualEdits, COUNTERFACTUAL_EDITS, evaluateSnapshot, rejectTuplesFromSnapshots,
  type CounterfactualEdit, type CounterfactualStats, type CounterfactualUnlockSummary,
} from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
  type KisPersona,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { TENANCY_CANARY, TENANCY_PEER_SECRET, tenancySnapshot } from './helpers/tenancy-kis-fixture.ts'
import { main as kovoWhyMain, safeOpId, type KovoWhyReport } from '../scripts/kovo-why.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'http://127.0.0.1:4410'
/** Store-harness project seed (local-lab IP origins need KOVO_ALLOW_LOCAL_LAB; keep this suite env-free). */
const STORE_ORIGIN = 'https://app.kis-fixture.example'

// Flow-canary: host-minted tenancy seed flows victim (org-a) -> cross-tenant probe (org-b); anon replay denied.
const FLOW_CANARY = 'Qx7Zk2Vb9Wm4Np8Rt3Ys'
const PROBE_SESSION_COOKIE = 'sid=mallory-session-0b7d1e'
function flowInput(mut: { probeCookie?: boolean; probeTenant?: null } = {}): FlowCanaryInput {
  const fact = (f: Omit<FlowCanaryFact, 'requestHeaderBytes'> & { headers: string }): FlowCanaryFact => {
    const { headers, ...rest } = f
    return { ...rest, requestHeaderBytes: headers }
  }
  const factLog: FlowCanaryFact[] = [
    fact({ exchangeId: 'seed', seq: 2, principalId: 'alice', tenantId: 'org-a', status: 201, origin: 'http://127.0.0.1:4400', requestTarget: 'POST /api/notes',
      headers: 'content-type: application/json', requestBytes: `{"body":"${FLOW_CANARY}"}`, responseBytes: '{"id":"n1"}' }),
    fact({ exchangeId: 'probe', seq: 3, principalId: 'mallory', tenantId: 'probeTenant' in mut ? null : 'org-b', status: 200,
      origin: 'http://127.0.0.1:4400',
      requestTarget: 'GET /api/notes/n1', headers: `accept: application/json${mut.probeCookie ? `\r\ncookie: ${PROBE_SESSION_COOKIE}` : ''}`,
      requestBytes: '', responseBytes: `{"id":"n1","body":"${FLOW_CANARY}"}` }),
    fact({ exchangeId: 'anon', seq: 4, principalId: 'anon', tenantId: null, isAnonymous: true, status: 401, origin: 'http://127.0.0.1:4400', requestTarget: 'GET /api/notes/n1',
      headers: 'accept: application/json', requestBytes: '', responseBytes: '{"error":"authentication_required"}' }),
  ]
  return {
    canary: FLOW_CANARY, factLog, seedExchangeId: 'seed', probeExchangeId: 'probe', anonControlExchangeId: 'anon',
    mintLedger: new Map([[FLOW_CANARY, { value: FLOW_CANARY, purpose: 'tenancy_seed', ownerPrincipalId: 'alice', ownerTenantId: 'org-a', seq: 1 }]]),
  }
}
const FLOW_PERSONAS: KisPersona[] = [{ handle: 'alice', tenantRef: 'org-a', role: 'owner' }, { handle: 'mallory', tenantRef: 'org-b', role: 'owner' }]
/** A persisted `flow_canary` capsule (historic producer shape; `hydrateFlowCanaryInput` is its inverse). */
function flowSnapshot(mut: Parameters<typeof flowInput>[0] = {}): KernelInputSnapshotV1 {
  const input = flowInput(mut)
  const v = evaluateFlowCanary(input)
  const facts: KisFact[] = (input.factLog as FlowCanaryFact[]).map(f => {
    const [method, path] = f.requestTarget.split(' ') as [string, string]
    const headerText = String(f.requestHeaderBytes)
    const requestHeaders = Object.fromEntries(headerText.split('\r\n').map(l => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 2)]))
    return {
      exchangeId: f.exchangeId, seq: f.seq, origin: f.origin, method, path, requestHeaders, requestBody: String(f.requestBytes),
      status: f.status, responseBody: String(f.responseBytes), actorPersona: f.principalId, actorTenant: f.tenantId,
      ...(f.isAnonymous !== undefined ? { isAnonymous: f.isAnonymous } : {}),
    }
  })
  const canaries = [...(input.mintLedger as Map<string, FlowCanaryMint>).values()].map(m => ({
    value: m.value, purpose: m.purpose, ownerPersona: m.ownerPrincipalId, ownerTenant: m.ownerTenantId ?? null,
    mintedInExchangeId: null, mintedSeq: m.seq,
  }))
  return {
    schemaVersion: 1, oracle: 'flow_canary', opId: 'GET /api/notes/:id', outcome: v.confirmed ? 'confirmed' : 'rejected',
    reasonCode: v.confirmed ? null : v.reasonCode, failedStage: v.missingFact, facts,
    personas: [...FLOW_PERSONAS, { handle: 'anon', tenantRef: null, role: null }], canaries, policyPremise: null,
    claims: {
      probe: input.probeExchangeId, anchor: input.seedExchangeId, anonControls: [input.anonControlExchangeId], controls: [],
      transcript: facts.map(f => f.exchangeId), victimCanary: input.canary,
    },
    verdict: { confirmed: v.confirmed, reasonCode: v.reasonCode, rejectedBy: v.rejectedBy, reason: v.reason, missingFact: v.missingFact },
  }
}

/** Persist -> reload exactly as kovo-why sees it (sanitized JSON). */
const viaJson = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => parseKernelInputSnapshot(JSON.stringify(sanitizeKernelInputSnapshot(s)))!
const key = (u: CounterfactualUnlockSummary): string => u.editSet.join('+')
function analyzeWithStats(snaps: readonly KernelInputSnapshotV1[]): CounterfactualStats & { summaries: CounterfactualUnlockSummary[] } {
  let stats: CounterfactualStats | undefined
  const summaries = analyzeCounterfactuals(snaps, s => { stats = s })
  return { ...stats!, summaries }
}
const unlockFor = (all: readonly CounterfactualUnlockSummary[], edits: readonly CounterfactualEdit[]) => all.find(u => key(u) === edits.join('+'))

// ------------------------------------------------------------------------------------------------
// Store: S6 + kernel_input_snapshots
// ------------------------------------------------------------------------------------------------

function storeHarness() {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kis-'))
  const store = new Store(join(dir, 'data'))
  const project = store.createProject({ requestId: randomUUID(), name: 'kis', seeds: [STORE_ORIGIN], environment: 'public' })
  const run = store.run(store.createRun(newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'kis', capabilityTier: 2 })).id)
  const assignment = store.makeWorker(run, 'investigation', run.candidates[0], 'kis', 'test')
  return { dir, store, run, assignment }
}

test('store: legacy data dir gains req_body_artifact_id + kernel_input_snapshots idempotently and passes schema verification', () => {
  const { dir, store } = storeHarness()
  store.close()
  const raw = new DatabaseSync(join(dir, 'data', 'kovo.sqlite'))
  raw.exec('ALTER TABLE broker_exchanges DROP COLUMN req_body_artifact_id; DROP TABLE kernel_input_snapshots;')
  const cols = () => (raw.prepare('PRAGMA table_info(broker_exchanges)').all() as Array<{ name: string }>).map(c => c.name)
  assert.equal(cols().includes('req_body_artifact_id'), false)
  raw.close()
  for (let i = 0; i < 2; i++) {
    const reopened = new Store(join(dir, 'data'))
    const names = (reopened.client.prepare('PRAGMA table_info(broker_exchanges)').all() as Array<{ name: string }>).map(c => c.name)
    assert.ok(names.includes('req_body_artifact_id'))
    const kis = (reopened.client.prepare('PRAGMA table_info(kernel_input_snapshots)').all() as Array<{ name: string }>).map(c => c.name)
    assert.deepEqual(kis, ['id', 'run_id', 'attempt_index', 'oracle', 'op_id', 'outcome', 'reason_code', 'snapshot_json', 'created_at'])
    assert.doesNotThrow(() => Store.verifySchema(reopened.client))
    reopened.close()
  }
  rmSync(dir, { recursive: true, force: true })
})

test('store S6: request bodies persist as redacted, capped artifacts linked from broker_exchanges', () => {
  const { dir, store, run, assignment } = storeHarness()
  try {
    const ex = store.recordExchange({
      runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision, origin: STORE_ORIGIN, finalOrigin: STORE_ORIGIN, redirectOrigins: [],
      method: 'POST', pathAndQuery: '/api/login', personaHandle: 'alice', status: 200, mediaType: 'application/json',
      reqHeaders: {}, respHeaders: {}, body: '{"ok":true}', extent: 'whole', durationMs: 3,
    })
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZS1raXMtdGVzdCJ9.c2lnbmF0dXJlLWtpcy10ZXN0'
    const named = 'Hunter2-NamedPersonaSecret'
    const body = JSON.stringify({ username: 'alice', password: named, note: `Bearer ${jwt}`, item: 'benign-field-value' })
    const res = store.recordExchangeRequestBody(run.id, ex.id, body, [{ value: named, placeholder: '[alice_password]' }])
    assert.ok(res.artifactId)
    assert.equal(res.truncated, false)
    const row = store.client.prepare('SELECT req_body_artifact_id AS a FROM broker_exchanges WHERE id = ?').get(ex.id) as { a: string | null }
    assert.equal(row.a, res.artifactId)
    const stored = store.session.readBlob(res.artifactId!, run.id)
    assert.ok(stored.includes('benign-field-value'))
    assert.equal(stored.includes(named), false)
    assert.equal(stored.includes(jwt), false)
    // Artifact lifecycle: run-deletion cleanup and TTL protection both see the request-body blob (CITING_COLUMNS registry).
    assert.ok(collectDirectArtifactIdsForRun(store.client, run.id, () => true).has(res.artifactId!))
    assert.ok(collectProtectedEvidenceIdsForRun(store.client, run.id, new Set([ex.id])).has(res.artifactId!))
    assert.equal(collectProtectedEvidenceIdsForRun(store.client, run.id, new Set()).has(res.artifactId!), false)
    assert.deepEqual(store.recordExchangeRequestBody(run.id, ex.id, ''), { artifactId: null, truncated: false })
    const big = store.recordExchangeRequestBody(run.id, ex.id, 'a'.repeat(300 * 1024))
    assert.equal(big.truncated, true)
    assert.equal(store.session.readBlob(big.artifactId!, run.id).length, 256 * 1024)
  } finally {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('store: kernel_input_snapshots CRUD round-trips via saveKernelInputSnapshot and lists per run in attempt order', () => {
  const { dir, store, run } = storeHarness()
  try {
    const first = saveKernelInputSnapshot(store, tenancySnapshot({ peerTenant: null }), { runId: run.id })
    const second = saveKernelInputSnapshot(store, tenancySnapshot({ mintedIn: 'stale-pass1-seed' }), { runId: run.id })
    assert.ok(first.saved && second.saved)
    const rows = store.listKernelInputSnapshots(run.id)
    assert.deepEqual(rows.map(r => [r.attemptIndex, r.oracle, r.outcome, r.reasonCode]), [
      [0, 'tenancy_canary', 'rejected', 'missing_same_operation_denied_control'],
      [1, 'tenancy_canary', 'rejected', 'victim_setup_exchange_id_mismatch'],
    ])
    assert.equal(store.listKernelInputSnapshots().length, 2)
    assert.equal(store.listKernelInputSnapshots('no-such-run').length, 0)
    assert.ok(rows[0]!.opId?.startsWith('GET '))
    const parsed = parseKernelInputSnapshot(rows[0]!.snapshotJson)
    assert.equal(parsed?.schemaVersion, 1)
    for (const r of rows) {
      assert.equal(r.snapshotJson.includes(TENANCY_PEER_SECRET), false)
      assert.ok(r.snapshotJson.includes('kis-fp-'))
      assert.ok(r.snapshotJson.includes(TENANCY_CANARY))
    }
    // Unknown versions and a `schemaVersion: 2` capsule without a causal body fail closed; a v1 row never re-labels as v2.
    assert.equal(parseKernelInputSnapshot('{"schemaVersion":3}'), null)
    assert.equal(parseKernelInputSnapshot('{"schemaVersion":2,"oracle":"causal_authz","facts":[],"claims":{"probe":"p"}}'), null)
    const v1 = rows[0]!.snapshotJson
    assert.equal(parseKernelInputSnapshot(v1.replace('"schemaVersion":1', '"schemaVersion":3')), null)
    assert.equal(parseKernelInputSnapshot(v1.replace('"schemaVersion":1', '"schemaVersion":2')), null)
    assert.equal(parseKernelInputSnapshot('not json'), null)
  } finally {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

// ------------------------------------------------------------------------------------------------
// Capture fidelity + sanitization
// ------------------------------------------------------------------------------------------------

test('KIS capture -> sanitize -> JSON -> hydrate reproduces the real kernel verdict for both oracles', () => {
  const cases: Array<[string, KernelInputSnapshotV1, boolean, string | null]> = [
    ['tenancy tp', tenancySnapshot(), true, null], ['tenancy no peer tenant', tenancySnapshot({ peerTenant: null }), false, 'missing_same_operation_denied_control'],
    ['flow tp', flowSnapshot(), true, null], ['flow cookie', flowSnapshot({ probeCookie: true }), false, 'anon_target_mismatch'],
  ]
  for (const [name, snap, confirmed, reason] of cases) {
    assert.equal(snap.outcome, confirmed ? 'confirmed' : 'rejected', name)
    assert.equal(snap.reasonCode, reason, name)
    const replay = evaluateSnapshot(viaJson(snap))
    assert.equal(replay?.confirmed, confirmed, name)
    assert.equal(replay?.reasonCode ?? null, confirmed && name.startsWith('flow') ? 'confirmed' : reason, name)
  }
  const flowJson = JSON.stringify(sanitizeKernelInputSnapshot(flowSnapshot({ probeCookie: true })))
  assert.equal(flowJson.includes(PROBE_SESSION_COOKIE), false)
  assert.ok(flowJson.includes(FLOW_CANARY))
  const tenancyJson = JSON.stringify(sanitizeKernelInputSnapshot(tenancySnapshot()))
  assert.ok(tenancyJson.includes(TENANCY_CANARY))
  assert.equal(tenancyJson.includes(TENANCY_PEER_SECRET), false)
  const twice = sanitizeKernelInputSnapshot(sanitizeKernelInputSnapshot(tenancySnapshot()))
  assert.deepEqual(twice, sanitizeKernelInputSnapshot(tenancySnapshot()))
})

// ------------------------------------------------------------------------------------------------
// Counterfactual solver against the unchanged kernel
// ------------------------------------------------------------------------------------------------

test('counterfactual: single-edit unlocks rediscover the exact missing host capability per oracle', () => {
  const snaps = [
    tenancySnapshot({ peerTenant: null }), tenancySnapshot({ mintedIn: 'stale-pass1-seed' }), flowSnapshot({ probeCookie: true }),
  ].map(viaJson)
  assert.deepEqual(snaps.map(s => s.reasonCode), [
    'missing_same_operation_denied_control', 'victim_setup_exchange_id_mismatch', 'anon_target_mismatch',
  ])
  const stats = analyzeWithStats(snaps)
  assert.equal(stats.totalRejected, 3)
  assert.equal(stats.unexplained, 0)
  assert.equal(stats.replayDrift, 0)
  const expectSingle = (edit: CounterfactualEdit, reason: string) => {
    const u = unlockFor(stats.summaries, [edit])
    assert.ok(u, edit)
    assert.equal(u.unlockedCount, 1, edit)
    assert.deepEqual(u.byOriginalReason, { [reason]: 1 }, edit)
    assert.deepEqual(u.candidateBypassPins, [{ editSet: [edit], droppedEdit: edit, expectedConfirmed: false }], edit)
  }
  expectSingle('backfillTenantRef', 'missing_same_operation_denied_control')
  expectSingle('freshPass2Canary', 'victim_setup_exchange_id_mismatch')
  expectSingle('stripEnvelopeHeaders', 'anon_target_mismatch')
  assert.ok(unlockFor(stats.summaries, ['backfillTenantRef'])!.sampleOpIds[0]!.startsWith('GET '))
  assert.equal(stats.summaries.every(u => u.editSet.length === 1), true, 'no non-minimal pairs are reported')
})

test('counterfactual: 2-edit unlocks are minimal and emit kernel-verified rejecting bypass pins', () => {
  const both = viaJson(tenancySnapshot({ peerTenant: null, mintedIn: 'stale-pass1-seed' }))
  const flowBoth = viaJson(flowSnapshot({ probeCookie: true, probeTenant: null }))
  assert.equal(flowBoth.reasonCode, 'tenant_missing')
  const all = analyzeCounterfactuals([both, flowBoth])
  const tenancyPair = unlockFor(all, ['backfillTenantRef', 'freshPass2Canary'])
  const flowPair = unlockFor(all, ['backfillTenantRef', 'stripEnvelopeHeaders'])
  assert.ok(tenancyPair && flowPair)
  assert.equal(all.length, 2, 'only the two minimal pairs unlock')
  for (const [u, snap] of [[tenancyPair, both], [flowPair, flowBoth]] as const) {
    assert.equal(u.unlockedCount, 1)
    assert.deepEqual(u.candidateBypassPins.map(p => p.droppedEdit).sort(), [...u.editSet].sort())
    for (const pin of u.candidateBypassPins) {
      assert.equal(pin.expectedConfirmed, false)
      const kept = pin.editSet.filter(e => e !== pin.droppedEdit)
      const variant = applyCounterfactualEdits(snap, kept) ?? snap
      assert.equal(evaluateSnapshot(variant)?.confirmed, false, `pin drop ${pin.droppedEdit} must stay rejected`)
    }
    const full = applyCounterfactualEdits(snap, u.editSet)
    assert.equal(full && evaluateSnapshot(full)?.confirmed, true)
  }
})

test('counterfactual: genuine rejections stay unexplained (no fabricated unlocks); oracles without hydrators are counted', () => {
  const genuine = viaJson(tenancySnapshot({ probeStatus: 403 }))
  assert.equal(genuine.outcome, 'rejected')
  const unknownOracle: KernelInputSnapshotV1 = { ...genuine, oracle: 'xff_ratelimit_bypass' }
  const confirmed = viaJson(tenancySnapshot())
  // A role round Tier 1 left to Tier 2 names no kernel input: it is counted, never replayed.
  const openPolicy = parseKernelInputSnapshot(strippedSnapshotRow('without_peer_refusal').snapshotJson)!
  assert.equal(openPolicy.reasonCode, 'effect_policy_open')
  const stats = analyzeWithStats([genuine, unknownOracle, confirmed, openPolicy])
  assert.equal(stats.totalRejected, 3)
  assert.equal(stats.unexplained, 1)
  assert.equal(stats.unsupported, 2)
  assert.deepEqual(stats.summaries, [])
  assert.deepEqual(rejectTuplesFromSnapshots([genuine, genuine]).map(t => t.count), [2])
})

test('counterfactual: replay drift is surfaced and a 300-capsule batch analyzes offline within a linear kernel-evaluation budget', () => {
  const stale = viaJson(tenancySnapshot({ mintedIn: 'stale-pass1-seed' }))
  const drifted: KernelInputSnapshotV1 = { ...stale, reasonCode: 'some_retired_reason' }
  const batch = Array.from({ length: 60 }, () => [
    viaJson(tenancySnapshot({ peerTenant: null, mintedIn: 'stale-pass1-seed' })), viaJson(tenancySnapshot({ peerTenant: null })),
    viaJson(flowSnapshot({ probeCookie: true })), viaJson(tenancySnapshot({ probeStatus: 403 })), drifted,
  ]).flat()
  const stats = analyzeWithStats(batch)
  assert.equal(stats.totalRejected, 300)
  assert.equal(stats.replayDrift, 60)
  assert.equal(stats.unexplained, 60)
  // Cost is pinned as deterministic work (kernel evaluations), not wall-clock: a ms ceiling flakes under gate CPU contention.
  // Per capsule: 1 unchanged replay + <= 1 per single edit + <= 1 per pair, and only for edits that apply. `stripCitedGrants`
  // also spends the replays that read the kernel's grant citation (one per tenancy variant).
  assert.equal(stats.kernelEvaluations, 1980)
  const n = COUNTERFACTUAL_EDITS.length
  assert.ok(stats.kernelEvaluations <= batch.length * (1 + n + (n * (n - 1)) / 2))
  assert.ok(Number.isFinite(stats.elapsedMs) && stats.elapsedMs >= 0)
  assert.equal(stats.summaries[0]!.unlockedCount, 60)
})

// ------------------------------------------------------------------------------------------------
// Static isolation guard
// ------------------------------------------------------------------------------------------------

test('isolation: nothing under src/ (kernel, replay, orchestration, emitters) references the diagnostic counterfactual module', () => {
  assert.ok(existsSync(join(REPO_ROOT, 'src/server/verify/diagnostics/counterfactual-diff.ts')))
  const grep = spawnSync('git', ['grep', '-l', '--untracked', '-F', '-e', 'counterfactual-diff', '--', 'src'], { cwd: REPO_ROOT, encoding: 'utf8' })
  assert.ok(grep.status === 0 || grep.status === 1, `git grep failed: status ${grep.status}`)
  // The read-only session-query core (`SessionQuery.why`) is the one diagnostic consumer: it emits no verdict.
  const hits = grep.stdout.split('\n').filter(Boolean).filter(f => f !== 'src/server/verify/diagnostics/counterfactual-diff.ts')
    .filter(f => !f.startsWith('src/server/session-query/'))
  assert.deepEqual(hits, [], `diagnostic-only module referenced from production source: ${hits.join(', ')}`)
  const kernelSide = ['src/server/kernel/', 'src/server/verify/replay/', 'src/server/orchestration/']
  assert.deepEqual(grep.stdout.split('\n').filter(f => kernelSide.some(d => f.startsWith(d))), [])
})

// ------------------------------------------------------------------------------------------------
// scripts/kovo-why.ts (native KIS + legacy fallback)
// ------------------------------------------------------------------------------------------------

async function runWhy(args: string[]): Promise<{ code: number; out: string; err: string }> {
  let out = '', err = ''
  const io = { stdout: { write: (s: string) => { out += s; return true } }, stderr: { write: (s: string) => { err += s; return true } } }
  const code = await kovoWhyMain(args, io as unknown as Parameters<typeof kovoWhyMain>[1])
  return { code, out, err }
}

test('kovo-why native KIS mode: ranks kernel-verified unlocks from kernel_input_snapshots without printing secrets', async () => {
  const { dir, store, run } = storeHarness()
  try {
    const snaps = [tenancySnapshot({ peerTenant: null }), tenancySnapshot({ peerTenant: null }),
      tenancySnapshot({ peerTenant: null, mintedIn: 'stale-pass1-seed' }),
      flowSnapshot({ probeCookie: true }), tenancySnapshot({ probeStatus: 403 }), tenancySnapshot()]
    snaps.forEach(s => assert.ok(saveKernelInputSnapshot(store, s, { runId: run.id }).saved))
  } finally {
    store.close()
  }
  try {
    const db = join(dir, 'data', 'kovo.sqlite')
    const json = await runWhy(['--db', db, '--json', '--top', '3'])
    assert.equal(json.code, 0, json.err)
    const report = JSON.parse(json.out) as KovoWhyReport
    assert.equal(report.mode, 'kis')
    assert.equal(report.kis!.snapshots, 6)
    assert.equal(report.kis!.analysis.totalRejected, 5)
    assert.equal(report.kis!.analysis.unexplained, 1)
    assert.deepEqual(report.kis!.topUnlocks.map(u => [u.editSet.join('+'), u.unlockedCount]), [
      ['backfillTenantRef', 2], ['stripEnvelopeHeaders', 1], ['backfillTenantRef+freshPass2Canary', 1],
    ])
    assert.deepEqual(report.kis!.topRejectTuples.map(t => [t.reasonCode, t.count]).slice(0, 2), [
      ['missing_same_operation_denied_control', 2], ['anon_target_mismatch', 1],
    ])
    const text = await runWhy(['--db', db])
    assert.equal(text.code, 0)
    assert.ok(text.out.includes('native KIS mode'))
    assert.ok(text.out.includes('[backfillTenantRef] unlocks 2/5'))
    for (const out of [json.out, text.out]) {
      for (const secret of [TENANCY_PEER_SECRET, PROBE_SESSION_COOKIE, 'Bearer ']) assert.equal(out.includes(secret), false, secret)
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('kovo-why legacy fallback: secret-free reject tuples + remediation buckets from events/broker_exchanges/findings', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-why-legacy-'))
  const db = join(dir, 'kovo.sqlite')
  const raw = new DatabaseSync(db)
  raw.exec(`CREATE TABLE events (id INTEGER PRIMARY KEY, run_id TEXT, kind TEXT, message TEXT, detail TEXT);
    CREATE TABLE broker_exchanges (id TEXT PRIMARY KEY, run_id TEXT, origin TEXT, method TEXT, path_and_query TEXT, body_preview TEXT);
    CREATE TABLE findings (id TEXT PRIMARY KEY, run_id TEXT, verification_class TEXT);`)
  const secretBody = 'Authorization: Bearer leaked-legacy-token-9f8e7d'
  raw.prepare('INSERT INTO broker_exchanges VALUES (?, ?, ?, ?, ?, ?)').run('ex-1', 'run-1', ORIGIN, 'POST', '/api/orgs/42/settings?token=abc123secret', secretBody)
  const ins = raw.prepare('INSERT INTO events (run_id, kind, message, detail) VALUES (?, ?, ?, ?)')
  const reject = (detail: Record<string, unknown>) => ins.run('run-1', 'v9.option7.verify_result', `free text ${secretBody}`, JSON.stringify(detail))
  for (let i = 0; i < 3; i++) reject({ verified: false, failedStage: 'missing_privileged_control', rejectedBy: 'missing_privileged_control', oracleId: 'privilege_boundary', terminalExchangeId: 'ex-1', reason: `missing_privileged_control: ${secretBody}` })
  reject({ verified: false, failedStage: 'tenancy_canary', errorCode: 'invalid_tenant_attribution', oracleId: 'tenancy_canary', opId: 'GET /api/items/:id' })
  reject({ verified: false, failedStage: 'kernel', errorCode: 'probe_not_2xx', oracleId: 'flow_canary' })
  ins.run('run-1', 'v9.option7.verify_result', 'ok', JSON.stringify({ verified: true, oracleId: 'tenancy_canary' }))
  raw.prepare('INSERT INTO findings VALUES (?, ?, ?)').run('f-1', 'run-1', 'confirmed_runtime')
  raw.close()
  try {
    const json = await runWhy(['--db', db, '--json'])
    assert.equal(json.code, 0, json.err)
    const report = JSON.parse(json.out) as KovoWhyReport
    assert.equal(report.mode, 'legacy')
    const l = report.legacy!
    assert.equal(l.rejected, 5)
    assert.equal(l.confirmed, 1)
    assert.deepEqual(l.topRejectTuples[0], { oracle: 'privilege_boundary', opId: 'POST /api/orgs/:id/settings', failedStage: 'missing_privileged_control', reasonCode: 'missing_privileged_control', count: 3 })
    assert.ok(l.topRejectTuples.some(t => t.opId === 'GET /api/items/:id' && t.reasonCode === 'invalid_tenant_attribution'))
    assert.deepEqual(l.remediationBuckets.map(b => [b.edit, b.count]), [['backfillTenantRef', 1]])
    assert.equal(l.unmappedRejected, 4)
    assert.deepEqual(l.findings, { total: 1, byVerificationClass: { confirmed_runtime: 1 } })
    assert.deepEqual(l.exchanges, { total: 1, withRequestBodyArtifact: null })
    const text = await runWhy(['--db', db])
    for (const out of [json.out, text.out]) {
      for (const leak of ['leaked-legacy-token', 'abc123secret', 'free text', 'Bearer', '127.0.0.1']) assert.equal(out.includes(leak), false, leak)
    }
    assert.ok(text.out.includes('legacy mode'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('kovo-why CLI: usage errors exit 2, unreadable DB exits 1, opId shaping never leaks query/opaque ids', async () => {
  assert.equal((await runWhy([])).code, 2)
  assert.equal((await runWhy(['--db', '/x', '--top', '0'])).code, 2)
  assert.equal((await runWhy(['--bogus'])).code, 2)
  assert.equal((await runWhy(['--db', join(tmpdir(), `kovo-why-missing-${randomUUID()}.sqlite`)])).code, 1)
  assert.equal(safeOpId('GET /api/u/0b7d1e9a-7c2f-4c1b-9d7e-2a1b3c4d5e6f/x?token=s3cret'), 'GET /api/u/:opaque/x')
  assert.equal(safeOpId('https://example.test/a'), 'redacted')
  const cli = spawnSync(process.execPath, ['scripts/kovo-why.ts', '--help'], { cwd: REPO_ROOT, encoding: 'utf8' })
  assert.equal(cli.status, 0)
  assert.ok(cli.stdout.includes('--db'))
})
