/**
 * Persisted prove artifact -> `retestProveScript` -> pure Gate-6 baseline decision (real-process loopback, < 5s).
 *
 * A `query_differential` proof script is confirmed through the real seam kernel port (real `CodingProveHost`, real
 * broker send to a 127.0.0.1 target); its `PersistedProveArtifact` lands in the run's SQLite next to a historical
 * finding that has none. The artifact is then re-executed with fresh host mints: `reproduced` on the vulnerable
 * handler, `fixed` after the handler is patched in memory. Only `verifyFinding` (the FindingSink) is stubbed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { evaluateGate6BaselineDecision } from '../src/server/remediation/patch-workflow-gate6-baseline.ts'
import { Store } from '../src/server/store.ts'
import {
  proveArtifactStorageRow,
  type PersistedProveArtifact,
  validatePersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { NO_ROLE_DENIAL_WITNESSES } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Script body only routes host-minted handles; the host owns every operand value.
const PROOF_SCRIPT = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base), role: 'baseline' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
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

  const rt = createKovoScanRuntime({ target: target.origin })
  t.after(() => rt.dispose())
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1) =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  let sinkFindingId: string | null = null
  const kernel = createSeamKernelPort(
    {
      runId,
      bump,
      seam: {
        browser: null,
        hostRolePremises: [],
        storage: {
          event() {},
          listEndpoints: () => [],
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          // The FindingSink stub: persists a confirmed finding row and reports its id.
          verifyFinding: async ({ exchangeIds, oracle }) => {
            sinkFindingId = upsertConfirmedFinding(
              storage,
              runId,
              target.origin,
              `Confirmed ${oracle}`,
            )
            return {
              verified: true,
              mode: 'A',
              oracleId: oracle ?? 'query_differential',
              vulnClass: oracle ?? 'query_differential',
              reason: 'confirmed',
              roundsConfirmed: 2,
              exchangeIds: exchangeIds ?? [],
              findingId: sinkFindingId,
              findingCreated: true,
            }
          },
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
    rt.broker.send,
    [target.origin],
    rt.personas,
  )

  const confirmed = await kernel.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: PROOF_SCRIPT,
    hypothesis: 'numeric filter evaluates an embedded equality',
  })
  assert.equal(confirmed.confirmed, true, JSON.stringify(confirmed))
  assert.ok(sinkFindingId)
  assert.equal(counters.get('prove_artifact.persisted'), 1)
  const confirmMints = target.state.seen.filter(v => v !== '1')
  assert.ok(confirmMints.length >= 4)

  // Reopen the data dir: schema verification still passes with the sidecar table, legacy rows load cleanly.
  storage.close()
  storage = new Store(dataDir)
  assert.equal(storage.findingsRepo.proveArtifact(runId, legacyId), null)
  const row = storage.findingsRepo.proveArtifact(runId, sinkFindingId)
  assert.ok(row)
  assert.equal(row.version, 1)
  const artifact = validatePersistedProveArtifact(JSON.parse(row.artifactJson))
  assert.equal(artifact.oracle, 'query_differential')
  assert.equal(artifact.mode, 'sqli_boolean')
  assert.equal(artifact.scriptSource, PROOF_SCRIPT)
  assert.equal(artifact.targetOrigin, target.origin)
  assert.ok(artifact.mintSpecs.length > 0)
  assert.ok(artifact.mintSpecs.every(s => s.mintKinds.includes('booleanPair')))
  // No minted value of the confirming rounds is ever persisted.
  for (const minted of confirmMints) assert.equal(row.artifactJson.includes(minted), false)

  const deps = {
    ...proveHostTestPorts(),
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    runId,
    send: rt.broker.send,
    personas: rt.personas,
    onCounter: bump,
  }
  const reproduced = await retestProveScript(artifact, deps)
  assert.equal(reproduced.verdict, 'reproduced', JSON.stringify(reproduced))
  const retestMints = target.state.seen.filter(v => v !== '1').slice(confirmMints.length)
  assert.ok(retestMints.length >= 4)
  assert.equal(
    retestMints.some(v => confirmMints.includes(v)),
    false,
    'retest mints fresh values',
  )

  target.state.patched = true
  const fixed = await retestProveScript(artifact, deps)
  assert.equal(fixed.verdict, 'fixed', JSON.stringify(fixed))
  assert.equal(fixed.settled?.confirmed, false)
  assert.match(fixed.reasonCode, /^kernel_refuted:/)
  assert.equal(counters.get('retest.prove_script.settled'), 2)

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
