/**
 * CVSS cut-over: `FindingSink.confirm` (`deriveVerifiedCvss31`) is the single confirmed-severity authority. Kernel
 * producers hand it the band of the SAME engine over the same receipt provenance (never a hardcoded or worker band),
 * and carry host-attested static `file:line` sites into `codeLocations`:
 *   - a host-attested anonymous (`actorTier: 'unauthenticated'`) command-injection proof calibrates to 9.8 Critical
 *     through the sink; the replay-confirmation path (worker-held receipt, no host custody) cannot attest anonymity and
 *     fails closed to `PR:L` 8.8 High;
 *   - host-attested static sites survive `FindingSink.confirm` as repo-relative `codeLocations`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { ReplayProofReceiptRow } from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import {
  buildConfirmedProbeReplaySpec,
  calibratedConfirmedSeverity,
  UNCALIBRATED_CONFIRMED_SEVERITY,
} from '../src/server/verify/confirmed-finding-copy.ts'
import { buildReplayFindingPatch } from '../src/server/verify/inline/exec-verify.ts'
import { bindConfirmedFindingIdentity } from '../src/server/verify/inline/exec-verify-finding-identity.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4410'
async function harness(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-cvss-cutover-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'cvss', 'test')
  const { sink } = createRecordingFindingSink({ storage, run, assignment })
  const findingOf = (id: string): Finding | undefined =>
    storage.queryFindings(run.id, { id, includeSuperseded: true, limit: 1 })[0]
  const specOf = (id: string) => storage.listReplaySpecsForFinding(run.id, id)[0]?.spec
  return { storage, run, assignment, sink, findingOf, specOf }
}

function kernelReceipt(vulnClass: string, method: string, path: string): ReplayProofReceiptRow {
  return {
    receipt: {
      vulnClass,
      target: { origin: ORIGIN, method, pathAndQuery: path },
      exchangeIds: ['ex_1'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'host custody verdict',
      actorTier: 'unauthenticated',
    },
    verification: {
      confirmed: true,
      vulnClass,
      rule: `kernel:${vulnClass}`,
      reason: 'confirmed',
      observed: 'confirmed',
      expected: 'confirmed',
    },
  }
}

test('host-attested anonymous command injection is 9.8 Critical through the sink; replay fails closed to PR:L', async t => {
  const { sink, findingOf, specOf } = await harness(t)
  const path = '/api/render'
  const receipt = kernelReceipt('cmdi', 'POST', path)
  const severity = calibratedConfirmedSeverity({
    kind: 'single_hop',
    vulnClass: 'cmdi',
    receipt,
    hostCustody: true,
  })
  assert.equal(severity, 'critical')
  const unattested = {
    ...receipt,
    receipt: { ...receipt.receipt, actorTier: 'unattested' as const },
  }
  assert.equal(
    calibratedConfirmedSeverity({
      kind: 'single_hop',
      vulnClass: 'cmdi',
      receipt: unattested,
      hostCustody: true,
    }),
    'high',
    'unattested actor provenance never scores PR:N',
  )
  const spec = buildConfirmedProbeReplaySpec({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: path,
    stepDescription: 'POST /api/render (compute_expr)',
    title: 'OS command injection on POST /api/render',
    category: 'injection',
    cwe: 'CWE-78',
    severity,
    severityRationale: 'Confirmed by host compute_expr custody.',
    impact: 'Arbitrary command execution.',
    remediation: 'Never pass request input to a shell.',
    recheckInstructions: 'Re-run differential verification.',
  })
  const ref = sink.confirm({
    kind: 'kernel',
    origin: ORIGIN,
    method: 'POST',
    path,
    vulnClass: 'cmdi',
    sourceOrigins: [ORIGIN],
    receipt,
    artifact: { title: 'kernel', payload: {} },
    replaySpec: spec,
    finding: {
      title: spec.title,
      status: 'confirmed',
      severity: spec.severity,
      reason: 'confirmed',
      remediation: spec.remediation,
      category: spec.category,
      cwe: spec.cwe,
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
    },
  })
  const row = findingOf(ref.findingId)
  assert.equal(row?.cvssScore, 9.8)
  assert.equal(row?.severity, 'critical')
  assert.equal(specOf(ref.findingId)?.severity, 'critical')

  const bound = bindConfirmedFindingIdentity({ ...row!, severity: 'low' }, spec, {
    receipt: { mode: 'strict', ...kernelReceipt('command_injection', 'POST', path) },
    exchanges: [],
    evidencePayload: {},
  } as unknown as Parameters<typeof bindConfirmedFindingIdentity>[2])
  assert.equal(bound.severity, 'high', 'replay confirmation ignores the stale producer band')
  assert.equal(bound.cvssScore, 8.8, 'a worker-held receipt cannot attest anonymity: PR:L')
  assert.equal(bound.cvssComponents?.PR, 'L')

  const { patch } = buildReplayFindingPatch(
    spec,
    {
      receipt: { mode: 'strict', ...kernelReceipt('command_injection', 'POST', path) },
      exchanges: [],
      exchangeIds: [],
      evidencePayload: {},
      outcome: { controlPassed: true, reason: 'confirmed', observed: 'confirmed' },
    } as unknown as Parameters<typeof buildReplayFindingPatch>[1],
    {
      ...row!,
      severity: 'low',
      cvssScore: undefined,
      cvssVector: undefined,
      cvssComponents: undefined,
    },
    'confirmed',
    'runtime_confirmed',
    'replay',
    [],
  )
  assert.equal(patch.severity, 'high', 'the persisted replay patch keeps the calibrated band')
  assert.equal(patch.cvssScore, 8.8)
  assert.equal(patch.cvssVector, bound.cvssVector)
  assert.ok(patch.cvssVector?.startsWith('CVSS:3.1/'))
  assert.deepEqual(patch.cvssComponents, bound.cvssComponents)
  assert.ok(patch.cvssComponents, 'CVSS components persisted on the confirmation patch')
})

test('unmapped confirmed classes carry the visible uncalibrated band, never a hardcoded high', () => {
  const receipt = kernelReceipt('step_up_bypass', 'POST', '/api/settings')
  assert.equal(
    calibratedConfirmedSeverity({
      kind: 'single_hop',
      vulnClass: 'step_up_bypass',
      receipt,
      hostCustody: true,
    }),
    UNCALIBRATED_CONFIRMED_SEVERITY,
  )
  const leak = kernelReceipt('info_disclosure', 'GET', '/api/keys')
  const sensitive = { ...leak, receipt: { ...leak.receipt, oracleEvents: ['secret_disclosed'] } }
  const read = (hostCustody: boolean) =>
    calibratedConfirmedSeverity({
      kind: 'single_hop',
      vulnClass: 'info_disclosure',
      method: 'GET',
      receipt: sensitive,
      hostCustody,
    })
  assert.equal(read(false), 'medium', 'a worker-built receipt can never raise the band')
  assert.equal(read(true), 'high', 'a host-custody secret disclosure is sensitive')
})

test('host-attested static sites survive FindingSink.confirm as repo-relative codeLocations', async t => {
  const { sink, findingOf } = await harness(t)
  const site = (file: string, line: number, label: string) => ({
    repo: 'app',
    file,
    startLine: line,
    endLine: line,
    label,
  })
  const locations = [
    site('app/src/routes/items.ts', 42, 'request body bound to model'),
    site('app/src/models/item.ts', 7, 'server-managed field'),
    site('app/src/routes/items.ts', 30, 'role-guarded handler updateItem'),
  ]
  const path = '/api/items/item_1'
  const receipt = kernelReceipt('mass_assignment', 'PATCH', path)
  const ref = sink.confirm({
    kind: 'kernel',
    origin: ORIGIN,
    method: 'PATCH',
    path,
    vulnClass: 'mass_assignment',
    sourceOrigins: [ORIGIN],
    receipt,
    artifact: { title: 'kernel', payload: {} },
    replaySpec: buildConfirmedProbeReplaySpec({
      origin: ORIGIN,
      method: 'PATCH',
      pathAndQuery: path,
      stepDescription: 'PATCH probe',
      title: 'Authority-field mass assignment',
      category: 'mass_assignment',
      cwe: 'CWE-915',
      severity: calibratedConfirmedSeverity({
        kind: 'single_hop',
        vulnClass: 'mass_assignment',
        receipt,
        hostCustody: true,
      }),
      severityRationale: 'Confirmed by host protocol_state custody.',
      impact: 'Restricted field persisted.',
      remediation: 'Allowlist writable fields.',
      recheckInstructions: 'Re-run differential verification.',
    }),
    finding: {
      title: 'Authority-field mass assignment',
      status: 'confirmed',
      severity: 'medium',
      reason: 'confirmed',
      remediation: 'Allowlist writable fields.',
      category: 'mass_assignment',
      cwe: 'CWE-915',
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
      codeLocations: locations,
    },
  })
  const persisted = findingOf(ref.findingId)?.codeLocations ?? []
  assert.deepEqual(
    persisted.map(l => `${l.file}:${l.startLine}`),
    ['app/src/routes/items.ts:42', 'app/src/models/item.ts:7', 'app/src/routes/items.ts:30'],
  )
  assert.equal(persisted[0]?.label, 'request body bound to model')
})
