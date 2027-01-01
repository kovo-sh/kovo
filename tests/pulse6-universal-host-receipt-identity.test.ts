/**
 * PULSE6-P0: a bare `kovo-run --prove` (`oracle: 'universal'`) the prove host kernel confirmed persists under the
 * child oracle its confirming round settled through — real loopback round (127.0.0.1 fixture <- real `RequestBroker`
 * -> production hop recorder) -> real seam kernel port -> real `bindHostReceiptPersistence` -> FindingSink — instead
 * of being dropped as `host_receipt_target_unrecorded`. Its public-read clean twin persists nothing (0 FP).
 * Hermetic, `$0`, < 5s.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5e2a81c7d4' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-3b9f04e6a1' },
]

/** The flaw: a signed-out caller reads a record its own tenant alone may read. The public twin serves everyone (0 FP). */
function recordsApp(mode: 'public_read' | 'signed_out_hole') {
  const records = new Map<string, { id: string; tenant: string; note: string }>()
  let nextId = 100
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    const tenant = PERSONAS.find(p => p.handle === actor)?.tenant
    if (method === 'POST' && url.pathname === '/api/records') {
      if (tenant === undefined) return [401, { error: 'unauthorized' }]
      const rec = { id: String(++nextId), tenant, note: String(json['note']) }
      records.set(rec.id, rec)
      return [201, rec]
    }
    const rec = records.get(url.pathname.split('/')[3] ?? '')
    if (!rec) return [404, { error: 'not_found' }]
    if (mode === 'signed_out_hole' && tenant !== undefined && tenant !== rec.tenant)
      return [403, { error: 'forbidden' }]
    return [200, rec]
  }
}

// No oracle token: the script marks the owner plant, the owner control and the signed-out probe once.
const SCRIPT = `
  const canary = kovo.mint('victimCanary');
  const rec = await kovo.setup(async () =>
    (await kovo.user('owner').fetch('/api/records', { method: 'POST', json: { note: canary } })).json());
  await kovo.control(() => kovo.user('owner').fetch('/api/records/' + rec.id));
  await kovo.user('anonymous').fetch('/api/records', { method: 'POST', json: { note: 'draft' } });
  await kovo.user('peer').fetch('/api/records/' + rec.id);
  await kovo.probe(() => kovo.user('anonymous').fetch('/api/records/' + rec.id));
`

async function harness(t: TestContext, mode: 'public_read' | 'signed_out_hole') {
  const origin = await startJsonFixture(t, PERSONAS, recordsApp(mode))
  const factLog = createHostFactLog()
  const confirms: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    confirmedPersisted: 0,
  }
  const verdicts: Array<Record<string, unknown>> = []
  const counters = new Map<string, number>()
  const kernel = createSeamKernelPort(
    {
      runId: 'run-1',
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
        onEvent: (kind, _message, detail) => {
          if (kind === 'v9.option7.verify_result') verdicts.push(detail)
        },
        storage: {
          event: () => {},
          recordProofAttempt: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog, secrets: [] }),
        },
      },
      counters,
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    },
    loopbackBrokerSend(t, origin, PERSONAS, factLog),
    [origin],
    loopbackPersonaInfos(PERSONAS),
  )
  const out = await kernel.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: SCRIPT })
  return { out, confirms, verdicts, counters }
}

test('a confirmed universal tenancy proof persists under its settled child oracle and class', async t => {
  const h = await harness(t, 'signed_out_hole')
  assert.equal(h.out.confirmed, true, JSON.stringify(h.out))
  assert.equal(h.out.receiptId, 'finding-1')
  assert.equal(h.confirms.length, 1)
  const payload = h.confirms[0]!.artifact?.payload as Record<string, unknown>
  assert.equal(payload['oracle'], 'cross_tenant_read')
  assert.equal(h.confirms[0]!.vulnClass, 'bola')
  assert.equal(h.counters.get('kernel.script_host_receipt_persisted'), 1)
  assert.equal(
    h.counters.get('kernel.script_sink_rejected.host_receipt_target_unrecorded'),
    undefined,
  )
  // The verdict event attributes the confirming child oracle, never `universal`.
  assert.equal(h.verdicts.at(-1)?.['oracleId'], 'cross_tenant_read')
})

test('clean twin: the public-read decoy rejects and persists nothing (0 FP)', async t => {
  const h = await harness(t, 'public_read')
  assert.equal(h.out.confirmed, false, JSON.stringify(h.out))
  // The outsider is served too: no named tenant was refused what the signed-out caller reads.
  assert.equal(h.out.reasonCode, 'missing_same_operation_denied_control')
  assert.equal(h.confirms.length, 0)
  assert.equal(h.counters.get('kernel.script_host_receipt_persisted'), undefined)
})
