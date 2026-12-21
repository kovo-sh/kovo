/**
 * PULSE6-P0: a bare `kovo-run --prove` (`oracle: 'universal'`) the prove host kernel confirmed persists under the
 * child oracle its confirming round settled through — real seam kernel port -> real `bindHostReceiptPersistence` ->
 * FindingSink — instead of being dropped as `host_receipt_target_unrecorded`. A universal outcome naming no settled
 * child oracle fails closed with its own reason code (clean twin: zero persisted findings).
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { CodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'

const origin = 'http://127.0.0.1:1'
const SCRIPT = "await fetch(kovo.origin + '/notes/1')"
const IDS = ['r1-control', 'r1-probe', 'r2-control', 'r2-probe'] as const

function harness() {
  const factLog = createHostFactLog()
  for (const exchangeId of IDS)
    factLog.recordExchange({
      exchangeId,
      origin,
      method: 'GET',
      pathAndQuery: '/notes/1',
      status: 200,
      actor: 'alice',
    })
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
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9AdjudicatorTransportOf: () => () =>
          Promise.reject(new Error('fixture: no adjudicator egress')),
        onEvent: (kind, _message, detail) => {
          if (kind === 'v9.option7.verify_result') verdicts.push(detail)
        },
        storage: {
          event: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog, secrets: [] }),
        },
      },
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    },
    async () => {
      throw new Error('Unexpected network request')
    },
    [origin],
    [],
  )
  return { kernel, confirms, verdicts, counters }
}

function stubHost(t: TestContext, outcome: ProofScriptOutcome): void {
  t.mock.method(
    CodingProveHost.prototype,
    'runProofScriptDecisive',
    async (): ReturnType<CodingProveHost['runProofScriptDecisive']> => ({
      outcome,
      probeExchangeId: 'r2-probe',
    }),
  )
}

/** A confirmed universal outcome whose verdict oracle is the child the host settled through (`verdictOracleOf`). */
const confirmedUniversal = (
  settledOracle: string,
  round: Record<string, unknown> = {},
): ProofScriptOutcome => ({
  confirmed: true,
  oracle: settledOracle,
  round: 2,
  reasonCode: 'kernel_confirmed',
  receiptId: `run-1:${IDS.join('+')}`,
  receipt: {
    round1: { exchangeIds: ['r1-control', 'r1-probe'], ...round },
    round2: { exchangeIds: ['r2-control', 'r2-probe'], ...round },
  },
})

const prove = (h: ReturnType<typeof harness>) =>
  h.kernel.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script: SCRIPT })

test('a confirmed universal tenancy proof persists under its settled canonical route', async t => {
  const h = harness()
  stubHost(t, confirmedUniversal('tenancy_canary'))
  const out = await prove(h)
  assert.equal(out.confirmed, true)
  assert.equal(out.receiptId, 'finding-1')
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
  assert.equal(h.verdicts.at(-1)?.['oracleId'], 'tenancy_canary')
})

test('the confirming round host-settled sub-class and settled witness win over the verdict oracle', async t => {
  const h = harness()
  const round = {
    vulnClass: 'cross_tenant_read',
    witness: { kind: 'settled', oracle: 'cross_tenant_read' },
  }
  stubHost(t, { ...confirmedUniversal('cross_tenant_read', round) })
  const out = await prove(h)
  assert.equal(out.confirmed, true)
  const payload = h.confirms[0]!.artifact?.payload as Record<string, unknown>
  assert.equal(payload['oracle'], 'cross_tenant_read')
  assert.equal(h.confirms[0]!.vulnClass, 'cross_tenant_read')
})

test('a confirmed universal v8 family proof persists under the family id', async t => {
  const h = harness()
  stubHost(t, confirmedUniversal('dual_tenant_abac'))
  const out = await prove(h)
  assert.equal(out.confirmed, true)
  assert.equal(out.receiptId, 'finding-1')
  const payload = h.confirms[0]!.artifact?.payload as Record<string, unknown>
  assert.equal(payload['oracle'], 'dual_tenant_abac')
  assert.equal(h.confirms[0]!.vulnClass, 'dual_tenant_abac')
})

test('clean twin: a universal outcome naming no settled child oracle fails closed', async t => {
  for (const oracle of [UNIVERSAL_PROVE_ORACLE, '']) {
    const h = harness()
    t.mock.restoreAll()
    stubHost(t, confirmedUniversal(oracle))
    const out = await prove(h)
    assert.equal(out.confirmed, false)
    assert.equal(out.receiptId, undefined)
    assert.equal(out.reasonCode, 'oracle_not_settled_identity')
    assert.equal(h.confirms.length, 0)
    assert.equal(h.counters.get('kernel.script_sink_rejected.oracle_not_settled_identity'), 1)
    assert.equal(
      h.counters.get('kernel.script_sink_rejected.host_receipt_target_unrecorded'),
      undefined,
    )
    assert.equal(h.verdicts.at(-1)?.['oracleId'], UNIVERSAL_PROVE_ORACLE)
  }
})

test('clean twin: a universal outcome settling an unroutable child oracle fails closed', async t => {
  const h = harness()
  stubHost(t, confirmedUniversal('not_a_route'))
  const out = await prove(h)
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'oracle_not_routable')
  assert.equal(h.confirms.length, 0)
})
