/**
 * Bitter-Lesson Purge #3 Lens 02 (P0): a prove-host 2-round confirmation of a terminal script-only class
 * (`file_boundary`, `auth_state_machine`) has no `verify_finding` oracle to re-settle it. The seam kernel port must
 * persist the host receipt directly through the run's FindingSink (never downgrade it via `*_needs_script` /
 * `unknown_oracle`), fail closed when it cannot, never persist a rejected round (clean twin), and keep every other
 * class on the `verifyFinding` re-settlement path.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import type {
  VerifyFindingArgs,
  VerifyFindingOutcome,
} from '../src/server/engine/tools/verify-finding.ts'
import { VERIFY_FINDING_ORACLES } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { CodingProveHost, resolveOracleRoute } from '../src/server/verify/coding-prove/index.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createHostFactLog } from '../src/server/verify/compiler/trace-to-kernel.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'

const origin = 'http://127.0.0.1:1'
const SCRIPT = "await kovo.prove('file_boundary', { mode: 'read' })"

function harness(opts: { readonly bindSink?: boolean; readonly record?: boolean } = {}) {
  const factLog = createHostFactLog()
  if (opts.record !== false) {
    const ex = (exchangeId: string, pathAndQuery: string, status: number) =>
      factLog.recordExchange({
        exchangeId,
        origin,
        method: 'GET',
        pathAndQuery,
        status,
        actor: 'alice',
      })
    ex('r1-control', '/files?name=report.txt', 200)
    ex('r1-probe', '/files?name=..%2f..%2fetc%2fpasswd', 200)
    ex('r2-control', '/files?name=report.txt', 200)
    ex('r2-probe', '/files?name=..%2f..%2fetc%2fpasswd', 200)
  }
  const confirms: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    adoptPersisted: () => {},
    confirmedPersisted: 0,
  }
  const verifyCalls: VerifyFindingArgs[] = []
  const artifacts: string[] = []
  const counters = new Map<string, number>()
  const kernel = createSeamKernelPort(
    {
      runId: 'run-1',
      seam: {
        browser: null,
        storage: {
          event() {},
          listEndpoints: () => [],
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        hostRolePremises: [],
        swarmRuntime: {
          factLog,
          verifyFinding: async (args): Promise<VerifyFindingOutcome> => {
            verifyCalls.push(args)
            return {
              verified: true,
              mode: 'A',
              oracleId: args.oracle ?? 'tenancy_canary',
              vulnClass: 'bola',
              reason: 'confirmed',
              roundsConfirmed: 2,
              exchangeIds: args.exchangeIds ?? [],
              findingId: 'vf-finding',
              findingCreated: true,
            }
          },
          persistProveArtifact: findingId => void artifacts.push(findingId),
          ...(opts.bindSink === false
            ? {}
            : {
                persistHostConfirmedReceipt: bindHostReceiptPersistence({
                  sink,
                  factLog,
                  secrets: [],
                }),
              }),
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
  return { kernel, confirms, verifyCalls, artifacts, counters }
}

function stubHost(t: TestContext, outcome: ProofScriptOutcome): void {
  t.mock.method(
    CodingProveHost.prototype,
    'runProofScriptDecisive',
    async (): ReturnType<CodingProveHost['runProofScriptDecisive']> => ({
      outcome,
      probeExchangeId: outcome.confirmed ? 'r2-probe' : 'r1-probe',
    }),
  )
}

const confirmed = (oracle: string): ProofScriptOutcome => ({
  confirmed: true,
  oracle,
  round: 2,
  reasonCode: 'kernel_confirmed',
  receiptId: 'run-1:r1-control+r1-probe+r2-control+r2-probe',
  receipt: {
    round1: { oracle, exchangeIds: ['r1-control', 'r1-probe'] },
    round2: { oracle, exchangeIds: ['r2-control', 'r2-probe'] },
  },
})

const proof = (oracle: string): ProofScriptInput => ({
  oracle,
  script: SCRIPT,
  hypothesis: 'reads /etc/passwd',
})

for (const [oracle, vulnClass] of [
  ['file_boundary', 'path_traversal'],
  ['path_traversal', 'path_traversal'],
  ['auth_state_machine', 'auth_bypass'],
] as const) {
  test(`confirmed ${oracle} receipt persists directly through the FindingSink (no *_needs_script downgrade)`, async t => {
    stubHost(t, confirmed(oracle))
    const h = harness()
    const out = await h.kernel.runProofScript(proof(oracle))
    assert.equal(out.confirmed, true)
    assert.equal(out.receiptId, 'finding-1')
    assert.equal(
      h.verifyCalls.length,
      0,
      'verify_finding cannot re-settle a terminal script-only class',
    )
    assert.equal(h.confirms.length, 1)
    const c = h.confirms[0]!
    assert.equal(c.kind, 'kernel')
    assert.equal(c.vulnClass, vulnClass)
    assert.equal(
      c.path,
      '/files?name=..%2f..%2fetc%2fpasswd',
      'target is the decisive round-2 probe',
    )
    assert.deepEqual(c.finding.exchangeIds, ['r1-control', 'r1-probe', 'r2-control', 'r2-probe'])
    assert.equal(c.receipt.verification.confirmed, true)
    assert.deepEqual(
      h.artifacts,
      ['finding-1'],
      'Gate-6 retest artifact binds the persisted finding',
    )
    assert.equal(h.counters.get('kernel.script_host_receipt_persisted'), 1)
    assert.equal(h.counters.get('kernel.confirmed'), 1)
  })
}

test('clean twin: a rejected file_boundary round never reaches the sink', async t => {
  stubHost(t, {
    confirmed: false,
    oracle: 'file_boundary',
    round: 1,
    reasonCode: 'negative_control',
  })
  const h = harness()
  const out = await h.kernel.runProofScript(proof('file_boundary'))
  assert.equal(out.confirmed, false)
  assert.equal(h.confirms.length, 0)
  assert.equal(h.verifyCalls.length, 0)
})

test('fails closed when the run binds no host-receipt sink', async t => {
  stubHost(t, confirmed('file_boundary'))
  const h = harness({ bindSink: false })
  const out = await h.kernel.runProofScript(proof('file_boundary'))
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'host_receipt_sink_unbound')
  assert.equal(out.failedStage, 'finding_sink_settlement')
})

test('fails closed when the receipt cites no fact-log exchange', async t => {
  stubHost(t, confirmed('auth_state_machine'))
  const h = harness({ record: false })
  const out = await h.kernel.runProofScript(proof('auth_state_machine'))
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'host_receipt_target_unrecorded')
  assert.equal(h.confirms.length, 0)
})

// BUG-HUNT #42: an advertised v8 family is host-routed (`routesOracle`) but absent from the route table and from
// `verify_finding`; its 2-round kernel confirmation must persist under the family id, not downgrade.
const V8_FAMILIES = createProveHostKernel().terminalOracles.listRegisteredV8Families()

test('host-confirmed v8 family receipts persist through the FindingSink under the family id', async t => {
  assert.ok(V8_FAMILIES.length > 0, 'the prove host kernel registers v8 families')
  for (const family of V8_FAMILIES) {
    assert.equal(resolveOracleRoute(family), null, `${family} is not in the route table`)
    assert.equal(
      VERIFY_FINDING_ORACLES.has(family),
      false,
      `${family} has no verify_finding oracle`,
    )
    const mock = t.mock.method(
      CodingProveHost.prototype,
      'runProofScriptDecisive',
      async (): ReturnType<CodingProveHost['runProofScriptDecisive']> => ({
        outcome: confirmed(family),
        probeExchangeId: 'r2-probe',
      }),
    )
    const h = harness()
    const out = await h.kernel.runProofScript(proof(family))
    mock.mock.restore()
    assert.equal(out.confirmed, true, `${family}: ${out.reasonCode}`)
    assert.equal(out.receiptId, 'finding-1')
    assert.equal(h.verifyCalls.length, 0)
    assert.equal(h.confirms.length, 1)
    assert.equal(h.confirms[0]!.vulnClass, family)
    assert.equal(h.confirms[0]!.receipt.verification.confirmed, true)
    assert.deepEqual(h.artifacts, ['finding-1'])
    assert.equal(h.counters.get('kernel.script_host_receipt_persisted'), 1)
    assert.equal(h.counters.get('kernel.script_sink_rejected.oracle_not_routable'), undefined)
  }
})

test('clean twin: an oracle the host cannot route fails closed with oracle_not_routable (0 FP)', async t => {
  const unroutable = 'not_a_registered_oracle'
  stubHost(t, confirmed(unroutable))
  const h = harness()
  const out = await h.kernel.runProofScript(proof(unroutable))
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'oracle_not_routable')
  assert.equal(out.failedStage, 'finding_sink_settlement')
  assert.equal(h.confirms.length, 0, 'an unroutable oracle never reaches the sink')
  assert.equal(h.verifyCalls.length, 0)
  assert.deepEqual(h.artifacts, [])
  assert.equal(h.counters.get('kernel.script_sink_rejected.oracle_not_routable'), 1)
})

test('C46 single settlement: classes verify_finding knows persist the host receipt, never re-replayed', async t => {
  stubHost(t, confirmed('cross_tenant_read'))
  const h = harness()
  const out = await h.kernel.runProofScript(proof('cross_tenant_read'))
  assert.equal(out.confirmed, true)
  assert.equal(out.receiptId, 'finding-1')
  assert.equal(h.confirms.length, 1)
  assert.equal(
    h.verifyCalls.length,
    0,
    'no Mode-A verifyFinding re-replay of a host-settled receipt',
  )
  assert.equal(h.confirms[0]!.vulnClass, resolveOracleRoute('cross_tenant_read')!.kernelVulnClass)
  assert.equal(h.counters.get('kernel.script_host_receipt_persisted'), 1)
})

test('C46 single settlement: the confirming round sub-class persists verbatim (sqli_error, not sqli)', async t => {
  const oracle = 'query_differential'
  stubHost(t, {
    ...confirmed(oracle),
    receipt: {
      round1: { oracle, vulnClass: 'sqli_error', exchangeIds: ['r1-control', 'r1-probe'] },
      round2: { oracle, vulnClass: 'sqli_error', exchangeIds: ['r2-control', 'r2-probe'] },
    },
  })
  const h = harness()
  const out = await h.kernel.runProofScript(proof(oracle))
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.equal(h.verifyCalls.length, 0)
  assert.equal(h.confirms[0]!.vulnClass, 'sqli_error')
})

test('relays the prove host verdict: a non-confirmed receipt never reaches the sink', () => {
  const factLog = createHostFactLog()
  factLog.recordExchange({
    exchangeId: 'r1-probe',
    origin,
    method: 'GET',
    pathAndQuery: '/files?name=..%2f..%2fetc%2fpasswd',
    status: 200,
    actor: 'alice',
  })
  const confirms: ConfirmedOutcome[] = []
  const persist = bindHostReceiptPersistence({
    sink: {
      confirm: outcome => {
        confirms.push(outcome)
        return { findingId: 'finding-1', created: true }
      },
      adoptPersisted: () => {},
      confirmedPersisted: 0,
    },
    factLog,
    secrets: [],
  })
  const receipt = {
    oracle: 'file_boundary',
    vulnClass: 'path_traversal',
    reasonCode: 'kernel_confirmed',
    exchangeIds: ['r1-probe'],
    probeExchangeId: 'r1-probe',
  }
  assert.equal(persist({ ...receipt, confirmed: false }), null)
  assert.equal(confirms.length, 0)
  assert.deepEqual(persist({ ...receipt, confirmed: true }), {
    findingId: 'finding-1',
    created: true,
  })
  assert.equal(confirms[0]?.receipt.verification.confirmed, true)
})
