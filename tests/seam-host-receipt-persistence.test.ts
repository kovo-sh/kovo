/**
 * Bitter-Lesson Purge #3 Lens 02 (P0): every prove-host / kernel confirmation on the seam kernel port persists ONCE,
 * directly through the run's FindingSink — 2-round proof scripts for every routed class (terminal script-only classes,
 * `verify_finding`-known classes and v8 families alike) and single-hop `kernel.prove` settlements — with zero
 * `verifyFinding` re-settlement. It fails closed when it cannot persist, never persists a rejected round or a rejected
 * single-hop settlement (clean twin), and never upgrades an oracle the host cannot route.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { CodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'

const origin = 'http://127.0.0.1:1'
const SCRIPT = "await kovo.prove('file_boundary', { mode: 'read' })"

function harness(
  opts: { readonly bindSink?: boolean; readonly record?: boolean; readonly factLog?: boolean } = {},
) {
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
    confirmedPersisted: 0,
  }
  const artifacts: string[] = []
  const events: Array<{ type: string; data: unknown }> = []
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
          event: (_runId, type, _message, data) => void events.push({ type, data }),
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {}, // no durable run board in this harness
          ...(opts.factLog === false ? {} : { factLog }),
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
  return { kernel, factLog, confirms, artifacts, events, verdicts, counters }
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

test('clean twin: an oracle the host cannot route fails closed with oracle_not_routable (0 FP)', async t => {
  const unroutable = 'not_a_registered_oracle'
  stubHost(t, confirmed(unroutable))
  const h = harness()
  const out = await h.kernel.runProofScript(proof(unroutable))
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'oracle_not_routable')
  assert.equal(out.failedStage, 'finding_sink_settlement')
  assert.equal(h.confirms.length, 0, 'an unroutable oracle never reaches the sink')
  assert.deepEqual(h.artifacts, [])
  assert.equal(h.counters.get('kernel.script_sink_rejected.oracle_not_routable'), 1)
})

test('classes verify_finding knows persist directly through the FindingSink (no verifyFinding re-settlement)', async t => {
  stubHost(t, confirmed('cross_tenant_read'))
  const h = harness()
  const out = await h.kernel.runProofScript(proof('cross_tenant_read'))
  assert.equal(out.confirmed, true)
  assert.equal(out.receiptId, 'finding-1')
  assert.equal(h.confirms.length, 1)
  assert.equal(h.confirms[0]!.vulnClass, 'bola')
  assert.deepEqual(h.confirms[0]!.finding.exchangeIds, [
    'r1-control',
    'r1-probe',
    'r2-control',
    'r2-probe',
  ])
  assert.match(h.confirms[0]!.finding.reason, /2 isolated rounds/)
  assert.equal(h.counters.get('kernel.script_host_receipt_persisted'), 1)
  assert.deepEqual(h.artifacts, ['finding-1'])
})

test('a host-settled sub-class (round vulnClass) is the persisted class under the canonical route', async t => {
  const outcome = confirmed('query_differential')
  stubHost(t, {
    ...outcome,
    receipt: {
      round1: { vulnClass: 'sqli_boolean', exchangeIds: ['r1-control', 'r1-probe'] },
      round2: { vulnClass: 'nosqli', exchangeIds: ['r2-control', 'r2-probe'] },
    },
  })
  const h = harness()
  const out = await h.kernel.runProofScript(proof('query_differential'))
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.equal(h.confirms.length, 1)
  assert.equal(h.confirms[0]!.vulnClass, 'nosqli', 'the confirming (round-2) class wins')
  assert.match(h.confirms[0]!.artifact.title, /query_differential/, 'canonical route oracle')
})

test('an oracle the host cannot route stays the host rejection and is recorded as a run event', async t => {
  stubHost(t, {
    confirmed: false,
    oracle: 'made_up_oracle',
    round: 1,
    reasonCode: 'oracle_not_routable',
    hint: 'route hint',
  })
  const h = harness()
  const out = await h.kernel.runProofScript(proof('made_up_oracle'))
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'oracle_not_routable')
  assert.equal(out.hint, 'route hint')
  assert.equal(h.confirms.length, 0)
  assert.equal(h.counters.get('kernel.script_unroutable'), 1)
  assert.deepEqual(h.events, [
    { type: 'kernel.script_unroutable', data: { oracle: 'made_up_oracle' } },
  ])
})

/** Anonymous control 401 + forged-token probe on the same admin path (`vulnerable`: the probe reads it). */
function recordAuthBypass(log: ReturnType<typeof createHostFactLog>, vulnerable: boolean): void {
  const path = '/api/v1/admin/settings'
  log.recordExchange({
    exchangeId: 'sh-ctl',
    method: 'GET',
    origin,
    pathAndQuery: path,
    status: 401,
    rawResponseBody: '{"error":"unauthorized"}',
    timestampMs: 1000,
    cleanSession: true,
    actor: 'anonymous',
  })
  log.recordExchange({
    exchangeId: 'sh-prb',
    method: 'GET',
    origin,
    pathAndQuery: path,
    status: vulnerable ? 200 : 401,
    requestHeaders: {
      authorization: 'Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.',
    },
    rawResponseBody: vulnerable
      ? '{"admin":true,"email":"root@tenant.example","apiKeys":["k_01"]}'
      : '{"error":"unauthorized"}',
    timestampMs: 1100,
    cleanSession: true,
    actor: 'anonymous',
  })
}

const singleHop = {
  oracle: 'auth_state_machine',
  hypothesis: 'forged token reads admin settings',
  evidenceRefs: ['sh-prb', 'sh-ctl'],
}

test('kernel.prove settles single-hop through the kernel and persists directly through the FindingSink', async () => {
  const h = harness({ record: false })
  recordAuthBypass(h.factLog, true)
  const out = await h.kernel.prove(singleHop)
  assert.deepEqual(out, {
    confirmed: true,
    oracle: 'auth_state_machine',
    reasonCode: out.reasonCode,
    receiptId: 'finding-1',
  })
  assert.equal(h.confirms.length, 1)
  const c = h.confirms[0]!
  assert.equal(c.vulnClass, 'auth_bypass')
  assert.equal(c.path, '/api/v1/admin/settings')
  assert.deepEqual(c.finding.exchangeIds, ['sh-ctl', 'sh-prb'])
  assert.equal(c.receipt.verification.confirmed, true)
  assert.match(c.finding.reason, /single-hop settlement/)
  assert.equal(h.counters.get('kernel.prove_calls'), 1)
  assert.equal(h.counters.get('kernel.confirmed'), 1)
  assert.equal(h.counters.get('kernel.prove_host_receipt_persisted'), 1)
})

test('clean twin: a kernel-rejected single-hop prove never reaches the sink (0 FP)', async () => {
  const h = harness({ record: false })
  recordAuthBypass(h.factLog, false)
  const out = await h.kernel.prove(singleHop)
  assert.equal(out.confirmed, false)
  assert.equal(out.receiptId, undefined)
  assert.equal(h.confirms.length, 0)
  assert.equal(h.counters.get('kernel.confirmed'), undefined)
  assert.equal(h.counters.get(`kernel.rejected.${out.reasonCode}`), 1)
  const forged = await h.kernel.prove({ ...singleHop, evidenceRefs: ['sh-prb', 'forged'] })
  assert.equal(forged.reasonCode, 'evidence_not_in_fact_log')
  assert.equal(h.confirms.length, 0)
})

test('kernel.prove fails closed without a fact log or a bound sink', async () => {
  const noLog = harness({ factLog: false })
  const out = await noLog.kernel.prove(singleHop)
  assert.deepEqual(out, {
    confirmed: false,
    oracle: 'auth_state_machine',
    reasonCode: 'seam_fact_log_absent',
  })
  assert.equal(noLog.counters.get('kernel.rejected.seam_fact_log_absent'), 1)
  const unbound = harness({ record: false, bindSink: false })
  recordAuthBypass(unbound.factLog, true)
  const refused = await unbound.kernel.prove(singleHop)
  assert.deepEqual(refused, {
    confirmed: false,
    oracle: 'auth_state_machine',
    reasonCode: 'host_receipt_sink_unbound',
  })
  assert.equal(unbound.counters.get('kernel.rejected.host_receipt_sink_unbound'), 1)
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
    oobEventIds: [],
    target: { kind: 'probe_exchange', exchangeId: 'r1-probe' },
    settlement: 'two_round',
  } as const
  assert.equal(persist({ ...receipt, confirmed: false }), null)
  assert.equal(confirms.length, 0)
  // The ref carries the FindingSink's calibration (the run-shared receipt capsule reads it).
  assert.deepEqual(persist({ ...receipt, confirmed: true }), {
    findingId: 'finding-1',
    created: true,
    calibration: { severity: 'medium', cvssScore: 6.5, primitive: 'path_traversal' },
  })
  assert.equal(confirms[0]?.receipt.verification.confirmed, true)
})

test('every final seam verdict emits one structured verify_result event (codes + ids only, 0 verifyFinding)', async t => {
  const proofHost = harness()
  stubHost(t, confirmed('file_boundary'))
  await proofHost.kernel.runProofScript(proof('file_boundary'))
  assert.deepEqual(proofHost.verdicts, [
    {
      verified: true,
      outcome: 'confirmed',
      mode: 'two_round',
      source: 'agent_prove',
      oracleId: 'file_boundary',
      findingId: 'finding-1',
      targetMethod: 'GET',
      targetPath: '/files',
      targetRouteSource: 'decisive_exchange',
      targetExchangeId: 'r2-probe',
    },
  ])
  const twin = harness({ record: false })
  recordAuthBypass(twin.factLog, false)
  const rejected = await twin.kernel.prove(singleHop)
  const forged = await twin.kernel.prove({ ...singleHop, evidenceRefs: ['forged'] })
  assert.deepEqual(
    twin.verdicts.map(v => [
      v['verified'],
      v['mode'],
      v['source'],
      v['failedStage'],
      v['rejectedBy'],
      v['targetRouteSource'],
    ]),
    [
      [false, 'single_hop', 'floor', 'kernel_prove', rejected.reasonCode, 'evidence_ref'],
      [false, 'single_hop', 'floor', 'kernel_prove', forged.reasonCode, 'unattributed'],
    ],
  )
  assert.equal(forged.reasonCode, 'evidence_not_in_fact_log')
})

test('a host-confirmed multiplexed operation carries its host-stamped protocol opId to the sink; REST omits it', async t => {
  stubHost(t, confirmed('cross_tenant_read'))
  const h = harness({ record: false })
  const gql = (exchangeId: string, field: string) =>
    h.factLog.recordExchange({
      exchangeId,
      origin,
      method: 'POST',
      pathAndQuery: '/graphql',
      status: 200,
      actor: 'alice',
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ query: `query { ${field}(id: "p1") { id } }` }),
    })
  gql('r1-control', 'project')
  gql('r1-probe', 'project')
  gql('r2-control', 'project')
  gql('r2-probe', 'project')
  const out = await h.kernel.runProofScript(proof('cross_tenant_read'))
  assert.equal(out.confirmed, true)
  assert.equal(h.confirms[0]!.opId, 'gql:query:project')
  assert.equal(h.confirms[0]!.path, '/graphql')

  // Clean twin: the REST harness never invents an opId (REST fingerprints stay byte-identical).
  const rest = harness()
  await rest.kernel.runProofScript(proof('cross_tenant_read'))
  assert.equal(rest.confirms[0]!.opId, undefined)
})

test('explore auto-matrix rows settle as source explore_auto_matrix; a clean no-wire-leak sweep links pre-kernel', async t => {
  const rowOutcome = (reasonCode: string): ProofScriptOutcome => ({
    confirmed: false,
    oracle: 'tenancy_canary',
    round: 1,
    failedStage: 'auto_matrix',
    reasonCode,
  })
  const explored = {
    ok: true,
    exitCode: 0,
    consoleLines: [],
    notes: [],
    exchanges: [],
    browserExchanges: 0,
    autoSettle: NO_AUTO_SETTLE,
    autoMatrix: [
      {
        owner: 'alice',
        replay: { trigger: 'canary_bytes' },
        url: `${origin}/api/r0/5100`,
        endpoint: `GET ${origin}/api/r0/:id`,
        verdict: { kind: 'pending' },
      },
      {
        owner: 'alice',
        replay: { trigger: 'canary_bytes' },
        url: `${origin}/api/r1/5101`,
        endpoint: `GET ${origin}/api/r1/:id`,
        verdict: { kind: 'pending' },
      },
    ],
  } as const
  t.mock.method(
    CodingProveHost.prototype,
    'runExploreScript',
    async (): ReturnType<CodingProveHost['runExploreScript']> => explored,
  )
  const settled = [rowOutcome('auto_matrix_no_wire_leak'), rowOutcome('attacker_already_entitled')]
  t.mock.method(
    CodingProveHost.prototype,
    'runProofScriptDecisive',
    async (): ReturnType<CodingProveHost['runProofScriptDecisive']> => ({
      outcome: settled.shift()!,
      probeExchangeId: 'r1-probe',
    }),
  )
  const h = harness()
  const out = await h.kernel.runExploreScript({
    script: "await kovo.http('alice', '/api/r0/5100')",
    autoMatrix: { kind: 'ungated', reason: 'no_engine_stop_gate' },
  })
  assert.deepEqual(
    (out.autoMatrix ?? []).map(r => r.verdict.kind === 'rejected' && r.verdict.reasonCode),
    ['auto_matrix_no_wire_leak', 'attacker_already_entitled'],
  )
  assert.deepEqual(
    h.verdicts.map(v => [v['source'], v['rejectedBy']]),
    [
      ['explore_auto_matrix', 'auto_matrix_no_wire_leak'],
      ['explore_auto_matrix', 'attacker_already_entitled'],
    ],
  )
  // Only the clean sweep links pre-kernel; the kernel rejection keeps its kernel linkage path.
  assert.equal(h.counters.get('kis.verify_result_pre_kernel_reject_count'), 1)
  assert.equal(h.counters.get('kernel.pre_kernel.auto_matrix_no_wire_leak'), 1)
  assert.equal(h.counters.get('kernel.rejected.attacker_already_entitled'), 1)
  assert.equal(h.counters.get('kernel.rejected.missing_host_victim_canary'), undefined)
  assert.equal(h.counters.get('kernel.rejected.auto_matrix_no_wire_leak'), undefined)
})

test('a sink-refused downgrade keeps the confirmed outcome cleanup warnings (never swallowed)', async t => {
  const cleanupWarnings = [
    { kind: 'non_2xx', round: 2, method: 'DELETE', path: '/files/tmp', status: 500 },
    { kind: 'threw', round: 1, name: 'TypeError', message: 'cleanup failed' },
  ] as const
  for (const [label, oracle, opts, reasonCode] of [
    ['unroutable', 'not_a_registered_oracle', {}, 'oracle_not_routable'],
    ['sink refusal', 'file_boundary', { bindSink: false }, 'host_receipt_sink_unbound'],
  ] as const) {
    stubHost(t, { ...confirmed(oracle), cleanupWarnings })
    const out = await harness(opts).kernel.runProofScript(proof(oracle))
    t.mock.restoreAll()
    assert.equal(out.confirmed, false, label)
    assert.equal(out.reasonCode, reasonCode, label)
    assert.deepEqual(out.cleanupWarnings, cleanupWarnings, label)
  }
})
