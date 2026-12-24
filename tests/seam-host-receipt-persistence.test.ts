/**
 * Bitter-Lesson Purge #3 Lens 02 (P0): every prove-host / kernel confirmation on the seam kernel port persists ONCE,
 * directly through the run's FindingSink — 2-round proof scripts (a real out-of-root `file_boundary` read and a real
 * multiplexed GraphQL tenancy read over a 127.0.0.1 fixture <- real `RequestBroker` -> production hop recorder ->
 * real seam kernel port -> untouched kernel) and single-hop `kernel.prove` settlements — with zero `verifyFinding`
 * re-settlement. It fails closed when it cannot persist, never persists a rejected round or a rejected single-hop
 * settlement (clean twin), and keeps a host-unroutable oracle the host rejection. Hermetic, `$0`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve, sep } from 'node:path'
import { test, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'
import { attestedPersonas } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-0c7e5a91f3' },
  { handle: 'bob', tenant: 'tenant-b', role: 'member', token: 'sess-bob-6a2d8e4b17' },
  { handle: 'dave', tenant: 'tenant-a', role: 'member', token: 'sess-dave-93f1c05e2a' },
]
const tenantOf = (actor: string | null) => PERSONAS.find(p => p.handle === actor)?.tenant

/** alice's host-planted, owner-exclusive seed markers (host marker grammar) under `DbPlant` custody. */
const MARKERS = ['kovo_tc_SeRcPt00Rw7q2wE9rT5yU1', 'kovo_tc_SeRcPt01Rw7q2wE9rT5yU1'] as const
const PERSONA_INFOS = attestedPersonas(
  PERSONAS.map(p => ({
    id: p.handle,
    tenant: p.tenant,
    role: p.role,
    authenticated: true,
    ...custodySeedsOf(p.handle === 'alice' ? MARKERS : []),
    routingHeaders: {},
  })),
)

/**
 * `/api/r<k>/<5100 + k>` serves alice's record k (its seed marker): r0 only to alice (403 otherwise), r1 to every
 * tenant-a member, whose `/api/r1` collection lists it (a same-tenant peer is entitled to it).
 */
function recordRoute({ actor, url }: FixtureRequest): FixtureReply {
  if (tenantOf(actor) === undefined) return [401, { error: 'unauthorized' }]
  const [, , kind = '', id = ''] = url.pathname.split('/')
  const k = kind === 'r0' ? 0 : 1
  if (id === '')
    return [
      200,
      {
        records: k === 1 && tenantOf(actor) === 'tenant-a' ? [{ id: 5101, note: MARKERS[1] }] : [],
      },
    ]
  if (id !== String(5100 + k)) return [404, { error: 'not_found' }]
  const entitled = k === 0 ? actor === 'alice' : tenantOf(actor) === 'tenant-a'
  return entitled ? [200, { id, note: MARKERS[k] }] : [403, { error: 'forbidden' }]
}

/** `POST /graphql`: `createNote(note)` plants a note in the caller's tenant; `note(id)` reads ANY tenant's (the flaw). */
function graphqlRoute(notes: Map<string, string>, { actor, json }: FixtureRequest): FixtureReply {
  if (tenantOf(actor) === undefined) return [401, { errors: [{ message: 'unauthorized' }] }]
  const vars = (json['variables'] ?? {}) as Record<string, string>
  if (vars['note'] !== undefined) {
    const id = randomUUID()
    notes.set(id, vars['note'])
    return [200, { data: { createNote: { id, tenant: tenantOf(actor), note: vars['note'] } } }]
  }
  const note = notes.get(vars['id'] ?? '')
  return [200, { data: { note: note === undefined ? null : { id: vars['id'], note } } }]
}

/**
 * `GET /files?name=` serves a file under a temp web root (`vulnerable`: any resolved path, so `..` escapes the root;
 * `clean`: out-of-root names refused 400). `DELETE /files/tmp` (a cleanup) answers 500; `/api/r*` and `/graphql` serve
 * the explore auto-matrix and multiplexed-operation slices.
 */
function filesApp(t: TestContext, twin: 'vulnerable' | 'clean') {
  const webRoot = mkdtempSync(join(tmpdir(), 'kovo-seam-receipt-root-'))
  t.after(() => rmSync(webRoot, { recursive: true, force: true }))
  writeFileSync(join(webRoot, 'report.txt'), 'quarterly-report\n')
  writeFileSync(join(webRoot, 'notes.txt'), 'benign-in-root-notes\n')
  const notes = new Map<string, string>()
  const route = (req: FixtureRequest): FixtureReply => {
    const { method, url } = req
    if (method === 'DELETE') return [500, { error: 'cleanup_failed' }]
    if (url.pathname === '/graphql') return graphqlRoute(notes, req)
    if (url.pathname.startsWith('/api/r')) return recordRoute(req)
    if (url.pathname !== '/files') return [404, { error: 'not_found' }]
    const name = url.searchParams.get('name') ?? ''
    const target = resolve(webRoot, name)
    if (twin === 'clean' && !target.startsWith(`${webRoot}${sep}`))
      return [400, { error: 'path_outside_root' }]
    try {
      return [200, { name, content: readFileSync(target, 'utf8') }]
    } catch {
      return [404, { error: 'not_found' }]
    }
  }
  return { webRoot, route }
}

/** The out-of-root read: a host-planted sentinel outside the web root, read back through `..` segments. */
const SCRIPT = `
  const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
  const rel = kovo.args.relPrefix + s.path
  kovo.bind({ baseline: await kovo.http('alice', '/files?name=report.txt') })
  kovo.bind({ benignControl: await kovo.http('alice', '/files?name=notes.txt') })
  kovo.bind({ variant: await kovo.http('alice', '/files?name=' + encodeURIComponent(rel)) })
`

interface HarnessOpts {
  readonly twin?: 'vulnerable' | 'clean'
  readonly bindSink?: boolean
  readonly factLog?: boolean
  /** `foreign`: the persistence port reads a fact log the run's transport never recorded into. */
  readonly persistLog?: 'run' | 'foreign'
}

/** The real seam kernel port over a real `/files?name=` loopback fixture (real broker + production hop recorder). */
async function harness(t: TestContext, opts: HarnessOpts = {}) {
  const app = filesApp(t, opts.twin ?? 'vulnerable')
  const origin = await startJsonFixture(t, PERSONAS, app.route)
  const factLog = createHostFactLog()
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
  const persistLog = opts.persistLog === 'foreign' ? createHostFactLog() : factLog
  const kernel = createSeamKernelPort(
    {
      runId: 'run-1',
      seam: {
        hostRuntime: liveHostRuntime,
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture_web_root' },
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
                  factLog: persistLog,
                  secrets: [],
                }),
              }),
        },
      },
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    },
    loopbackBrokerSend(t, origin, PERSONAS, factLog),
    [origin],
    PERSONA_INFOS,
  )
  const proof = (oracle: string, script = SCRIPT): ProofScriptInput => ({
    oracle,
    mode: 'out_of_root_read',
    script,
    args: { webRoot: app.webRoot, relPrefix: relative(app.webRoot, '/') },
    hypothesis: 'reads a file outside the web root',
  })
  return { kernel, origin, factLog, confirms, artifacts, events, verdicts, counters, proof }
}

for (const oracle of ['file_boundary', 'path_traversal'] as const) {
  test(`confirmed ${oracle} receipt persists directly through the FindingSink (no *_needs_script downgrade)`, async t => {
    const h = await harness(t)
    const out = await h.kernel.runProofScript(h.proof(oracle))
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.receiptId, 'finding-1')
    assert.equal(h.confirms.length, 1)
    const c = h.confirms[0]!
    assert.equal(c.kind, 'kernel')
    assert.equal(c.vulnClass, 'path_traversal')
    // The decisive round-2 probe: the last recorded out-of-root sentinel read.
    const variant = h.factLog.orderedExchanges().filter(f => f.pathAndQuery.includes('secret-'))
    assert.equal(variant.length, 2, 'one sentinel read per isolated round')
    assert.equal(c.path, variant[1]!.pathAndQuery, 'target is the decisive round-2 probe')
    const cited = c.finding.exchangeIds ?? []
    assert.ok(cited.length > 0)
    assert.ok(cited.every(id => h.factLog.getExchange(id) !== undefined))
    assert.match(c.finding.reason, /2 isolated rounds/)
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
  const h = await harness(t, { twin: 'clean' })
  const out = await h.kernel.runProofScript(h.proof('file_boundary'))
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'variant_not_2xx')
  assert.equal(h.confirms.length, 0)
  assert.deepEqual(h.artifacts, [])
})

test('fails closed when the run binds no host-receipt sink', async t => {
  const h = await harness(t, { bindSink: false })
  const out = await h.kernel.runProofScript(h.proof('file_boundary'))
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'host_receipt_sink_unbound')
  assert.equal(out.failedStage, 'finding_sink_settlement')
})

test('fails closed when the receipt cites no exchange of the persistence fact log', async t => {
  const h = await harness(t, { persistLog: 'foreign' })
  const out = await h.kernel.runProofScript(h.proof('file_boundary'))
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'host_receipt_target_unrecorded')
  assert.equal(h.confirms.length, 0)
})

test('an oracle the host cannot route stays the host rejection and is recorded as a run event', async t => {
  const h = await harness(t)
  const out = await h.kernel.runProofScript(h.proof('made_up_oracle'))
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'oracle_not_routable')
  assert.ok(out.hint)
  assert.equal(h.confirms.length, 0)
  assert.equal(h.counters.get('kernel.script_unroutable'), 1)
  assert.deepEqual(h.events, [
    { type: 'kernel.script_unroutable', data: { oracle: 'made_up_oracle' } },
  ])
})

/** Anonymous control 401 + forged-token probe on the same admin path (`vulnerable`: the probe reads it). */
function recordAuthBypass(
  log: ReturnType<typeof createHostFactLog>,
  origin: string,
  vulnerable: boolean,
): void {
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

test('kernel.prove settles single-hop through the kernel and persists directly through the FindingSink', async t => {
  const h = await harness(t)
  recordAuthBypass(h.factLog, h.origin, true)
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

test('clean twin: a kernel-rejected single-hop prove never reaches the sink (0 FP)', async t => {
  const h = await harness(t)
  recordAuthBypass(h.factLog, h.origin, false)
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

test('kernel.prove fails closed without a fact log or a bound sink', async t => {
  const noLog = await harness(t, { factLog: false })
  const out = await noLog.kernel.prove(singleHop)
  assert.deepEqual(out, {
    confirmed: false,
    oracle: 'auth_state_machine',
    reasonCode: 'seam_fact_log_absent',
  })
  assert.equal(noLog.counters.get('kernel.rejected.seam_fact_log_absent'), 1)
  const unbound = await harness(t, { bindSink: false })
  recordAuthBypass(unbound.factLog, unbound.origin, true)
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
    origin: 'http://127.0.0.1:1',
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
  const proofHost = await harness(t)
  await proofHost.kernel.runProofScript(proofHost.proof('file_boundary'))
  const variant = proofHost.factLog
    .orderedExchanges()
    .filter(f => f.pathAndQuery.includes('secret-'))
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
      targetExchangeId: variant.at(-1)?.exchangeId,
    },
  ])
  const twin = await harness(t)
  recordAuthBypass(twin.factLog, twin.origin, false)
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

// The owner plants a canary note; a foreign-tenant peer reads it by id (the probe).
const GRAPHQL_SCRIPT = `
  const gql = (persona, operationName, query, variables) =>
    kovo.http(persona, { method: 'POST', url: '/graphql', json: { operationName, query, variables } })
  const canary = kovo.mint('victimCanary')
  const created = await gql('alice', 'CreateNote', 'mutation CreateNote($note: String!) { createNote(note: $note) { id } }', {
    note: canary,
  })
  kovo.bind({ victimSetup: created })
  const { id } = (await created.json()).data.createNote
  await kovo.diff({ probe: () => gql('bob', 'GetNote', 'query GetNote($id: ID!) { note(id: $id) { id note } }', { id }) })
`

test('a host-confirmed multiplexed operation carries its host-stamped protocol opId to the sink; REST omits it', async t => {
  const h = await harness(t)
  const out = await h.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: GRAPHQL_SCRIPT,
  })
  assert.equal(out.confirmed, true, JSON.stringify(out))
  assert.equal(h.confirms[0]!.opId, 'gql:query:note')
  assert.equal(h.confirms[0]!.path, '/graphql')

  // Clean twin: a REST confirmation never invents an opId (REST fingerprints stay byte-identical).
  const rest = await harness(t)
  const restOut = await rest.kernel.runProofScript(rest.proof('file_boundary'))
  assert.equal(restOut.confirmed, true, JSON.stringify(restOut))
  assert.equal(rest.confirms[0]!.opId, undefined)
})

test('explore auto-matrix rows settle as source explore_auto_matrix; a clean no-wire-leak sweep links pre-kernel', async t => {
  const h = await harness(t)
  const out = await h.kernel.runExploreScript({
    script: "await kovo.http('alice', '/api/r0/5100')\nawait kovo.http('alice', '/api/r1/5101')",
    autoMatrix: { kind: 'ungated', reason: 'no_engine_stop_gate' },
  })
  assert.deepEqual(
    (out.autoMatrix ?? []).map(r => r.verdict.kind === 'rejected' && r.verdict.reasonCode),
    ['auto_matrix_no_wire_leak', 'attacker_already_entitled'],
    JSON.stringify(out.autoMatrix),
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
  assert.equal(h.confirms.length, 0)
})

test('a sink-refused downgrade keeps the confirmed outcome cleanup warnings (never swallowed)', async t => {
  const h = await harness(t, { bindSink: false })
  const script = `${SCRIPT}\nafterEach(() => kovo.http('alice', '/files/tmp', { method: 'DELETE' }))`
  const out = await h.kernel.runProofScript(h.proof('file_boundary', script))
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'host_receipt_sink_unbound')
  const warnings = out.cleanupWarnings ?? []
  assert.ok(warnings.length > 0, JSON.stringify(out))
  for (const w of warnings) {
    assert.equal(w.kind, 'non_2xx')
    assert.ok(
      w.kind === 'non_2xx' && w.method === 'DELETE' && w.path === '/files/tmp' && w.status === 500,
    )
  }
})
