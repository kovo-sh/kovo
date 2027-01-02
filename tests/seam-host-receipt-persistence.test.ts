/**
 * Bitter-Lesson Purge #3 Lens 02 (P0): every prove-host / kernel confirmation on the seam kernel port persists ONCE,
 * directly through the run's FindingSink — 2-round proof scripts (a real out-of-root `file_boundary` read and a real
 * multiplexed GraphQL tenancy read over a 127.0.0.1 fixture <- real `RequestBroker` -> production hop recorder ->
 * real seam kernel port -> untouched kernel) — with zero `verifyFinding` re-settlement. It fails closed when it cannot
 * persist, never persists a rejected round (clean twin), and keeps a host-unroutable oracle the host rejection. Hermetic, `$0`.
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
import { SharedReceiptCapsules } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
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
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'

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

interface NoteRow {
  readonly tenant: string
  readonly note: string
}

/** `POST /graphql`: `createNote(note)` plants a note in the caller's tenant; `note(id)` serves its own tenant and, the flaw, a signed-out caller. */
function graphqlRoute(notes: Map<string, NoteRow>, { actor, json }: FixtureRequest): FixtureReply {
  const tenant = tenantOf(actor)
  const vars = (json['variables'] ?? {}) as Record<string, string>
  if (tenant === undefined && vars['id'] === undefined)
    return [401, { errors: [{ message: 'unauthorized' }] }]
  if (vars['note'] !== undefined) {
    const id = randomUUID()
    notes.set(id, { tenant: `${tenant}`, note: vars['note'] })
    return [200, { data: { createNote: { id, tenant, note: vars['note'] } } }]
  }
  const row = notes.get(vars['id'] ?? '')
  if (row !== undefined && tenant !== undefined && row.tenant !== tenant)
    return [403, { errors: [{ message: 'forbidden' }] }]
  return [200, { data: { note: row === undefined ? null : { id: vars['id'], note: row.note } } }]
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
  const notes = new Map<string, NoteRow>()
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
  await kovo.control('baseline', () => kovo.user('alice').fetch('/files?name=report.txt'))
  await kovo.control('benignControl', () => kovo.user('alice').fetch('/files?name=notes.txt'))
  await kovo.control('variant', () => kovo.user('alice').fetch('/files?name=' + encodeURIComponent(rel)))
`

interface HarnessOpts {
  readonly twin?: 'vulnerable' | 'clean'
  readonly bindSink?: boolean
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
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture_web_root' },
        onEvent: (kind, _message, detail) => {
          if (kind === 'v9.option7.verify_result') verdicts.push(detail)
        },
        storage: {
          event: (_runId, type, _message, data) => void events.push({ type, data }),
          recordProofAttempt: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {}, // no durable run board in this harness
          factLog,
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
      counters,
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
  const twin = await harness(t, { twin: 'clean' })
  const rejected = await twin.kernel.runProofScript(twin.proof('file_boundary'))
  const unroutable = await twin.kernel.runProofScript(twin.proof('made_up_oracle'))
  assert.deepEqual(
    twin.verdicts.map(v => [
      v['verified'],
      v['mode'],
      v['source'],
      v['rejectedBy'],
      v['targetRouteSource'],
    ]),
    [
      [false, 'two_round', 'agent_prove', rejected.reasonCode, 'decisive_exchange'],
      [false, 'two_round', 'agent_prove', unroutable.reasonCode, 'unattributed'],
    ],
  )
  assert.equal(unroutable.reasonCode, 'oracle_not_routable')
})

// The owner plants a canary note; a foreign-tenant peer is refused it and a signed-out caller reads it by id.
const GRAPHQL_SCRIPT = `
  const gql = (persona, operationName, query, variables) =>
    kovo.user(persona).fetch('/graphql', { method: 'POST', json: { operationName, query, variables } })
  const canary = kovo.mint('victimCanary')
  const created = await kovo.setup(() =>
    gql('alice', 'CreateNote', 'mutation CreateNote($note: String!) { createNote(note: $note) { id } }', { note: canary }))
  const { id } = (await created.json()).data.createNote
  const read = who => gql(who, 'GetNote', 'query GetNote($id: ID!) { note(id: $id) { id note } }', { id })
  await gql('anonymous', 'CreateNote', 'mutation CreateNote($note: String!) { createNote(note: $note) { id } }', { note: 'draft' })
  await read('bob')
  await kovo.probe(() => read('anonymous'))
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

test('an explore round over planted rows settles nothing: no verdict, no kernel request, no finding', async t => {
  const h = await harness(t)
  const out = await h.kernel.runExploreScript({
    script:
      "await kovo.user('alice').fetch('/api/r0/5100')\nawait kovo.user('alice').fetch('/api/r1/5101')",
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  assert.equal(out.exchanges.length, 2, 'only the hops the script sent')
  assert.deepEqual(h.verdicts, [])
  assert.equal(h.counters.get('kernel.prove_calls'), undefined)
  assert.equal(h.confirms.length, 0)
})

test('a sink-refused downgrade keeps the confirmed outcome cleanup warnings (never swallowed)', async t => {
  const h = await harness(t, { bindSink: false })
  const script = `${SCRIPT}\nafterEach(() => kovo.user('alice').fetch('/files/tmp', { method: 'DELETE' }))`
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

test('the published host proof names the same mutation its persisted finding is keyed by', async t => {
  const capsules = new SharedReceiptCapsules({ runId: 'run-1', secrets: () => [], count: () => {} })
  t.after(() => capsules.dispose())
  const h = await harness(t)
  const tenancy = { oracle: 'tenancy_canary', mode: 'read', script: GRAPHQL_SCRIPT }
  const name = { kind: 'param', name: 'name', location: 'query' }
  for (const [proof, mutation] of [
    [tenancy, { kind: 'whole_operation' }],
    [h.proof('file_boundary'), { kind: 'input', input: name }],
  ] as const) {
    const out = await h.kernel.runProofScript(proof)
    assert.ok(out.confirmed && out.receiptId, JSON.stringify(out))
    const published = capsules.takeHostProof(out.receiptId)
    assert.deepEqual(published?.mutation, mutation)
    assert.deepEqual(published?.mutation, h.confirms.at(-1)!.mutation)
  }
})
