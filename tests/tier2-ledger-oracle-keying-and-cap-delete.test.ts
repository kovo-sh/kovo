/**
 * OPUS56 C2: Tier 2 lead intake and the run route ledger, over real capture / selector / ledger code (no internal mocks).
 *   1. causal, `header_contract` and scenario capsules read back (the one capsule reader) with their kernel input's
 *      sealed arms as `facts` (they read back `facts: []`, so the wire selector never bound their probe:
 *      `probe_operation_unbound`); capture persists exactly one copy of each arm (`facts: []`) and replay is unchanged;
 *   2. a premise-verified bodyless `204` RBAC write captured by `captureIntraTenantRbacSnapshot` (persisted label
 *      `access_control`) routes to Tier 2 as `structural_block`, exactly like its `intra_tenant_rbac` spellings;
 *   3. the selector persists every admissible lead and every distinct-object alternate witness (no pre-persistence cap);
 *   4. route-ledger settlement is keyed by oracle: one oracle's verdict never retires (nor pre-empts) a `foreign_canary`,
 *      and an auto-matrix wire leak retires only on its own oracle's verdict;
 *   5. a truncated (`inconclusive`) auto-matrix sweep is never settled as a clean `no_wire_leak`: re-offered once, then
 *      settled as `sweep_inconclusive`, and it never settles its operation in the route ledger.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import type { ExploreAutoMatrixRow } from '../src/server/core/ports/explore-auto-matrix.ts'
import type {
  ExploreScriptExchange,
  ExploreScriptOutcome,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  SwarmRouteLedger,
  type WireAnomaly,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createHostVerifiedExchangeWitness,
  createKernel,
  evaluateHeaderContract,
  type CausalProofRequest,
  type HeaderContractInput,
  type IntraTenantRbacInput,
} from '../src/server/kernel/index.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { settleExploreAutoMatrix } from '../src/server/verify/coding-prove/prove-explore-auto-matrix.ts'
import { ExploreReplayLedger } from '../src/server/verify/coding-prove/wire-replay-matrix.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { selectUnprovedExploreLeads } from '../src/server/verify/leads/explore-lead-admission.ts'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import {
  captureCausalProofSnapshot,
  captureHeaderContractSnapshot,
  captureIntraTenantRbacSnapshot,
  readKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureScenarioSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** Persist through the real sanitizer + `kis-cas/v3` codec, then read back through the one capsule reader. */
function persistAndRead(snapshot: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  let blobs: Parameters<typeof kisInsertExchangeResolver>[0] = []
  let json = ''
  const saved = saveKernelInputSnapshot(
    {
      insertKernelInputSnapshot: row => {
        blobs = row.exchanges ?? []
        json = row.snapshotJson
        return { ...row, id: 'kis-1', attemptIndex: 0, createdAt: 0 } as never
      },
    },
    snapshot,
    { runId: 'run-1' },
  )
  assert.equal(saved.saved, true)
  const read = readKernelInputSnapshot(json, kisInsertExchangeResolver(blobs))
  assert.ok(read.ok, read.ok ? '' : read.reason)
  return read.snapshot
}

const factById = (s: KernelInputSnapshotV1, id: string | null | undefined): KisFact | undefined =>
  s.facts.find(f => f.exchangeId === id)

// ------------------------------------------------------------------------------------------------
// 1. Tier 2 facts on causal / header_contract / scenario capsules
// ------------------------------------------------------------------------------------------------

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
const NOTE = '/api/notes/n-1'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const read = (who: string | null, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: `${NOTE}?view=full`,
  requestHeaders: { accept: 'application/json', ...(who === null ? {} : { cookie: `sid=${who}` }) },
  ...(who === null ? {} : { actorPersona: who }),
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
/** ex-1 owner create, ex-2 anon read 401, ex-3 outsider read 403, ex-4 owner baseline, ex-5 anon PATCH, ex-6 readback. */
function missingAuthRequest(): Extract<CausalProofRequest, { family: 'missing_authentication' }> {
  const raws: Raw[] = [
    {
      method: 'POST',
      pathAndQuery: '/api/notes',
      requestHeaders: { cookie: 'sid=owner', 'content-type': 'application/json' },
      actorPersona: 'owner',
      requestBody: '{"code":"0"}',
      status: 201,
      responseHeaders: JSON_HDR,
      responseBody: JSON.stringify({ id: 'n-1', code: '0' }),
    },
    read(null, 401, { error: 'denied' }),
    read('outsider', 403, { error: 'denied' }),
    read('owner', 200, { id: 'n-1', code: '0' }),
    {
      method: 'PATCH',
      pathAndQuery: NOTE,
      requestHeaders: { accept: 'application/json', 'content-type': 'application/json' },
      requestBody: JSON.stringify({ code: MINT }),
      status: 200,
      responseHeaders: JSON_HDR,
      responseBody: JSON.stringify({ id: 'n-1', code: MINT }),
    },
    read('owner', 200, { id: 'n-1', code: MINT }),
  ]
  const id = (n: number): string => `ex-${n}`
  return {
    family: 'missing_authentication',
    ledger: raws.map((r, i) => ({ origin: ORIGIN, ...r, exchangeId: id(i + 1), seq: i + 1 })),
    premises: [],
    probe: id(5),
    control: { kind: 'anon_read_denied', anonRead: id(2), outsiderRead: id(3) },
    mutation: {
      kind: 'update',
      delta: {
        kind: 'typed_state_delta',
        create: id(1),
        entityPath: [{ kind: 'key', key: 'id' }],
        fieldPath: [{ kind: 'key', key: 'code' }],
        hostMints: [
          { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
        ],
        rounds: [{ mintId: 'm-1', baseline: id(4), write: id(5), readback: id(6) }],
        otherWrites: [],
      },
    },
  }
}

const wire = (
  id: string,
  seq: number,
  path: string,
  status: number,
  o: Partial<WitnessedWireExchange> = {},
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: ORIGIN,
    method: 'GET',
    path,
    status,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })
const CANARY = 'https://kovo-canary-7f3a9c.invalid'
function openRedirectInput(): HeaderContractInput {
  const variant = wire('or-variant', 1, `/login?next=${encodeURIComponent(`${CANARY}/x`)}`, 302, {
    principal: 'member_a',
    credentialFingerprint: 'fp-member-a',
    responseHeaders: { location: `${CANARY}/x` },
  })
  const benign = wire('or-benign', 2, '/login?next=%2Fhome', 302, {
    responseHeaders: { location: '/home' },
  })
  return {
    mode: 'open_redirect',
    canaryOrigin: CANARY,
    variantProbe: variant,
    benignControl: benign,
    transcript: [variant, benign],
    browserNavWitness: null,
  } as unknown as HeaderContractInput
}

describe('Tier 2 facts on causal / header_contract / scenario capsules', () => {
  test('a causal capsule reads back every sealed ledger arm; the selector binds its probe and replay is unchanged', () => {
    const req = missingAuthRequest()
    const live = kernel.evaluateCausalProof(req)
    const captured = captureCausalProofSnapshot(req, live, { opId: 'op-1' })
    assert.deepEqual(captured.facts, [], 'one persisted copy per arm: the ledger')
    const snap = persistAndRead(captured)
    assert.deepEqual(
      snap.facts.map(f => f.exchangeId),
      ['ex-1', 'ex-2', 'ex-3', 'ex-4', 'ex-5', 'ex-6'],
    )
    const probe = factById(snap, snap.claims.probe)
    assert.ok(probe)
    assert.deepEqual(
      [probe.method, probe.path, probe.status, probe.actorPersona],
      ['PATCH', NOTE, 200, null],
    )
    const anonRead = factById(snap, snap.claims.anonControls[0])
    assert.deepEqual(
      [anonRead?.path, anonRead?.query, anonRead?.status],
      [NOTE, { view: 'full' }, 401],
    )

    const persisted = snap
    const replay = evaluateSnapshot(persisted)
    assert.equal(replay?.confirmed, live.ok)

    // The probe is bound now (an anonymous probe is no live authenticated 2xx), never `probe_operation_unbound`.
    const rejected = {
      ...persisted,
      outcome: 'rejected',
      reasonCode: 'causal_write_unarmed',
    } as KernelInputSnapshotV1
    const { leads, drops } = selectWireLeads({
      rows: [{ id: 'k', snapshot: rejected }],
      confirmed: [],
    })
    assert.equal(leads.length, 0)
    assert.deepEqual(Object.fromEntries(drops), { probe_not_live_authenticated_2xx: 1 })
  })

  test('a header_contract capsule reads back its wire arms (path / query split, principal, Location)', () => {
    const input = openRedirectInput()
    const captured = captureHeaderContractSnapshot(input, evaluateHeaderContract(input))
    assert.deepEqual(captured.facts, [])
    const snap = persistAndRead(captured)
    assert.deepEqual(
      snap.facts.map(f => f.exchangeId),
      ['or-variant', 'or-benign'],
    )
    const probe = factById(snap, snap.claims.probe)
    assert.equal(probe?.path, '/login')
    assert.deepEqual(probe?.query, { next: `${CANARY}/x` })
    assert.equal(probe?.actorPersona, 'member_a')
    assert.equal(probe?.responseHeaders?.location, `${CANARY}/x`)
    const benign = factById(snap, snap.claims.controls[0])
    assert.deepEqual([benign?.actorPersona, benign?.isAnonymous], [null, true])
  })

  test('a refused-then-done scenario capsule reads back its raw round transcript', () => {
    const transcript: RawFactExchangeInput[] = [
      {
        exchangeId: 'd',
        seq: 1,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/items/7/archive',
        actorPersona: 'member_a',
        status: 403,
      },
      {
        exchangeId: 'r',
        seq: 2,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/items/7/archive',
        actorPersona: 'member_a',
        status: 200,
      },
      {
        exchangeId: 'b',
        seq: 3,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/items/7',
        actorPersona: 'owner',
        status: 200,
      },
    ]
    const captured = captureScenarioSnapshot({
      family: 'same_tenant_refused_then_done',
      input: {
        transcript,
        deniedId: 'd',
        replayId: 'r',
        effect: { kind: 'canary_readback', canary: 'kovo-c-1', readbackId: 'b' },
        quiesce: { hostVerified: true, transcriptComplete: true, fromSeq: 1, toSeq: 3 },
      } as never,
      verdict: {
        confirmed: false,
        rejectedBy: 'refused_then_done_no_effect',
        reason: 'x',
        operationKey: null,
      },
    })
    assert.deepEqual(captured.facts, [])
    const snap = persistAndRead(captured)
    assert.deepEqual(
      snap.facts.map(f => [f.exchangeId, f.path, f.status, f.actorPersona]),
      [
        ['d', '/api/items/7/archive', 403, 'member_a'],
        ['r', '/api/items/7/archive', 200, 'member_a'],
        ['b', '/api/items/7', 200, 'owner'],
      ],
    )
    assert.ok(factById(snap, snap.claims.probe), 'the claimed probe resolves to a sealed fact')
  })
})

// ------------------------------------------------------------------------------------------------
// 2. RBAC `204`: the persisted `access_control` label reaches the RBAC-scoped Tier 2 ceiling
// ------------------------------------------------------------------------------------------------

const CACHE = '/api/project/1/cache'
const rbacEx = (id: string, persona: string | null, status: number, seq: number) => ({
  exchangeId: id,
  seq,
  sentOrder: 10 * seq,
  doneOrder: 10 * seq + 1,
  origin: ORIGIN,
  method: 'DELETE',
  path: CACHE,
  status,
  responseBody: '',
  actorPersona: persona,
  actorTenant: persona === null ? null : 'tenant-a',
  actorRole: persona === null ? null : 'member',
})

test('a premise-verified bodyless 204 RBAC write captured as `access_control` is a structural_block Tier 2 lead', () => {
  const probe = rbacEx('rb-probe', 'member_a', 204, 1)
  const anon = rbacEx('rb-anon', null, 401, 2)
  const input = {
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [probe, anon],
    premise: {
      kind: 'whitebox_guard',
      hostVerified: true,
      operationKey: `DELETE ${CACHE}`,
      requiredRole: 'admin',
      file: 'src/routes/project.ts',
      line: 12,
      symbol: 'requireAdmin',
      guardPattern: 'requireAdmin',
      scope: 'route',
    },
  } as unknown as IntraTenantRbacInput
  // The live kernel's verdict shape, stamped with the readback-gap code a calibrated bodyless 204 write settles on
  // (the RBAC premise cascade is pinned elsewhere; here only the persisted capsule label is under test).
  const live = kernel.evaluateIntraTenantRbac(input)
  assert.equal(live.confirmed, false)
  const verdict = {
    ...live,
    rejectedBy: 'missing_state_readback',
    reason: 'missing_state_readback',
  }
  const snap = captureIntraTenantRbacSnapshot(input, verdict)
  assert.equal(snap.oracle, 'access_control')
  const { leads, drops } = selectWireLeads({
    rows: [{ id: 'kis-rbac', snapshot: snap }],
    confirmed: [],
  })
  assert.deepEqual(Object.fromEntries(drops), {}, `reject ${String(verdict.rejectedBy)}`)
  assert.equal(leads.length, 1)
  assert.equal(leads[0]!.admitClass, 'structural_block')
})

// ------------------------------------------------------------------------------------------------
// 3. Uncapped lead admission
// ------------------------------------------------------------------------------------------------

const leadFact = (
  id: string,
  path: string,
  persona: string | null,
  status: number,
  seq: number,
): KisFact => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'POST',
  path,
  status,
  responseBody: '{"ok":true}',
  actorPersona: persona,
  actorTenant: persona === null ? null : 'tenant-a',
  isAnonymous: persona === null,
})
function admissible(id: string, path: string, persona = 'member_a'): SealedKisRow {
  const code = 'invalid_whitebox_guard_premise'
  const snapshot = {
    schemaVersion: 1,
    oracle: 'access_control',
    opId: null,
    outcome: 'rejected',
    reasonCode: code,
    failedStage: null,
    facts: [
      leadFact(`${id}-prb`, path, persona, 200, 0),
      leadFact(`${id}-anon`, path, null, 401, 1),
    ],
    personas: [],
    claims: { probe: `${id}-prb`, anonControls: [`${id}-anon`], controls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode: code,
      rejectedBy: code,
      reason: code,
      missingFact: null,
    },
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

describe('uncapped Tier 2 lead admission', () => {
  test('every admissible operation and every distinct-object alternate witness persists', () => {
    const ops = Array.from({ length: 40 }, (_, i) =>
      admissible(`op-${i}`, `/api/orgs/42/keys/${'k'.repeat(i + 1)}`),
    )
    const alternates = Array.from({ length: 9 }, (_, i) =>
      admissible(`alt-${i}`, `/api/orgs/${100 + i}/rotate`),
    )
    const { leads, drops } = selectWireLeads({ rows: [...ops, ...alternates], confirmed: [] })
    assert.equal(drops.size, 0, JSON.stringify(Object.fromEntries(drops)))
    assert.equal(leads.length, 41)
    const rotate = leads.find(l => l.kisSnapshotId === 'alt-0')
    assert.deepEqual(
      rotate?.alternateKisSnapshotIds,
      alternates.slice(1).map(r => r.id),
    )
  })

  test('the explore intake persists every qualifying operation', () => {
    const ex = (id: string, persona: string, status: number, path: string) => ({
      id,
      origin: ORIGIN,
      finalOrigin: null,
      method: 'GET',
      pathAndQuery: path,
      personaHandle: persona,
      status,
    })
    const rows = [
      ex('s-a', 'member_a', 403, '/api/secret'),
      ex('s-b', 'member_b', 200, '/api/secret'),
      ...Array.from({ length: 20 }, (_, n) => [
        ex(`a${n}`, 'member_a', 200, `/api/r${n}`),
        ex(`b${n}`, 'member_b', 403, `/api/r${n}`),
      ]).flat(),
    ]
    const { leads, drops } = selectUnprovedExploreLeads({ rows, attempted: [], confirmed: [] })
    assert.equal(leads.length, 21)
    assert.equal(drops.size, 0)
  })
})

// ------------------------------------------------------------------------------------------------
// 4. Oracle-keyed route settlement
// ------------------------------------------------------------------------------------------------

let seq = 0
const sighting = (
  persona: string,
  method: string,
  path: string,
  status: number,
  extra: Partial<ExploreScriptExchange> = {},
): ExploreScriptExchange => ({
  exchangeId: `e${(seq += 1)}`,
  persona,
  method,
  path,
  status,
  bytes: 2,
  preview: '{}',
  bodyDigest: `sha256:${seq}`,
  foreignCanaryHits: [],
  ...extra,
})
const FOREIGN = {
  relation: 'foreign_canary' as const,
  source: 'round_mint' as const,
  persona: 'principal_a',
  offset: 0,
  snippet: '',
}
function routeLedger() {
  const counters: Record<string, number> = {}
  const posted: WireAnomaly[] = []
  const ledger = new SwarmRouteLedger({
    target: ORIGIN,
    counter: (n, d = 1) => void (counters[n] = (counters[n] ?? 0) + d),
    personas: [
      { id: 'principal_a', authenticated: true, tenant: 't1', role: 'member' },
      { id: 'principal_b', authenticated: true, tenant: 't2', role: 'member' },
    ],
    onAnomaly: a => void posted.push(a),
  })
  const plane = mkdtempSync(join(tmpdir(), 'c2-route-ledger-'))
  dirs.push(plane)
  const fold = (exchanges: ExploreScriptExchange[], roundId = 'r1') =>
    ledger.foldExplore({ workerId: 'w1', roundId, exchanges, personaCount: 2, plane })
  return { ledger, counters, posted, fold }
}
const settle = (ledger: SwarmRouteLedger, oracle: string, opId: string, confirmed: boolean) =>
  ledger.settleProve(
    proveDispositionOf(
      { oracle, opId },
      confirmed ? { confirmed: true, receiptId: `rcpt-${oracle}` } : { confirmed: false },
    ),
  )
const matrixRow = (verdict: ExploreAutoMatrixRow['verdict']): ExploreAutoMatrixRow => ({
  owner: 'principal_a',
  replay: { trigger: 'canary_bytes', headers: {} },
  url: `${ORIGIN}/api/docs/5`,
  endpoint: `GET ${ORIGIN}/api/docs/:id`,
  verdict,
})

describe('oracle-keyed swarm route settlement', () => {
  test('settling another oracle never retires a foreign_canary, nor keeps a later one from posting', () => {
    const { ledger, counters, posted, fold } = routeLedger()
    fold([sighting('principal_b', 'GET', '/api/a/1', 200, { foreignCanaryHits: [FOREIGN] })])
    assert.deepEqual(
      posted.map(a => a.kind),
      ['foreign_canary'],
    )
    settle(ledger, 'intra_tenant_rbac', 'GET /api/a/1', true)
    settle(ledger, 'tenancy_canary', 'GET /api/a/1', true)
    assert.equal(counters['wire_lead.retired.foreign_canary'], undefined)

    settle(ledger, 'access_control', 'GET /api/b/1', true)
    fold([sighting('principal_b', 'GET', '/api/b/2', 200, { foreignCanaryHits: [FOREIGN] })], 'r2')
    assert.deepEqual(
      posted.map(a => `${a.kind} ${a.method} ${a.pathTemplate}`),
      ['foreign_canary GET /api/a/:id', 'foreign_canary GET /api/b/:id'],
    )
    assert.equal(counters['wire_lead.settled_before_post'], undefined)
  })

  test('an auto-matrix wire leak retires only on its own oracle; a differential fact on any oracle', () => {
    const { ledger, counters, posted, fold } = routeLedger()
    fold([
      sighting('principal_a', 'GET', '/api/docs/5', 200),
      sighting('principal_b', 'GET', '/api/docs/5', 403),
    ])
    assert.deepEqual(
      posted.map(a => a.kind),
      ['principal_split'],
    )
    const leak = matrixRow({
      kind: 'rejected',
      oracle: 'tenancy_canary',
      reasonCode: 'tenancy_victim_canary_absent',
      witness: { kind: 'wire_leak_unconfirmed', note: 'leaked: principal_b' },
      leakCells: [],
    })
    ledger.foldRound({ workerId: 'w1', roundId: 'r2', autoMatrix: [leak], wireIndexFile: null })
    assert.deepEqual(
      posted.map(a => a.kind),
      ['principal_split', 'wire_leak_unconfirmed'],
    )
    settle(ledger, 'intra_tenant_rbac', 'GET /api/docs/5', true)
    assert.equal(counters['wire_lead.retired.principal_split'], 1)
    assert.equal(counters['wire_lead.retired.wire_leak_unconfirmed'], undefined)
    settle(ledger, 'tenancy_canary', 'GET /api/docs/5', true)
    assert.equal(counters['wire_lead.retired.wire_leak_unconfirmed'], 1)
  })
})

// ------------------------------------------------------------------------------------------------
// 5. A truncated auto-matrix sweep never settles as `no_wire_leak`
// ------------------------------------------------------------------------------------------------

describe('inconclusive auto-matrix sweeps', () => {
  const pending: ExploreScriptOutcome = {
    ok: true,
    logs: [],
    exchanges: [],
    autoMatrix: [matrixRow({ kind: 'pending' })],
  } as unknown as ExploreScriptOutcome
  const truncated = async (): Promise<ProofScriptOutcome> => ({
    confirmed: false,
    oracle: 'tenancy_canary',
    round: 2,
    reasonCode: 'tenancy_victim_canary_absent',
    autoMatrixSweep: {
      wire: 'inconclusive',
      summary: 'auto_matrix: 3/9 cells (allowance_exhausted)',
      leakCells: [],
    },
  })

  test('re-offered once, then settled as sweep_inconclusive (never no_wire_leak), and never settles its route', async () => {
    const counters: string[] = []
    const replay = new ExploreReplayLedger(() => new Map())
    const settleOnce = () =>
      settleExploreAutoMatrix(
        pending,
        { kind: 'ungated', reason: 'no_engine_stop_gate' },
        truncated,
        () => {},
        replay,
        n => counters.push(n),
      )
    const first = await settleOnce()
    assert.deepEqual(first.autoMatrix?.[0]?.verdict, {
      kind: 'deferred',
      reason: 'sweep_inconclusive',
    })
    assert.equal(replay.settledKeys.size, 0, 'a truncated sweep is not settled run-wide')
    assert.deepEqual(counters, [
      'coding_prove.explore_auto_matrix.typed_request',
      'coding_prove.explore_auto_matrix.sweep_inconclusive_unsettled',
    ])

    const second = await settleOnce()
    const v = second.autoMatrix?.[0]?.verdict
    assert.equal(v?.kind, 'rejected')
    assert.equal(v?.kind === 'rejected' ? v.witness.kind : null, 'sweep_inconclusive')
    assert.equal(replay.settledKeys.size, 1)

    const { ledger, posted, fold } = routeLedger()
    fold([
      sighting('principal_a', 'GET', '/api/docs/5', 200),
      sighting('principal_b', 'GET', '/api/docs/5', 200),
    ])
    ledger.foldRound({
      workerId: 'w1',
      roundId: 'r2',
      autoMatrix: second.autoMatrix ?? [],
      wireIndexFile: null,
    })
    assert.deepEqual(
      ledger.unprovedLive2xxOps().map(r => r.op),
      ['GET /api/docs/:id'],
      'an inconclusive sweep judged nothing: the operation stays unproved',
    )
    assert.ok(posted.every(a => a.kind !== 'wire_leak_unconfirmed'))
  })
})
