/**
 * Rung-1 (<5s, `$0`): a sealed round keeps the `protocol_state` sub-oracle it claimed.
 *   - codec: every `NonCodecClaim` arm round-trips through the persisted `oracle`; a legacy `protocol_state` row reads as
 *     `protocol_state_unresolved`;
 *   - selection: two sub-oracles on one object neither duplicate nor refute each other, and one sub-oracle still does both;
 *   - producer (unmocked: prove host -> broker -> 127.0.0.1 -> run close): alias and mode seal the same claim.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { PREFIXED_ORACLE_IDS } from '../src/server/verify/leads/reject-lattice.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  captureHostGapSnapshot,
  captureKernelDirectSnapshot,
  nonCodecClaimOf,
  parseHostGapCapsule,
  sealedOracleOf,
  type HostGapRound,
} from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { evidenceOf } from './helpers/lead-witness.ts'
import { ORIGIN } from './helpers/wire-veto-intake.ts'

const LEGACY = 'protocol_state'
const GAP = 'missing_protocol_state_custody'
const SAFE = 'parallel_within_limit'

/** SYNTHETIC: one rejected round on `POST /api/items/7`. */
const round = (oracle: string, reasonCode = GAP): HostGapRound => ({
  ...{ oracle, reasonCode, reason: 'rejected', missingFact: null, canaries: [] },
  facts: [
    {
      ...{ exchangeId: 'p', seq: 1, origin: ORIGIN, method: 'POST', path: '/api/items/7' },
      ...{ status: 200, requestHeaders: {}, responseHeaders: {}, responseBody: '{"id":7}' },
      ...{ actorPersona: 'member_a', actorTenant: 'team-a', isAnonymous: false },
    },
  ],
  claims: { probe: 'p', anonControls: [], controls: [], transcript: ['p'] },
})
const open = (oracle: string) => captureHostGapSnapshot(round(oracle))
const refuted = (oracle: string) => captureKernelDirectSnapshot(round(oracle, SAFE))

const select = (...snapshots: readonly KernelInputSnapshotV1[]) => {
  const { leads, drops, wireVetoes } = selectWireLeads({
    rows: snapshots.map((snapshot, i) => ({ id: `kis-${i}`, snapshot })),
    confirmed: [],
  })
  return {
    leads: leads.map(l => l.oracle),
    drops: Object.fromEntries(drops),
    vetoes: wireVetoes.map(v => v.vulnClass),
  }
}

test('every claim arm round-trips through its sealed oracle', () => {
  for (const oracle of [...PREFIXED_ORACLE_IDS, 'tenancy_canary', 'access_control', 'unlisted']) {
    const claim = nonCodecClaimOf(oracle)
    assert.equal(sealedOracleOf(claim), oracle)
    const isNamedSub = oracle !== LEGACY && PREFIXED_ORACLE_IDS.some(id => id === oracle)
    const expected = isNamedSub ? 'protocol_state' : 'route'
    assert.equal(claim.kind, oracle === LEGACY ? 'protocol_state_unresolved' : expected, oracle)
  }
})

test('back-compat: a legacy protocol_state row still reads, as an unresolved claim', () => {
  const legacy = open(LEGACY)
  const parsed = parseHostGapCapsule(JSON.parse(JSON.stringify(legacy)))
  assert.ok(parsed)
  assert.deepEqual(nonCodecClaimOf(parsed.oracle), { kind: 'protocol_state_unresolved' })
  const read = readKernelInputSnapshot(
    JSON.stringify(inlineKernelInputSnapshot(legacy)),
    () => null,
  )
  assert.ok(read.ok)
  assert.equal(read.snapshot.oracle, LEGACY)
})

test('TP: two sub-oracles on one object are two leads, and neither refutes the other', () => {
  assert.deepEqual(select(open('step_up_bypass'), open('csrf_bypass')), {
    leads: ['step_up_bypass', 'csrf_bypass'],
    drops: {},
    vetoes: [],
  })
  assert.deepEqual(select(refuted('serial_twin_race'), open('step_up_bypass')), {
    leads: ['step_up_bypass'],
    drops: { reject_class_not_admissible: 1 },
    vetoes: ['serial_twin_race'],
  })
})

test('clean twin: one sub-oracle still deduplicates and refutes its own attempts', () => {
  const twice = select(open('step_up_bypass'), open('step_up_bypass'))
  assert.deepEqual([twice.leads, twice.drops], [['step_up_bypass'], { duplicate_operation: 1 }])
  const own = select(refuted('serial_twin_race'), open('serial_twin_race'))
  assert.deepEqual([own.leads, own.vetoes], [[], ['serial_twin_race']])
  assert.equal(own.drops['operation_kernel_refuted'], 1)
})

test('an unresolved claim speaks for itself alone', () => {
  assert.deepEqual(select(refuted(LEGACY), open('step_up_bypass')).leads, ['step_up_bypass'])
  assert.deepEqual(select(refuted('serial_twin_race'), open(LEGACY)).leads, [LEGACY])
  // Clean twin: legacy rows deduplicate and refute among themselves as before.
  assert.deepEqual(select(refuted(LEGACY), open(LEGACY)).leads, [])
  assert.equal(select(open(LEGACY), open(LEGACY)).drops['duplicate_operation'], 1)
})

test('clean twin: other routes keep their own keys', () => {
  const both = select(open('tenancy_canary'), open('access_control'), open('tenancy_canary'))
  assert.deepEqual(both.leads, ['tenancy_canary', 'access_control'])
  assert.equal(both.drops['duplicate_operation'], 1)
})

const TOKEN = 'DUMMY_CRED_MEMBER_001'
const target = createServer((req, res) => {
  const isMember = req.headers.authorization === `Bearer ${TOKEN}`
  res.writeHead(isMember ? 200 : 401, { 'content-type': 'application/json' })
  res.end(JSON.stringify(isMember ? { ok: true } : { error: 'unauthorized' }))
})
let origin = ''
let host: SeamScanSharedHost
before(async () => {
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host?.dispose()
  target.closeAllConnections()
  await new Promise<void>(r => target.close(() => r()))
})

/** Proofs of one run whose rounds the host refuses for a missing arm, then the run close. */
async function sealedBy(calls: readonly { readonly oracle: string; readonly mode?: string }[]) {
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: {
        member: { tenant: 't1', role: 'member', headers: { authorization: `Bearer ${TOKEN}` } },
      },
    },
  )
  try {
    const script = `kovo.bind({ probe: await kovo.http('member', '/items/7', { method: 'POST', json: {} }) })`
    for (const call of calls) {
      const out = await rt.kernel.runProofScript({ ...call, args: {}, script })
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, GAP, JSON.stringify(out))
    }
    const { run } = rt.cell
    const graph = { storage: host.storage, trace: createSeamTrace() }
    settleRunSessionLeads(graph, run, evidenceOf(graph, run.id))
    return {
      sealed: host.storage.listKernelInputSnapshots(run.id).map(r => r.oracle),
      leads: host.storage.listVerificationLeadsForRun(run.id).map(l => l.vulnClass),
    }
  } finally {
    await rt.dispose()
  }
}

test('live: alias and mode seal the sub-oracle, and each keeps its lead on one endpoint', async () => {
  const run = await sealedBy([
    { oracle: 'protocol_state', mode: 'step_up_bypass' },
    { oracle: 'prerequisite_omission' },
    { oracle: 'step_up_bypass' },
  ])
  assert.deepEqual(run.sealed.toSorted(), [
    'prerequisite_omission',
    'step_up_bypass',
    'step_up_bypass',
  ])
  assert.deepEqual(run.leads.toSorted(), ['prerequisite_omission', 'step_up_bypass'])
})
