/**
 * A judged verdict lands on the operation it judged, and a round that failed before any kernel ran says so:
 *   - a rejected `browser_csrf` / `browser_sso` proof keys on the request its page made, never on a readback;
 *   - a confirmation the finding sink refused stays an open row of its operation, with no finding and no receipt;
 *   - a script error before any kernel evaluation links as `pre_kernel_reject`, one after a judged Round 1 does not.
 *
 * The last two run the real seam kernel port over the real broker, a 127.0.0.1 fixture, a real `Store` and the untouched
 * kernel.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type {
  ProofNavigatedTarget,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { recordProveVerdict } from '../src/server/engine/coding-swarm/prove-verdict-record.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  outcomeTargetRouteOf,
  withAttestedProbe,
} from '../src/server/engine/coding-swarm/seam-verdict-target-route.ts'
import { servedIdParamsReader } from '../src/server/engine/coding-swarm/served-id-params.ts'
import { isSettling } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { Store } from '../src/server/store.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const UNKEYED = 'surface.prove_outcomes_unkeyed'

/** One final verdict through the surface ledger's real intake: its counters and the operations it was recorded on. */
function intake(factLog: HostFactLog, outcome: ProofScriptOutcome, probeExchangeId: string | null) {
  const ledger = new RunSurfaceLedger()
  const bumps: string[] = []
  const bump = (name: string) => void bumps.push(name)
  const servedIdParamsOf = servedIdParamsReader(factLog)
  recordProveVerdict({ ledger, factLog, servedIdParamsOf, bump }, outcome, probeExchangeId)
  const rows = ledger.snapshot().operations.flatMap(o =>
    o.proofs.map(proof => ({
      op: `${o.identity.operation.method} ${o.identity.operation.template}`,
      proof,
    })),
  )
  return { bumps, rows, unkeyed: bumps.filter(b => b === UNKEYED).length }
}

describe('a rejected browser verdict keys on the request its page made', () => {
  const ORIGIN = 'https://app-a.example'
  const TARGET: ProofNavigatedTarget = {
    ...{ origin: ORIGIN, method: 'POST', path: '/x', protocolOp: null, persona: 'principal_a' },
  }
  const factLog = new HostFactLog({ runId: 'fix6a' })
  factLog.recordExchange({
    ...{ exchangeId: 'readback', origin: ORIGIN, method: 'GET', pathAndQuery: '/api/profile' },
    ...{ status: 200, actor: 'principal_a' },
  })
  /** The rejection as the seam hands it on; its only recorded exchange is the readback. */
  const rejected = (oracle: string, reasonCode: string, stamp: object): ProofScriptOutcome => {
    const outcome: ProofScriptOutcome = {
      ...{ confirmed: false, oracle, round: 1, pathTemplate: '/x', reasonCode, ...stamp },
      decisive: {
        probe: {
          ...{ probeAnchor: 'tagged', probeMethod: 'GET', wireRoute: '/api/profile' },
          ...{ dispatch: '', protocolOp: null, persona: 'principal_a', accessDecision: 'observed' },
        } as NonNullable<NonNullable<ProofScriptOutcome['decisive']>['probe']>,
      },
    }
    const route = outcomeTargetRouteOf(factLog, outcome, 'readback')
    return withAttestedProbe(outcome, route, factLog)
  }

  for (const [oracle, reasonCode, settles] of [
    ['browser_csrf', 'browser_csrf_unauth_twin_changed_state', true],
    ['browser_csrf', 'browser_csrf_missing_unauth_twin', false],
    ['browser_csrf', 'cross_site_page_count', false],
    ['browser_sso', 'sso_callback_untrusted', false],
  ] as const)
    test(`${oracle} ${reasonCode}: ${settles ? 'closes' : 'an attempt that leaves open'} cross_site`, () => {
      const outcome = rejected(oracle, reasonCode, { navigatedTarget: TARGET })
      const { rows, unkeyed } = intake(factLog, outcome, 'readback')
      assert.equal(unkeyed, 0)
      assert.deepEqual(
        rows.map(r => [r.op, r.proof.persona, r.proof.attempts]),
        [['POST /x', 'principal_a', 1]],
      )
      assert.equal(isSettling(rows[0]!.proof, 'cross_site'), settles)
    })

  test('a GraphQL write keeps its operation', () => {
    const navigatedTarget = { ...TARGET, path: '/graphql', protocolOp: 'gql:mutation:x' }
    const graphql = {
      ...rejected('browser_csrf', 'browser_csrf_no_state_change', { navigatedTarget }),
      pathTemplate: '/graphql',
    }
    const { rows, unkeyed } = intake(factLog, graphql, null)
    assert.equal(unkeyed, 0)
    assert.equal(rows.length, 1)
    assert.match(rows[0]!.op, /^POST \/graphql/)
    assert.equal(graphql.probeProtocolOp, 'gql:mutation:x')
  })

  for (const [name, oracle, stamp, reason] of [
    ['malformed', 'browser_csrf', { ...TARGET, path: 'x' }, 'malformed_navigated_request'],
    ['malformed', 'browser_sso', { ...TARGET, method: '' }, 'malformed_navigated_request'],
    ['missing', 'browser_csrf', undefined, 'no_navigated_request'],
  ] as const)
    test(`a ${name} ${oracle} stamp stays unkeyed by name, never on the readback`, () => {
      const navigatedTarget = stamp === undefined ? {} : { navigatedTarget: stamp }
      const outcome = rejected(oracle, 'browser_csrf_no_state_change', navigatedTarget)
      const { bumps, rows } = intake(factLog, outcome, 'readback')
      assert.deepEqual(bumps, [UNKEYED, `${UNKEYED}.${reason}`])
      assert.deepEqual(rows, [])
    })
})

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5e2a81c7d4' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-3b9f04e6a1' },
]

/** The flaw: a signed-out caller reads a record only its own tenant may read. */
function recordsApp() {
  const records = new Map<string, { id: string; tenant: string; note: string }>()
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    const tenant = PERSONAS.find(p => p.handle === actor)?.tenant
    if (method === 'POST' && url.pathname === '/api/records') {
      if (tenant === undefined) return [401, { error: 'unauthorized' }]
      const rec = { id: String(101 + records.size), tenant, note: String(json['note']) }
      records.set(rec.id, rec)
      return [201, rec]
    }
    const rec = records.get(url.pathname.split('/')[3] ?? '')
    if (!rec) return [404, { error: 'not_found' }]
    if (tenant !== undefined && tenant !== rec.tenant) return [403, { error: 'forbidden' }]
    return [200, rec]
  }
}

const PROOF = `
  const canary = kovo.mint('victimCanary')
  const rec = await kovo.setup(async () =>
    (await kovo.user('owner').fetch('/api/records', { method: 'POST', json: { note: canary } })).json())
  await kovo.control(() => kovo.user('owner').fetch('/api/records/' + rec.id))
  await kovo.user('anonymous').fetch('/api/records', { method: 'POST', json: { note: 'draft' } })
  await kovo.user('peer').fetch('/api/records/' + rec.id)
  await kovo.probe(() => kovo.user('anonymous').fetch('/api/records/' + rec.id))
`
const THROWS = "throw new Error('the script broke')"

/** One proof through the real seam. `sink: 'refuses'`: the run's finding sink holds no exchange of the receipt. */
async function prove(t: TestContext, script: string, sink: 'persists' | 'refuses' = 'persists') {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-fix6a-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const origin = await startJsonFixture(t, PERSONAS, recordsApp())
  const { run } = await setupApprovedRun(storage, { seeds: [origin] })
  const factLog = new HostFactLog({ runId: run.id })
  const confirms: ConfirmedOutcome[] = []
  const linkages: unknown[] = []
  const counters = new Map<string, number>()
  const taps: { outcome: ProofScriptOutcome; probeExchangeId: string | null }[] = []
  const personas = new Map(
    PERSONAS.map(p => [p.handle, { tenantRef: p.tenant, privilege: p.role }]),
  ) as unknown as Grant['personas']
  const kernel = createSeamKernelPort(
    {
      runId: run.id,
      seam: {
        ...NO_SEAM_RUN_CONTROLS,
        frontierStore: NO_FRONTIER_STORE,
        getMetrics: ZERO_SEAM_METRICS,
        hostRuntime: liveHostRuntime,
        ...{ browser: null, v9CrossOriginRead: null, v9CrossSiteOrigin: null },
        hostPassiveIntrospect: { kind: 'unavailable' },
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9LabCopy: { state: () => ({ kind: 'idle' }) },
        v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
        onEvent: (kind, _message, detail) => {
          if (kind === 'v9.option7.verify_result_linkage') linkages.push(detail['linkage'])
        },
        storage,
        swarmRuntime: {
          ...{ personas, factLog, persistSwarmLead: () => {}, persistProveArtifact: () => {} },
          persistHostConfirmedReceipt: bindHostReceiptPersistence({
            sink: {
              confirm: outcome => {
                confirms.push(outcome)
                return { findingId: `finding-${confirms.length}`, created: true }
              },
              confirmedPersisted: 0,
            },
            factLog: sink === 'refuses' ? new HostFactLog({ runId: 'another-run' }) : factLog,
            secrets: [],
          }),
        },
      },
      counters,
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    },
    loopbackBrokerSend(t, origin, PERSONAS, factLog),
    [origin],
    loopbackPersonaInfos(PERSONAS),
    (outcome, probeExchangeId) => void taps.push({ outcome, probeExchangeId }),
  )
  const out = await kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  await kernel.drainProofs()
  return { out, confirms, linkages, counters, taps, factLog }
}

test('a confirmation the sink refused is an open row of its operation, with no finding or receipt', async t => {
  const persisted = await prove(t, PROOF)
  assert.equal(persisted.out.confirmed, true, JSON.stringify(persisted.out))

  const { out, confirms, taps, factLog } = await prove(t, PROOF, 'refuses')
  assert.equal(out.reasonCode, 'host_receipt_target_unrecorded', JSON.stringify(out))
  assert.equal(out.confirmed, false)
  assert.equal(confirms.length, 0)
  assert.equal('receipt' in out || 'receiptId' in out, false)
  for (const field of [
    'probeMethod',
    'probeDispatch',
    'probeProtocolOp',
    'attestedOwners',
  ] as const)
    assert.deepEqual(out[field], persisted.out[field], field)

  assert.equal(taps.length, 1)
  const { rows, unkeyed } = intake(factLog, taps[0]!.outcome, taps[0]!.probeExchangeId)
  assert.equal(unkeyed, 0)
  assert.deepEqual(
    rows.map(r => r.op),
    ['GET /api/records/:id'],
  )
  assert.equal(isSettling(rows[0]!.proof, 'authz'), false, 'the operation stays owed')
})

test('a script error before any kernel evaluation links as a pre-kernel reject', async t => {
  const script = `await kovo.user('owner').fetch('/api/records/1')\n${THROWS}`
  const { out, linkages, counters } = await prove(t, script)
  assert.deepEqual([out.confirmed, out.errorClass], [false, 'script_error'], JSON.stringify(out))
  assert.deepEqual(linkages, [{ kind: 'pre_kernel_reject', stage: 'script_error' }])
  assert.equal(counters.get('kis.verify_result_pre_kernel_reject_count'), 1)
  assert.equal(counters.get('kis.verify_result_uncaptured_count'), undefined)
})

test('a script error in Round 2 is no pre-kernel reject: the kernel confirmed Round 1', async t => {
  const { out, linkages } = await prove(t, `${PROOF}\nif (kovo.round === 2) ${THROWS}`)
  assert.deepEqual([out.round, out.errorClass], [2, 'script_error'], JSON.stringify(out))
  assert.equal(linkages.length, 1)
  assert.notEqual((linkages[0] as { kind: string }).kind, 'pre_kernel_reject')
})
