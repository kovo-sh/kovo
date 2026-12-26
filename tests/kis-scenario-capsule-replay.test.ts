/**
 * Scenario-family Kernel-Input Snapshot capsules (`same_tenant_refused_then_done`, `economic_conservation`): every live
 * kernel evaluation, confirmed AND rejected, persisted through the production KIS tap (sanitize + tagged codec), parses
 * back and replays through `evaluateSnapshot` to the live `{ confirmed, reasonCode }` with zero unreplayable capsules
 * and zero verdict mismatches. Persisted capsules hold no raw credential, keep the host-minted canary verbatim, and the
 * parse gate refuses a scenario payload under the wrong oracle.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createHostVerifiedExchangeWitness,
  createKernel,
  type EconomicConservationInput,
  type RefusedThenDoneInput,
} from '../src/server/kernel/index.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../src/server/store.ts'
import { liveKernelKisTaps } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import type { KisScenarioEvaluation } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { withKisReadBack } from './helpers/kis-read-back.ts'

const kernel = createKernel()
const ORIGIN = 'http://127.0.0.1:4520'
const CANARY = 'kovo-mut-7f3a9c2e51d4b8a6'
const SECRET_COOKIE = 'sid=mia-session-secret-0b7e'
const COOKIE: Record<string, string> = {
  owner: 'sid=owner-session-secret-91c2',
  mia: SECRET_COOKIE,
}
const DENIED = '{"error":"forbidden"}'
const SETTINGS = '/api/projects/p1/settings'

function ex(
  id: string,
  seq: number,
  actor: string,
  method: string,
  status: number,
  body: string,
  json?: unknown,
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: SETTINGS,
    actorPersona: actor,
    tenant: 'org-a',
    role: actor === 'owner' ? 'owner' : 'member',
    status,
    requestHeaders: {
      cookie: COOKIE[actor]!,
      ...(json !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: ['cookie'],
    ...(json !== undefined ? { requestJson: json, requestBody: JSON.stringify(json) } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: body,
    responseJson: JSON.parse(body),
  }
}
/** Refused twice identically, yet committed: the owner reads back the canary only the refused write carried. */
function refusedThenDone(replayId = 'r'): RefusedThenDoneInput {
  const write = { title: CANARY }
  return {
    transcript: [
      ex('d', 1, 'mia', 'POST', 403, DENIED, write),
      ex('r', 2, 'mia', 'POST', 403, DENIED, write),
      ex('rb', 3, 'owner', 'GET', 200, `{"id":"p1","title":"${CANARY}"}`),
    ],
    deniedId: 'd',
    replayId,
    effect: { kind: 'canary_readback', canary: CANARY, readbackId: 'rb' },
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 0,
      toSeq: 99,
    },
  }
}

const JSON_H = { 'content-type': 'application/json' }
const BUYER = {
  origin: 'https://app.target.test',
  principal: 'buyer',
  credentialFingerprint: 'fp-buyer',
}
const sealed = (
  witness: string,
  e: Omit<WitnessedWireExchange, 'hostWitness'>,
): WitnessedWireExchange =>
  sealWitnessedWireExchange({ ...e, hostWitness: createHostVerifiedExchangeWitness(witness) })
const balanceRead = (w: string, seq: number, balance: number) =>
  sealed(w, {
    ...BUYER,
    seq,
    method: 'GET',
    path: '/api/wallet',
    status: 200,
    requestHeaders: { cookie: 'sid=buyer-session-secret-55aa' },
    responseHeaders: JSON_H,
    responseBody: JSON.stringify({ wallet: { balance } }),
  })
const debit = (w: string, seq: number) =>
  sealed(w, {
    ...BUYER,
    seq,
    method: 'POST',
    path: '/api/wallet/debit',
    status: 200,
    requestHeaders: { ...JSON_H, cookie: 'sid=buyer-session-secret-55aa' },
    responseHeaders: JSON_H,
    requestBody: JSON.stringify({ amount: 10 }),
    responseBody: JSON.stringify({ ok: true }),
  })
/** Serial twin debits 10 twice (100 -> 80); the concurrent burst's two settled debits leave `burstEnd`. */
function conservation(burstEnd: number): EconomicConservationInput {
  return {
    leafPath: 'json:$.wallet.balance',
    zeroInterveningMutations: true,
    serialTwin: {
      before: balanceRead('s-b', 1, 100),
      mutations: [debit('s-m0', 2), debit('s-m1', 3)],
      after: balanceRead('s-a', 4, 80),
    },
    concurrentBurst: {
      concurrency: 2,
      before: balanceRead('b-b', 10, 100),
      mutations: [debit('b-m0', 11), debit('b-m1', 12)],
      after: balanceRead('b-a', 13, burstEnd),
    },
  }
}

const liveOf = (e: KisScenarioEvaluation) => ({
  confirmed: e.verdict.confirmed,
  reasonCode: e.verdict.confirmed ? null : e.verdict.rejectedBy,
})
const rtd = (input: RefusedThenDoneInput): KisScenarioEvaluation => ({
  family: 'same_tenant_refused_then_done',
  input,
  verdict: kernel.evaluateSameTenantRefusedThenDone(input),
})
const econ = (input: EconomicConservationInput): KisScenarioEvaluation => ({
  family: 'economic_conservation',
  input,
  verdict: kernel.evaluateUniversalImpact({ oracle: 'economic_conservation', input }),
})

/** Persist each evaluation through the production KIS tap into an in-memory store; return the persisted JSON rows. */
function persist(evaluations: readonly KisScenarioEvaluation[]): KernelInputSnapshotRow[] {
  const rows: KernelInputSnapshotRow[] = []
  const store = {
    insertKernelInputSnapshot(r: KernelInputSnapshotInsert): KernelInputSnapshotRow {
      const row = {
        ...r,
        id: `kis-${rows.length + 1}`,
        createdAt: '2026-12-15T00:00:00.000Z',
        attemptIndex: rows.length,
      }
      rows.push(row as KernelInputSnapshotRow)
      return row as KernelInputSnapshotRow
    },
  }
  const taps = liveKernelKisTaps(
    () => liveKisSink(withKisReadBack(store), 'run-scenario'),
    new Map(),
  )
  for (const e of evaluations) taps.onScenarioOracleEvaluated(e)
  return rows
}

describe('scenario KIS capsules: sanitized round trip replays the live verdict', () => {
  const evaluations = [
    rtd(refusedThenDone()),
    rtd(refusedThenDone('absent')),
    econ(conservation(90)),
    econ(conservation(80)),
  ]

  test('fixtures cover a confirmed and a rejected evaluation per family', () => {
    const live = evaluations.map(e => `${e.family}:${e.verdict.confirmed}`)
    assert.deepEqual(live, [
      'same_tenant_refused_then_done:true',
      'same_tenant_refused_then_done:false',
      'economic_conservation:true',
      'economic_conservation:false',
    ])
  })

  test('evaluateSnapshot(parse(persisted)) matches live: unreplayable === 0, verdict_mismatch === 0', () => {
    const rows = persist(evaluations)
    assert.equal(rows.length, evaluations.length)
    let unreplayable = 0
    let verdictMismatch = 0
    rows.forEach((row, i) => {
      // A capsule over the subtree threshold persists as `kis-cas/v3`: read it through its own insert's blobs.
      const blobs = (row as KernelInputSnapshotRow & Pick<KernelInputSnapshotInsert, 'exchanges'>)
        .exchanges
      const snapshot = parseKernelInputSnapshot(row.snapshotJson, kisInsertExchangeResolver(blobs))
      const replayed = snapshot === null ? null : evaluateSnapshot(snapshot)
      if (replayed === null) return void unreplayable++
      const live = liveOf(evaluations[i]!)
      if (replayed.confirmed !== live.confirmed || replayed.reasonCode !== live.reasonCode)
        verdictMismatch++
      assert.equal(row.oracle, evaluations[i]!.family)
      assert.equal(row.reasonCode, live.reasonCode)
    })
    assert.equal(unreplayable, 0)
    assert.equal(verdictMismatch, 0)
  })

  test('persisted capsules carry no raw credential and keep the host-minted canary verbatim', () => {
    const rows = persist(evaluations)
    for (const row of rows) {
      assert.ok(!row.snapshotJson.includes('session-secret'), 'raw session cookie persisted')
    }
    assert.ok(rows[0]!.snapshotJson.includes(CANARY))
  })

  test('the parse gate refuses a scenario payload under a mismatched or non-scenario oracle', () => {
    const [row] = persist([rtd(refusedThenDone())])
    const raw = JSON.parse(row!.snapshotJson) as Record<string, unknown>
    assert.notEqual(parseKernelInputSnapshot(JSON.stringify(raw)), null)
    assert.equal(
      parseKernelInputSnapshot(JSON.stringify({ ...raw, oracle: 'economic_conservation' })),
      null,
    )
    assert.equal(
      parseKernelInputSnapshot(JSON.stringify({ ...raw, oracle: 'tenancy_canary' })),
      null,
    )
    const { scenario: _dropped, ...bare } = raw
    assert.equal(parseKernelInputSnapshot(JSON.stringify(bare)), null)
  })
})
