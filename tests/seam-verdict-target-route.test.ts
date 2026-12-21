/**
 * Target-route attribution on every final seam verdict (`seam-verdict-target-route.ts`): each
 * `v9.option7.verify_result` row (confirmed AND rejected, agent `--prove` AND host-authored explore auto-matrix proofs)
 * carries `targetMethod` + query-stripped `targetPath` read from the run's sealed host fact log, never from a model
 * string; a verdict with no recorded exchange names its gap instead of a guessed route.
 */
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type {
  ExploreScriptOutcome,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  routePathOf,
  verdictTargetRouteOf,
} from '../src/server/engine/coding-swarm/seam-verdict-target-route.ts'
import { CodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'

const origin = 'http://127.0.0.1:1'

function recordedLog() {
  const factLog = createHostFactLog()
  const ex = (exchangeId: string, method: string, pathAndQuery: string) =>
    factLog.recordExchange({
      exchangeId,
      origin,
      method,
      pathAndQuery,
      status: 200,
      actor: 'alice',
    })
  ex('r1-control', 'GET', '/files?name=report.txt')
  ex('r1-probe', 'get', '/files/7?token=abc#frag')
  ex('r2-control', 'GET', '/files?name=report.txt')
  ex('r2-probe', 'GET', '/files/7?token=abc')
  return factLog
}

function harness() {
  const factLog = recordedLog()
  const confirms: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    confirmedPersisted: 0,
  }
  const verdicts: Array<Record<string, unknown>> = []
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
      bump: () => {},
    },
    async () => {
      throw new Error('Unexpected network request')
    },
    [origin],
    [],
  )
  return { kernel, verdicts }
}

function stubDecisive(t: TestContext, outcome: ProofScriptOutcome, probe: string | null): void {
  t.mock.method(
    CodingProveHost.prototype,
    'runProofScriptDecisive',
    async (): ReturnType<CodingProveHost['runProofScriptDecisive']> => ({
      outcome,
      probeExchangeId: probe,
    }),
  )
}

const ORACLE = 'file_boundary'
const proof: ProofScriptInput = {
  oracle: ORACLE,
  script: "await kovo.prove('file_boundary', { mode: 'read' })",
  targetPath: '/model/claimed/route',
}
const rejected: ProofScriptOutcome = {
  confirmed: false,
  oracle: ORACLE,
  round: 1,
  reasonCode: 'probe_not_ok_or_empty_data',
  failedStage: 'kernel_prove',
}
const confirmed: ProofScriptOutcome = {
  confirmed: true,
  oracle: ORACLE,
  round: 2,
  reasonCode: 'kernel_confirmed',
  receiptId: 'run-1:r1-control+r1-probe+r2-control+r2-probe',
  receipt: {
    round1: { oracle: ORACLE, exchangeIds: ['r1-control', 'r1-probe'] },
    round2: { oracle: ORACLE, exchangeIds: ['r2-control', 'r2-probe'] },
  },
}

describe('verdictTargetRouteOf: sealed fact-log route only', () => {
  it('attributes the decisive exchange, uppercases the method and strips query + fragment', () => {
    const route = verdictTargetRouteOf(recordedLog(), {
      kind: 'two_round',
      probeExchangeId: 'r1-probe',
    })
    assert.deepEqual(route, {
      kind: 'attributed',
      source: 'decisive_exchange',
      method: 'GET',
      path: '/files/7',
      exchangeId: 'r1-probe',
    })
    assert.equal(routePathOf(''), '/')
  })

  it('single-hop attributes the last ordered cited exchange', () => {
    const route = verdictTargetRouteOf(recordedLog(), {
      kind: 'single_hop',
      evidenceRefs: ['r2-probe', 'r1-control'],
    })
    assert.equal(route.kind === 'attributed' && route.exchangeId, 'r2-probe')
    assert.equal(route.kind === 'attributed' && route.source, 'evidence_ref')
  })

  it('names the gap when no exchange was recorded or the run has no fact log (never a guessed route)', () => {
    const log = recordedLog()
    assert.deepEqual(verdictTargetRouteOf(log, { kind: 'two_round', probeExchangeId: null }), {
      kind: 'unattributed',
      gap: 'no_recorded_exchange',
    })
    assert.deepEqual(verdictTargetRouteOf(log, { kind: 'two_round', probeExchangeId: 'forged' }), {
      kind: 'unattributed',
      gap: 'no_recorded_exchange',
    })
    assert.deepEqual(verdictTargetRouteOf(log, { kind: 'single_hop', evidenceRefs: ['forged'] }), {
      kind: 'unattributed',
      gap: 'no_recorded_exchange',
    })
    assert.deepEqual(
      verdictTargetRouteOf(null, { kind: 'two_round', probeExchangeId: 'r1-probe' }),
      {
        kind: 'unattributed',
        gap: 'fact_log_absent',
      },
    )
  })
})

describe('seam verify_result rows carry target-route attribution', () => {
  it('a rejected agent proof names its decisive sealed route, never the model-claimed targetPath', async t => {
    stubDecisive(t, rejected, 'r1-probe')
    const h = harness()
    await h.kernel.runProofScript(proof)
    assert.equal(h.verdicts.length, 1)
    const [v] = h.verdicts
    assert.equal(v?.['outcome'], 'rejected')
    assert.equal(v?.['source'], 'agent_prove')
    assert.equal(v?.['targetMethod'], 'GET')
    assert.equal(v?.['targetPath'], '/files/7')
    assert.equal(v?.['targetRouteSource'], 'decisive_exchange')
  })

  it('a confirmed agent proof names its round-2 probe route', async t => {
    stubDecisive(t, confirmed, 'r2-probe')
    const h = harness()
    const out = await h.kernel.runProofScript(proof)
    assert.equal(out.confirmed, true)
    const [v] = h.verdicts
    assert.equal(v?.['outcome'], 'confirmed')
    assert.equal(v?.['targetMethod'], 'GET')
    assert.equal(v?.['targetPath'], '/files/7')
    assert.equal(v?.['targetExchangeId'], 'r2-probe')
  })

  it('a preflight refusal with no wire names its gap instead of a route', async t => {
    stubDecisive(t, { ...rejected, failedStage: 'preflight', preflightRefused: true }, null)
    const h = harness()
    await h.kernel.runProofScript(proof)
    const [v] = h.verdicts
    assert.equal(v?.['targetMethod'], undefined)
    assert.equal(v?.['targetPath'], undefined)
    assert.equal(v?.['targetRouteSource'], 'unattributed')
    assert.equal(v?.['targetRouteGap'], 'no_recorded_exchange')
  })

  it('an explore auto-matrix row settles as source explore_auto_matrix with its sealed route', async t => {
    const explored: ExploreScriptOutcome = {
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
          url: `${origin}/files/7`,
          endpoint: `GET ${origin}/files/:id`,
          verdict: { kind: 'pending' },
        },
      ],
    }
    t.mock.method(CodingProveHost.prototype, 'runExploreScript', async () => explored)
    stubDecisive(t, { ...rejected, oracle: 'tenancy_canary' }, 'r1-probe')
    const h = harness()
    const out = await h.kernel.runExploreScript({
      script: "await kovo.http('alice', '/files/7')",
      autoMatrix: { kind: 'ungated', reason: 'no_engine_stop_gate' },
    })
    assert.equal(out.autoMatrix?.[0]?.verdict.kind, 'rejected')
    assert.equal(h.verdicts.length, 1)
    const [v] = h.verdicts
    assert.equal(v?.['source'], 'explore_auto_matrix')
    assert.equal(v?.['targetMethod'], 'GET')
    assert.equal(v?.['targetPath'], '/files/7')
  })
})
