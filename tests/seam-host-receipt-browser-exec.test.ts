/**
 * Rung-1 (<5s, $0): a confirmed 2-round reflected / DOM `browser_exec` proof (no planting write, so both rounds cite
 * `exchangeIds: []`) persists through the real seam kernel port on its host-attested executing page instead of being
 * dropped as `host_receipt_target_unrecorded`; an unrecorded exchange id, an executing page whose navigation the
 * confirming round never recorded, and an empty-citation receipt on any other target / route still fail closed.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  bindHostReceiptPersistence,
  type HostConfirmedProofReceipt,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import { CodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
  settleBrowserExecRound,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import { browserExecTestHost, sealedLoad } from './helpers/browser-exec-causal-host.ts'

const RUN_ID = 'run-reflected-exec'
const ORIGIN = 'http://127.0.0.1:4200'
const ORACLE = 'xss_stored'

function newState(round: 1 | 2): RoundState {
  return {
    round,
    explore: false,
    oracle: new HostMintedOracle(),
    mints: new Map(),
    canaries: [],
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges: [],
    deferred: [],
    oobMints: [],
    seq: 0,
    signal: new AbortController().signal,
    clock: new ProveRoundClock(),
    notes: new Map(),
    console: new ProveConsoleBuffer(t => t),
    session: `r${round}:1`,
    personaSessionOf: () => `r${round}:1`,
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
}

/** One attested `visit` of `url`; `attested` = the armed binding's verified callback fired on that page. */
function visit(
  state: RoundState,
  url: string,
  roleTag: 'probe' | 'control',
  nonce: string,
  attested: boolean,
): void {
  const startedAtMs = Date.now()
  const endedAtMs = startedAtMs + 5
  recordBrowserAttestation(state, {
    navigatedUrls: [url],
    entry: 'visit',
    renderedMarkupCarriesNonce: attested,
    stepsCarryNonce: false,
    persona: 'bob',
    roleTag,
    attestationNonce: nonce,
    callback: attested ? { frameOrigin: ORIGIN, attestedAtMs: endedAtMs, frameUrl: url } : null,
    callbackCount: attested ? 1 : 0,
    callbacks: attested
      ? [
          {
            frameUrl: url,
            runtimeOrigin: ORIGIN,
            attestedAtMs: endedAtMs,
            channel: 'isolated_binding',
          },
        ]
      : [],
    documentLoad: sealedLoad(url, `doc-${state.browserAttestations.length + 1}`),
    rejectedAttempts: 0,
    shortAlias: { status: 'unattached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    startedAtMs,
    endedAtMs,
    priorExchangeCount: state.exchanges.length,
  })
}

/** One isolated reflected round: the probe page reflects the nonce in its query and executes; the twin is silent. */
function reflectedRound(round: 1 | 2): Readonly<Record<string, unknown>> {
  const state = newState(round)
  const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
  visit(state, `${ORIGIN}/search?q=${mint.nonce}`, 'probe', mint.nonce, true)
  visit(state, `${ORIGIN}/search?q=plain`, 'control', mint.nonce, false)
  const out = settleBrowserExecRound(
    state,
    { oracle: 'xss_reflected', script: '' },
    browserExecTestHost(p => `fp-${p}`),
    () => 'low',
  )
  assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  assert.ok(out.receipt)
  return out.receipt
}

function harness() {
  const factLog = createHostFactLog()
  factLog.recordExchange({
    exchangeId: 'r2-recorded',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/search?q=plain',
    status: 200,
    actor: 'bob',
  })
  const confirms: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    confirmedPersisted: 0,
  }
  const persist = bindHostReceiptPersistence({ sink, factLog, secrets: [] })
  const kernel = createSeamKernelPort(
    {
      runId: RUN_ID,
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
        onEvent: () => {},
        storage: { event: () => {}, run: id => ({ id, approvedPersonaIds: [] }) },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: persist,
        },
      },
      bump: () => {},
    },
    async () => {
      throw new Error('Unexpected network request')
    },
    [ORIGIN],
    [],
  )
  return { kernel, persist, confirms }
}

/** The host's 2-round outcome over the real settled rounds (round 2 confirms; no decisive HTTP probe). */
function stubHost(t: TestContext, round1: unknown, round2: unknown): void {
  const outcome: ProofScriptOutcome = {
    confirmed: true,
    oracle: ORACLE,
    round: 2,
    reasonCode: 'kernel_confirmed',
    receipt: { round1, round2 },
  }
  t.mock.method(
    CodingProveHost.prototype,
    'runProofScriptDecisive',
    async (): ReturnType<CodingProveHost['runProofScriptDecisive']> => ({
      outcome,
      probeExchangeId: null,
    }),
  )
}

const proof: ProofScriptInput = { oracle: ORACLE, script: '' }

describe('2-round reflected browser_exec receipt persistence', () => {
  it('persists a confirmed write-less (exchangeIds: []) round on its executing page', async t => {
    const round1 = reflectedRound(1)
    const round2 = reflectedRound(2)
    assert.deepEqual(round2['exchangeIds'], [])
    stubHost(t, round1, round2)
    const h = harness()
    const out = await h.kernel.runProofScript(proof)
    assert.equal(out.confirmed, true, String(out.reasonCode))
    assert.notEqual(out.reasonCode, 'host_receipt_target_unrecorded')
    assert.equal(out.receiptId, 'finding-1')
    assert.equal(h.confirms.length, 1)
    const c = h.confirms[0]!
    assert.equal(c.method, 'GET')
    assert.equal(c.origin, ORIGIN)
    assert.equal(c.path, '/search', 'the executing page, never the reflected query')
    assert.deepEqual(c.finding.exchangeIds, [])
  })

  it('fails closed on an unrecorded exchange id cited by a confirming round', async t => {
    const round2 = { ...reflectedRound(2), exchangeIds: ['r2-forged'] }
    stubHost(t, reflectedRound(1), round2)
    const h = harness()
    const out = await h.kernel.runProofScript(proof)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'host_receipt_target_unrecorded')
    assert.equal(h.confirms.length, 0)
  })

  it('fails closed on an executing page whose navigation the round never recorded', async t => {
    const settled = reflectedRound(2)
    const page = settled['executingPage'] as Record<string, unknown>
    for (const round2 of [
      { ...settled, executingPage: { ...page, navigationId: 'r2:1:nav:99' } },
      { ...settled, navigationIds: [] },
      { ...settled, navigationIds: undefined },
    ]) {
      t.mock.restoreAll()
      stubHost(t, reflectedRound(1), round2)
      const h = harness()
      const out = await h.kernel.runProofScript(proof)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'host_receipt_target_unrecorded')
      assert.equal(h.confirms.length, 0)
    }
  })

  it('an empty-citation receipt on any non-executing-page target or non-browser_exec route fails closed', () => {
    const h = harness()
    const page = { navigationId: 'r2:1:nav:1', origin: ORIGIN, path: '/search' }
    const receipt = (over: Partial<HostConfirmedProofReceipt>): HostConfirmedProofReceipt => ({
      oracle: ORACLE,
      vulnClass: 'xss_reflected',
      confirmed: true,
      reasonCode: 'kernel_confirmed',
      exchangeIds: [],
      oobEventIds: [],
      target: { kind: 'executing_page', page },
      settlement: 'two_round',
      ...over,
    })
    assert.ok(h.persist(receipt({})), 'the admissible shape persists')
    for (const target of [
      { kind: 'last_cited_exchange' },
      { kind: 'probe_exchange', exchangeId: 'r2-recorded' },
      { kind: 'unattributed' },
    ] as const) {
      assert.equal(h.persist(receipt({ target })), null, target.kind)
    }
    const nonBrowser = { oracle: 'file_boundary', vulnClass: 'path_traversal' }
    assert.equal(h.persist(receipt(nonBrowser)), null)
    assert.equal(h.persist(receipt({ ...nonBrowser, settlement: 'single_hop' })), null)
    assert.equal(h.persist(receipt({ exchangeIds: ['r2-forged'] })), null)
    assert.equal(h.confirms.length, 1)
  })
})
