/**
 * Rung-1 (<5s, $0): a confirmed 2-round reflected / DOM `browser_exec` proof (no planting write, so both rounds cite
 * `exchangeIds: []`) persists through the real host-receipt port (`hostReceiptTargetOf` -> `bindHostReceiptPersistence`,
 * fed the real settled round receipt) on its host-attested executing page instead of being
 * dropped as `host_receipt_target_unrecorded`; an unrecorded exchange id, an executing page whose navigation the
 * confirming round never recorded, and an empty-citation receipt on any other target / route still fail closed.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  bindHostReceiptPersistence,
  hostReceiptTargetOf,
  type HostConfirmedProofReceipt,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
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
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRound,
} from './helpers/browser-exec-causal-host.ts'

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
    clock: new ProveRoundClock(liveHostRuntime),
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
    committedUrls: [url],
    finalPageUrl: null,
    entry: 'visit',
    renderedMarkupCarriesNonce: attested,
    renderedMarkupTruncated: false,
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
    binding: { kind: 'attached' },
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

/** The real host-receipt persistence port over a fact log holding one unrelated recorded HTTP exchange. */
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
  return { persist: bindHostReceiptPersistence({ sink, factLog, secrets: [] }), confirms }
}

/** The 2-round host receipt the seam builds from a settled confirming round (no decisive HTTP probe). */
const receiptOf = (
  round: Readonly<Record<string, unknown>>,
  over: Partial<HostConfirmedProofReceipt> = {},
): HostConfirmedProofReceipt => ({
  oracle: ORACLE,
  vulnClass: 'xss_reflected',
  confirmed: true,
  reasonCode: 'kernel_confirmed',
  exchangeIds: (round['exchangeIds'] ?? []) as readonly string[],
  oobEventIds: [],
  target: hostReceiptTargetOf(round, null),
  settlement: 'two_round',
  ...over,
})

describe('2-round reflected browser_exec receipt persistence', () => {
  it('persists a confirmed write-less (exchangeIds: []) round on its executing page', () => {
    const round2 = reflectedRound(2)
    assert.deepEqual(round2['exchangeIds'], [])
    const receipt = receiptOf(round2)
    assert.equal(receipt.target.kind, 'executing_page')
    const h = harness()
    const ref = h.persist(receipt)
    assert.equal(ref?.findingId, 'finding-1')
    assert.equal(h.confirms.length, 1)
    const c = h.confirms[0]!
    assert.equal(c.method, 'GET')
    assert.equal(c.origin, ORIGIN)
    assert.equal(c.path, '/search', 'the executing page, never the reflected query')
    assert.deepEqual(c.finding.exchangeIds, [])
  })

  it('fails closed on an unrecorded exchange id cited by a confirming round', () => {
    const h = harness()
    const round2 = { ...reflectedRound(2), exchangeIds: ['r2-forged'] }
    assert.equal(h.persist(receiptOf(round2)), null)
    assert.equal(h.confirms.length, 0)
  })

  it('fails closed on an executing page whose navigation the round never recorded', () => {
    const settled = reflectedRound(2)
    const page = settled['executingPage'] as Record<string, unknown>
    const h = harness()
    for (const round2 of [
      { ...settled, executingPage: { ...page, navigationId: 'r2:1:nav:99' } },
      { ...settled, navigationIds: [] },
      { ...settled, navigationIds: undefined },
    ]) {
      const receipt = receiptOf(round2)
      assert.deepEqual(receipt.target, { kind: 'unattributed' })
      assert.equal(h.persist(receipt), null)
    }
    assert.equal(h.confirms.length, 0)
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
    assert.equal(h.persist(receipt({ exchangeIds: ['r2-forged'] })), null)
    assert.equal(h.confirms.length, 1)
  })
})
