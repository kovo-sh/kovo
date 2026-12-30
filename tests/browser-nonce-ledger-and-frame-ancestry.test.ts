/**
 * Rung-1 (<5s, $0, no Chromium) pins for C94 W0-B2 (settled-nonce ledger + callback-time frame ancestry):
 *   - a prior round's armed nonce firing from its stored payload never poisons a later round's clean twin when that
 *     nonce settled strictly before the twin started (it is tallied, not counted as a rejected call);
 *   - an unsettled (concurrent) or late-settled prior nonce on the clean twin fails closed as
 *     `browser_exec_twin_quiesce_breach` (custody alone still keeps the twin "fired" for the kernel, and the
 *     verified callbacks' witness channels: `tests/prove-causal-browser-exec-producer.test.ts`);
 *   - frame ancestry is bound at callback time (`executionContextId -> frameId`): a frame detached between the call and
 *     its ancestry read never attests (TOCTOU).
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createHostExecutionAttestor } from '../src/server/boundary/browser/scoped-browser.ts'
import {
  NO_PRIOR_NONCES,
  SettledNonceLedger,
  type PriorNonceLookup,
} from '../src/server/boundary/browser/scoped-browser-nonce-ledger.ts'
import type { BrowserExecutionAttestation } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { HOST_EXECUTION_ATTESTATION_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import type { RuntimeBrowserPriorNonceCalls } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type BrowserExecNonceMintRecord,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { callLongBinding, FakeCdpBrowserPage } from './helpers/scoped-browser-port-fake.ts'
import { browserExecTestHost, settleBrowserExecRound } from './helpers/browser-exec-causal-host.ts'

const ORIGIN = 'http://127.0.0.1:9'
const RUN_ID = 'run-nonce-ledger'
const T0 = 1_796_400_000_000
const NONE: RuntimeBrowserPriorNonceCalls = { settled: 0, unsettled: 0, latestSettledAtMs: null }
const flush = () => new Promise(resolve => setImmediate(resolve))

describe('SettledNonceLedger', () => {
  it('reads armed nonces as unsettled until their last visit ends, then settled at that host clock', () => {
    const ledger = new SettledNonceLedger()
    const lookup = ledger.lookupFor(RUN_ID)
    const first = ledger.arm(RUN_ID, 'nonce-round-one-0123456789')
    const second = ledger.arm(RUN_ID, 'nonce-round-one-0123456789')
    assert.deepEqual(lookup.standingOf('nonce-round-one-0123456789'), { kind: 'unsettled' })
    first.settle()
    first.settle()
    assert.deepEqual(
      lookup.standingOf('nonce-round-one-0123456789'),
      { kind: 'unsettled' },
      'one visit still runs',
    )
    const before = Date.now()
    second.settle()
    const standing = lookup.standingOf('nonce-round-one-0123456789')
    assert.equal(standing?.kind, 'settled')
    assert.ok(standing?.kind === 'settled' && standing.settledAtMs >= before)
    assert.equal(lookup.standingOf('never-armed-nonce-0123456789'), null)
    assert.equal(lookup.standingOf(''), null)
  })

  it('is run-scoped: another run never sees this run’s nonces; a run-less visit sees none', () => {
    const ledger = new SettledNonceLedger()
    ledger.arm(RUN_ID, 'nonce-of-run-a-0123456789').settle()
    assert.equal(ledger.lookupFor('run-b').standingOf('nonce-of-run-a-0123456789'), null)
    assert.equal(ledger.lookupFor(undefined).standingOf('nonce-of-run-a-0123456789'), null)
    ledger.arm(undefined, 'ignored-nonce-0123456789').settle()
  })

  it('evicts the oldest run whole at the registered ceiling (its nonces then read unknown: fail closed)', t => {
    t.mock.method(console, 'warn', () => undefined)
    const ledger = new SettledNonceLedger()
    const ceiling = HOST_EXECUTION_ATTESTATION_BUDGETS.maxLedgerNonces
    ledger.arm('run-old', 'old-nonce-0123456789').settle()
    for (let i = 0; i < ceiling; i++) ledger.arm('run-new', `new-nonce-${i}-0123456789`).settle()
    assert.equal(ledger.lookupFor('run-old').standingOf('old-nonce-0123456789'), null)
    assert.equal(ledger.lookupFor('run-new').standingOf('new-nonce-0-0123456789')?.kind, 'settled')
  })
})

describe('attestor tallies prior-round nonces instead of rejecting them', () => {
  async function fire(
    priorNonces: PriorNonceLookup,
    presented: string,
  ): Promise<BrowserExecutionAttestation> {
    const fake = new FakeCdpBrowserPage({ url: `${ORIGIN}/notes/8`, securityOrigin: ORIGIN })
    const attestor = createHostExecutionAttestor({
      now: Date.now,
      expectedOrigin: ORIGIN,
      priorNonces,
    })
    await attestor.attachToPage(fake.page())
    await callLongBinding(fake, 'main', presented)
    return attestor.snapshot()
  }

  it('settled, unsettled and unknown foreign nonces land in distinct counters', async () => {
    const ledger = new SettledNonceLedger()
    ledger.arm(RUN_ID, 'settled-prior-nonce-0123456789').settle()
    ledger.arm(RUN_ID, 'running-prior-nonce-0123456789')
    const lookup = ledger.lookupFor(RUN_ID)

    const settled = await fire(lookup, 'settled-prior-nonce-0123456789')
    assert.equal(settled.rejectedAttempts, 0)
    assert.equal(settled.priorNonceCalls.settled, 1)
    assert.ok((settled.priorNonceCalls.latestSettledAtMs ?? 0) > 0)

    const running = await fire(lookup, 'running-prior-nonce-0123456789')
    assert.deepEqual(running.priorNonceCalls, { ...NONE, unsettled: 1 })
    assert.equal(running.rejectedAttempts, 0)

    const forged = await fire(lookup, 'forged-unknown-nonce-0123456789')
    assert.deepEqual(forged.priorNonceCalls, NONE)
    assert.equal(forged.rejectedAttempts, 1)

    const unledgered = await fire(NO_PRIOR_NONCES, 'settled-prior-nonce-0123456789')
    assert.equal(unledgered.rejectedAttempts, 1, 'no ledger: a foreign nonce stays a rejected call')
  })
})

describe('callback-time frame ancestry (TOCTOU)', () => {
  it('a frame detached between the binding call and its ancestry read never attests', async () => {
    const fake = new FakeCdpBrowserPage({ url: `${ORIGIN}/notes/7`, securityOrigin: ORIGIN })
    fake.addFrame({
      id: 'widget',
      parentId: 'main',
      url: `${ORIGIN}/notes/7`,
      securityOrigin: ORIGIN,
    })
    const attestor = createHostExecutionAttestor({
      now: Date.now,
      expectedOrigin: ORIGIN,
      priorNonces: NO_PRIOR_NONCES,
    })
    await attestor.attachToPage(fake.page())
    const release = fake.holdFrameTree()
    fake.run('widget', `__kovoAttestExecution(${JSON.stringify(attestor.nonce)})`)
    fake.detach('widget')
    // A same-URL replacement frame appears before the read lands: URL matching would have bound it.
    fake.addFrame({
      id: 'impostor',
      parentId: 'main',
      url: `${ORIGIN}/notes/7`,
      securityOrigin: ORIGIN,
    })
    release()
    await flush()
    const snap = attestor.snapshot()
    assert.equal(snap.verified, false)
    assert.equal(snap.callbackCount, 0)
    assert.equal(snap.rejectedAttempts, 1)
  })

  it('clean twin: an attached frame keeps attesting with its frameId-bound URL', async () => {
    const fake = new FakeCdpBrowserPage({ url: `${ORIGIN}/notes/7`, securityOrigin: ORIGIN })
    const attestor = createHostExecutionAttestor({
      now: Date.now,
      expectedOrigin: ORIGIN,
      priorNonces: NO_PRIOR_NONCES,
    })
    await attestor.attachToPage(fake.page())
    await callLongBinding(fake, 'main', attestor.nonce)
    assert.deepEqual(
      attestor.snapshot().callbacks?.map(c => [c.frameUrl, c.runtimeOrigin, c.channel]),
      [[`${ORIGIN}/notes/7`, ORIGIN, 'isolated_binding']],
    )
  })
})

function newState(): RoundState {
  return {
    round: 2,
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
    session: 'r2:1',
    personaSessionOf: () => 'r2:1',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
}

function plant(state: RoundState, persona: string, handle: string): void {
  const ex: RecordedProveExchange = {
    exchangeId: `ex-${state.exchanges.length + 1}`,
    seq: ++state.seq,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/notes',
    path: '/notes',
    query: {},
    rawRequestUrl: `${ORIGIN}/notes`,
    rawRequestHeaders: {},
    rawRequestBody: JSON.stringify({ text: state.mints.get(handle)?.plaintext }),
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ text: state.mints.get(handle)?.plaintext }),
    requestJson: { text: 'note' },
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":7}',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: `fp-${persona}`,
    usedHandles: [handle],
  }
  state.exchanges.push(ex)
}

/**
 * A stored round-2 clean twin (bob renders note 8, whose page also renders `twinPrior`) BEFORE alice plants note 7, then
 * the probe (bob renders note 7).
 */
function round(
  twinPrior: (twinStartedAtMs: number) => RuntimeBrowserPriorNonceCalls,
  twinRejected = 0,
  probeChannel: 'isolated_binding' | 'isolated_short_binding' = 'isolated_binding',
): RoundState {
  const state = newState()
  const mint: BrowserExecNonceMintRecord = mintBrowserExecNonce(state, RUN_ID, T0)
  const nav = (
    url: string,
    role: string,
    fires: boolean,
    startedAtMs: number,
    prior: RuntimeBrowserPriorNonceCalls,
  ) =>
    recordBrowserAttestation(state, {
      committedUrls: [url],
      finalPageUrl: null,
      entry: 'visit',
      renderedMarkupCarriesNonce: fires,
      renderedMarkupTruncated: false,
      stepsCarryNonce: false,
      persona: 'bob',
      roleTag: role,
      attestationNonce: mint.nonce,
      callback: fires
        ? { frameOrigin: ORIGIN, attestedAtMs: startedAtMs + 100, frameUrl: url }
        : null,
      callbackCount: fires ? 1 : 0,
      callbacks: fires
        ? [
            {
              frameUrl: url,
              runtimeOrigin: ORIGIN,
              attestedAtMs: startedAtMs + 100,
              channel: probeChannel,
            },
          ]
        : [],
      documentLoad: {
        url,
        finalUrl: url,
        status: 200,
        hops: [{ url, status: 200, exchangeId: `doc-${role}` }],
      },
      rejectedAttempts: role === 'control' ? twinRejected : 0,
      shortAlias: { status: 'intact' },
      binding: { kind: 'attached' },
      priorNonceCalls: prior,
      startedAtMs,
      endedAtMs: startedAtMs + 500,
      priorExchangeCount: state.exchanges.length,
    })
  nav(`${ORIGIN}/notes/8`, 'control', false, T0 + 500, twinPrior(T0 + 500))
  plant(state, 'alice', mint.handle)
  nav(`${ORIGIN}/notes/7`, 'probe', true, T0 + 1_000, NONE)
  return state
}

const settle = (state: RoundState) =>
  settleBrowserExecRound(
    state,
    { oracle: 'xss_stored', script: '' },
    browserExecTestHost(p => `fp-${p}`),
    () => 'low',
  )

describe('cross-round clean twin self-poisoning (C94 M1)', () => {
  it('regression: a round-1 nonce settled before the twin started never fires the twin; the round confirms', () => {
    const out = settle(round(start => ({ settled: 2, unsettled: 0, latestSettledAtMs: start - 1 })))
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })

  it('an unknown foreign nonce on the twin still fires it (kernel clean_twin_fired)', () => {
    const out = settle(round(() => NONE, 1))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'clean_twin_fired')
  })

  it('an unsettled or late-settled prior nonce on the twin fails closed as a quiesce breach', () => {
    for (const prior of [
      () => ({ settled: 0, unsettled: 1, latestSettledAtMs: null }),
      (start: number) => ({ settled: 1, unsettled: 0, latestSettledAtMs: start }),
      (start: number) => ({ settled: 1, unsettled: 0, latestSettledAtMs: start + 10 }),
    ]) {
      const out = settle(round(prior))
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'browser_exec_twin_quiesce_breach')
    }
  })

  it('regression: a production-minted nonce executed through the run alias confirms like the long binding', () => {
    const out = settle(round(() => NONE, 0, 'isolated_short_binding'))
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })
})
