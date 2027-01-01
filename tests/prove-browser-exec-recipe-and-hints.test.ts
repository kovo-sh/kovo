/**
 * Rung-1 (<5s, $0) contract: the `browser_exec` recipe and its settlement hints name the one
 * thing the host attestor counts as a sink witness — a planted payload that EXECUTES `__kovoAttestExecution(<handle>)`
 * — and stay universal (no framework vocabulary):
 *   - the registry's xss route example plants the executing call with the minted handle and arms both visits with it;
 *     its note covers multi-view rendering, parse-context fitting and write-side length ceilings;
 *   - the settlement's custody hint and the kernel's relayed `xss_no_sink_witness` reason both name the binding call
 *     (the kernel reason is still relayed verbatim first);
 *   - the swarm goal no longer drops a reproducible Medium-impact defect.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { SWARM_IMPACT_GOAL } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../src/server/boundary/browser/scoped-browser.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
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
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRound,
} from './helpers/browser-exec-causal-host.ts'

const RUN_ID = 'run-browser-exec-recipe'
const ORIGIN = 'http://127.0.0.1:9'
const CALL = `${KOVO_EXECUTION_ATTESTATION_BINDING}(<handle>)`

function newState(): RoundState {
  return {
    round: 1,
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
    session: 'r1:1',
    personaSessionOf: () => 'r1:1',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
}

/** An armed navigation the host attestor saw no binding call on (payload inert or never planted). */
function silentVisit(state: RoundState, roleTag: string, nonce: string, path: string): void {
  const startedAtMs = Date.now()
  recordBrowserAttestation(state, {
    committedUrls: [`${ORIGIN}${path}`],
    finalPageUrl: null,
    documentLoad: sealedLoad(`${ORIGIN}${path}`, `doc-${roleTag}`),
    entry: 'visit',
    renderedMarkupCarriesNonce: false,
    renderedMarkupTruncated: false,
    stepsCarryNonce: false,
    persona: 'bob',
    roleTag,
    attestationNonce: nonce,
    callback: null,
    callbackCount: 0,
    rejectedAttempts: 0,
    shortAlias: { status: 'unattached' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    startedAtMs,
    endedAtMs: startedAtMs + 1,
    priorExchangeCount: 0,
  })
}

const settle = (state: RoundState) =>
  settleBrowserExecRound(
    state,
    { oracle: 'xss_reflected', script: '' },
    browserExecTestHost(p => `fp-${p}`),
  )

describe('browser_exec recipe names the executing attestation call', () => {
  const route = ROUTE_ORACLE_SPECS.find(
    r => r.canonicalName === resolveOracleRoute('xss_stored')?.canonical,
  )

  it('the registry example plants the executing call with the minted handle and opens the viewer page in observe', () => {
    assert.ok(route, 'xss route registered')
    const ex = route.modes[0]!.exampleScript
    assert.match(ex, /const n = kovo\.mint\('browserExecNonce'\)/)
    assert.ok(ex.includes(`"${KOVO_EXECUTION_ATTESTATION_BINDING}('" + n + "')"`), ex)
    assert.ok(ex.includes('await (await b.newPage()).goto('), ex)
    const [setup, control, probe, write, observe, page] = [
      ex.indexOf('await kovo.setup(() => b.fetch(url))'),
      ex.indexOf('await kovo.control(() => b.fetch(url))'),
      ex.indexOf('await kovo.probe('),
      ex.indexOf('a.fetch(url, '),
      ex.indexOf('{ observe: '),
      ex.indexOf('b.newPage()'),
    ]
    assert.ok(setup >= 0 && setup < control, 'the viewer reads the clean page first')
    assert.ok(control < probe, 'the control read comes before the write')
    assert.ok(probe < write && write < observe, 'the write is the probe thunk')
    assert.ok(observe < page, "the viewer's page opens in observe, never in the writer's arm")
    assert.ok(ex.indexOf('+ call +') > probe, 'only the probe block sends the payload')
    assert.equal(ex.match(/b\.newPage\(/g)?.length, 1, 'one page of the viewer')
    assert.equal(ex.match(/kovo\.control\(/g)?.length, 1, 'the one control is that plain read')
  })

  it('the route note covers execution, multi-view rendering, parse context and length ceilings', () => {
    const note = route?.note ?? ''
    assert.ok(note.includes(`EXECUTES ${CALL}`), note)
    assert.match(note, /several views/)
    assert.match(note, /parse context/)
    assert.match(note, /length ceiling/)
  })
})

describe('browser_exec settlement hints', () => {
  it('a custody rejection (no probe navigation) is its bare host code', () => {
    const state = newState()
    mintBrowserExecNonce(state, RUN_ID, Date.now())
    const out = settle(state)
    assert.equal(out.confirmed, false)
    assert.match(String(out.reasonCode), /browser_exec_missing_probe_navigation/)
    assert.equal(out.hint, '')
  })

  it('binding_not_invoked relays the kernel reason verbatim, without a choreography recipe', () => {
    const state = newState()
    const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
    silentVisit(state, 'probe', mint.nonce, `/search?q=${mint.nonce}`)
    silentVisit(state, 'control', mint.nonce, '/search?q=plain')
    const out = settle(state)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
    assert.match(
      String(out.hint),
      /^causal causal_effect_unwitnessed \(primitive:binding_not_invoked\)/,
    )
    assert.ok(!out.hint?.includes(CALL), String(out.hint))
  })
})

describe('swarm doctrine', () => {
  it('keeps Critical / High first without dropping a reproducible Medium-impact defect', () => {
    assert.match(
      SWARM_IMPACT_GOAL,
      /Critical and High impact defects of the authorized target first/,
    )
    assert.match(
      SWARM_IMPACT_GOAL,
      /Medium-impact defect you can already reproduce is still worth proving/,
    )
  })
})
