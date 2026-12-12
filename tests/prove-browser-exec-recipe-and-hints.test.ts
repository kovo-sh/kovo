/**
 * Rung-1 (<5s, $0) contract: the `browser_exec` recipe, its settlement hints and the next-move coaching name the one
 * thing the host attestor counts as a sink witness — a planted payload that EXECUTES `__kovoAttestExecution(<handle>)`
 * — and stay universal (no framework vocabulary):
 *   - the registry's xss route example plants the executing call with the minted handle and arms both visits with it;
 *     its note covers multi-view rendering, parse-context fitting and write-side length ceilings;
 *   - the settlement's custody hint and the kernel's relayed `xss_no_sink_witness` reason both name the binding call
 *     (the kernel reason is still relayed verbatim first);
 *   - a repeated `invalid_whitebox_guard_premise` coaches re-reading the cited guard or testing enforcement live
 *     (a denied probe still pivots), and the swarm goal no longer drops a reproducible Medium-impact defect.
 */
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
  settleBrowserExecRound,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'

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
    clock: new ProveRoundClock(),
    notes: new Map(),
    console: new ProveConsoleBuffer(t => t),
    session: 'r1:1',
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
  }
}

/** An armed navigation the host attestor saw no binding call on (payload inert or never planted). */
function silentVisit(state: RoundState, roleTag: string, nonce: string, path: string): void {
  const startedAtMs = Date.now()
  recordBrowserAttestation(state, {
    navigatedUrls: [`${ORIGIN}${path}`],
    entry: 'visit',
    renderedMarkupCarriesNonce: false,
    stepsCarryNonce: false,
    persona: 'bob',
    roleTag,
    attestationNonce: nonce,
    callback: null,
    callbackCount: 0,
    rejectedAttempts: 0,
    shortAlias: { status: 'unattached' },
    startedAtMs,
    endedAtMs: startedAtMs + 1,
    priorExchangeCount: 0,
  })
}

const settle = (state: RoundState) =>
  settleBrowserExecRound(
    state,
    { oracle: 'xss_reflected', script: '' },
    { runId: RUN_ID, targetOrigin: ORIGIN, credentialOf: p => `fp-${p}` },
  )

describe('browser_exec recipe names the executing attestation call', () => {
  const route = ROUTE_ORACLE_SPECS.find(
    r => r.canonicalName === resolveOracleRoute('xss_stored')?.canonical,
  )

  it('the registry example plants the executing call with the minted handle and arms both visits with it', () => {
    assert.ok(route, 'xss route registered')
    const ex = route.modes[0]!.exampleScript
    assert.match(ex, /const n = kovo\.mint\('browserExecNonce'\)/)
    assert.ok(ex.includes(`"${KOVO_EXECUTION_ATTESTATION_BINDING}('" + n + "')"`), ex)
    assert.equal(
      ex.match(/attestationNonce: n/g)?.length,
      2,
      'probe + clean twin armed with the same handle',
    )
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
  it('a custody rejection (no probe navigation) teaches the executing call', () => {
    const state = newState()
    mintBrowserExecNonce(state, RUN_ID, Date.now())
    const out = settle(state)
    assert.equal(out.confirmed, false)
    assert.match(String(out.reasonCode), /browser_exec_missing_probe_navigation/)
    assert.ok(out.hint?.includes(CALL), String(out.hint))
  })

  it('xss_no_sink_witness relays the kernel reason verbatim, then names the executing call', () => {
    const state = newState()
    const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
    silentVisit(state, 'probe', mint.nonce, `/search?q=${mint.nonce}`)
    silentVisit(state, 'control', mint.nonce, '/search?q=plain')
    const out = settle(state)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'xss_no_sink_witness', JSON.stringify(out))
    assert.match(String(out.hint), /^no sink binding call was observed on the probe navigation\. /)
    assert.ok(out.hint?.includes(`never called ${CALL}`), String(out.hint))
  })
})

describe('next-move coaching', () => {
  const nextMove = (reasonCode: string, status?: number) =>
    proveNextMoveOf({
      reasonCode,
      fix: [],
      visibility: null,
      probe: status === undefined ? undefined : { status },
    })

  it('invalid_whitebox_guard_premise: re-read the cited guard or test role enforcement live', () => {
    const m = nextMove('invalid_whitebox_guard_premise', 200)
    assert.equal(m.category, 'evidence_gap')
    assert.match(m.line, /refused identically on every re-run/)
    assert.match(m.line, /exact guard line/)
    assert.match(m.line, /test role enforcement live/)
    assert.equal(nextMove('invalid_whitebox_guard_premise', 403).category, 'target_enforced_pivot')
  })

  it('xss_raw_reflection_only names the binding call', () => {
    assert.ok(nextMove('xss_raw_reflection_only').line.includes(CALL))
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
