/**
 * Rung-1 proof (<5s, no network): the `timing_dose` settlement reads its baseline carrier from the host-recorded
 * benign request that the dose request extends, not just the last benign request on the same method + path. A
 * script that sends the matching benign value (`q=abc`) and then a second benign re-read (`q=xyz`) before the dosed
 * `q=abc' AND SLEEP(<dose>)-- ` request must not end up with a refuted `timing_dose_intentional_code_slot`. The
 * clean twin (only the matching benign request) confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleTimingDose } from '../src/server/verify/coding-prove/prove-timing-dose-settlement.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const UNIT_SECONDS = 0.06
const core = {
  runId: 'run-timing-dose-baseline-binding',
  catalog: DEFAULT_PROVE_DIALECTS_CATALOG,
} as unknown as ProveHostCore

function roundState(): RoundState {
  return {
    round: 1,
    explore: true,
    mints: new Map(),
    canaries: [],
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges: [],
    deferred: [],
    oobMints: [],
    seq: 100,
    notes: new Map(),
  } as unknown as RoundState
}

function exchange(state: RoundState, q: string, usedHandles: string[] = []): RecordedProveExchange {
  state.seq += 1
  const pathAndQuery = `/search?q=${encodeURIComponent(q)}`
  return {
    exchangeId: `ex-${state.seq}`,
    seq: state.seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/search',
    pathAndQuery,
    query: { q },
    rawRequestUrl: `${ORIGIN}${pathAndQuery}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '[]',
    responseJson: [],
    actorPersona: 'alice',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: null,
    roleTag: usedHandles.length ? 'probe' : 'control',
    usedHandles,
  }
}

/** Host replay double: substitutes the dose literal and holds the response for exactly that many seconds. */
function sleepingReplay(state: RoundState) {
  return async (src: RecordedProveExchange, swaps: readonly (readonly [string, string])[]) => {
    let q = src.query['q']!
    let seconds = 0
    for (const [from, to] of swaps) {
      const literal = state.mints.get(to)!.plaintext
      q = q.split(from).join(literal)
      seconds = Number(literal)
    }
    await new Promise(r => setTimeout(r, seconds * 1000))
    return exchange(state, q)
  }
}

async function settle(benignValues: readonly string[]) {
  const state = roundState()
  const mint = roundMintApi(core, state, new Set(), 'mysql_sleep')
  const handle = mint('timingDose', { unitSeconds: UNIT_SECONDS }) as string
  for (const v of benignValues) state.exchanges.push(exchange(state, v))
  state.exchanges.push(exchange(state, `abc' AND SLEEP(${handle})-- `, [handle]))
  try {
    return await settleTimingDose(
      state,
      { oracle: 'timing_dose', mode: 'mysql_sleep', script: '' } as never,
      sleepingReplay(state),
      30_000,
    )
  } finally {
    for (const cleanup of state.deferred) cleanup()
  }
}

describe('timing_dose baseline carrier binds to the benign value the dose extends', () => {
  test('clean twin: only the matching benign request confirms', async () => {
    const out = await settle(['abc'])
    assert.equal(out.reasonCode, 'timing_dose_confirmed', String(out.hint))
    assert.equal(out.confirmed, true)
  })

  test('order control: matching benign value sent last also confirms', async () => {
    const out = await settle(['xyz', 'abc'])
    assert.equal(out.reasonCode, 'timing_dose_confirmed', String(out.hint))
  })

  test('a later benign re-read with another value does not refute the lead', async () => {
    const out = await settle(['abc', 'xyz'])
    assert.notEqual(
      out.reasonCode,
      'timing_dose_intentional_code_slot',
      'host bound the baseline to the last benign request, not the one the dose extends',
    )
    assert.ok(
      out.confirmed || classifyKernelRejectCode(out.reasonCode) !== 'refuted',
      `${out.reasonCode} classed refuted`,
    )
  })

  for (const benign of [[''], ['xyz']]) {
    test(`a benign value the dose does not extend (${JSON.stringify(benign)}) is missing evidence`, async () => {
      const out = await settle(benign)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'missing_timing_dose_baseline')
      assert.equal(classifyKernelRejectCode(out.reasonCode), 'flash_suppliable')
    })
  }
})
