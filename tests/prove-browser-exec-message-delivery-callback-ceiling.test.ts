/**
 * pmr-6accd8ba394b: the Mode-2 message delivery reads the attestor's capped callback tuple list. A round whose
 * verified callbacks overflow `maxCallbackTuples` must fail closed (`browser_exec_message_ledger_lossy`), never arm the
 * kernel with a list it claims is complete (`omitted: 0`): a dropped callback could name another frame or a
 * nonce-carrying URL and so veto the finding.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { WitnessDrain } from '../src/server/boundary/browser/browser-witness-cdp.ts'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-origin-server.ts'
import type { FrameBoundAttestedCallback } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { HOST_EXECUTION_ATTESTATION_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import { buildCrossSiteMessageDelivery } from '../src/server/verify/coding-prove/prove-browser-exec-message-delivery.ts'
import type { BrowserExecCausalPort } from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import {
  recordCrossSitePage,
  type CrossSitePageRecord,
} from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { losslessWire, rootWitness } from './helpers/cross-site-session-fake.ts'

const NONCE = 'kovo-nonce-0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const ORIGIN = 'http://kovo-xs-0a1b2c3d.invalid'
const TARGET = 'https://app.example.test'

const callback = (i: number): FrameBoundAttestedCallback => ({
  frameUrl: `${TARGET}/embed?i=${i}` as FrameBoundAttestedCallback['frameUrl'],
  routeUrl: `${TARGET}/embed?i=${i}`,
  pageFrameId: 'F-1',
  runtimeOrigin: TARGET,
  attestedAt: 1_000 + i,
  channel: 'isolated_binding',
  frameId: 'F-1',
  target: 'page',
})

/** One armed `xs.newPage` page whose attestor counted `counted` verified calls but kept only `kept` tuples. */
function roundWith(
  counted: number,
  kept: number,
  drained: WitnessDrain = { kind: 'settled' },
): RoundState {
  const callbacks = Array.from({ length: kept }, (_, i) => callback(i))
  const attestor = {
    nonce: NONCE,
    settle: async () => ({ kind: 'settled', callbacks: callbacks, armedNonceRefused: 0 }),
    snapshot: () => ({
      callbackCount: counted,
      rejectedAttempts: 0,
      binding: { kind: 'attached' },
      priorNonceCalls: { settled: 0, unsettled: 0 },
    }),
  }
  const witness = { omitted: () => 0, messageLog: () => ({ kind: 'complete', messages: [] }) }
  const session = {
    browserContextId: 'ctx-1',
    attestation: { kind: 'armed', attestor },
    drain: async () => drained,
    wireLog: losslessWire([]),
    witnesses: rootWitness(witness),
  } as unknown as CrossSiteOriginPageSession
  const state = {
    browserExecNonces: [{ nonce: NONCE }],
    signal: new AbortController().signal,
    deferred: [],
  } as unknown as RoundState
  const page = { origin: ORIGIN, targetOrigin: TARGET, session } as unknown as CrossSitePageRecord
  recordCrossSitePage(state, page)
  return state
}

const causal = { ledgerOf: () => [] } as unknown as BrowserExecCausalPort
const ceiling = HOST_EXECUTION_ATTESTATION_BUDGETS.maxCallbackTuples

test('callbacks counted past the attestor tuple ceiling fail closed as a lossy ledger', async () => {
  const built = await buildCrossSiteMessageDelivery(roundWith(ceiling + 1, ceiling), causal)
  assert.deepEqual(built, { kind: 'unarmed', reason: 'browser_exec_message_ledger_lossy' })
})

test('a complete callback list (count == tuples) is not reported lossy', async () => {
  const built = await buildCrossSiteMessageDelivery(roundWith(ceiling, ceiling), causal)
  assert.notDeepEqual(built, { kind: 'unarmed', reason: 'browser_exec_message_ledger_lossy' })
})

test('a probe page with a frame still attaching is a lossy ledger; a slow request alone is not', async () => {
  const after = (pending: 'attach' | 'wire') =>
    buildCrossSiteMessageDelivery(roundWith(1, 1, { kind: 'deadline', pending: [pending] }), causal)
  const lossy = { kind: 'unarmed', reason: 'browser_exec_message_ledger_lossy' }
  assert.deepEqual(await after('attach'), lossy)
  assert.notDeepEqual(await after('wire'), lossy)
})
