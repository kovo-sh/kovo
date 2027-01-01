/**
 * pmr-6accd8ba394b: the Mode-2 message delivery reads the attestor's capped callback tuple list. A round whose
 * verified callbacks overflow `maxCallbackTuples` must fail closed (`browser_exec_message_ledger_lossy`), never arm the
 * kernel with a list it claims is complete (`omitted: 0`): a dropped callback could name another frame or a
 * nonce-carrying URL and so veto the finding.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { WitnessDrain } from '../src/server/boundary/browser/browser-witness-cdp.ts'
import { HOST_EXECUTION_ATTESTATION_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import { buildCrossSiteMessageDelivery } from '../src/server/verify/coding-prove/prove-browser-exec-message-delivery.ts'
import { recordCrossSitePage } from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { losslessWire, rootWitness } from './helpers/cross-site-session-fake.ts'
import { armedEmbedder, pageSessionStandIn, witnessStandIn } from './helpers/real-browser-ports.ts'

const NONCE = 'kovo-nonce-0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const ORIGIN = 'http://kovo-xs-0a1b2c3d.invalid'
const TARGET = 'https://app.example.test'

/** One armed `xs.newPage` page whose frame ran the nonce `calls` times: the real attestor counts all and keeps `kept`. */
async function roundWith(
  calls: number,
  kept: number,
  drained: WitnessDrain = { kind: 'settled' },
): Promise<RoundState> {
  const at = { nonce: NONCE, origin: ORIGIN, embed: `${TARGET}/embed`, frame: 'F-1' }
  const { attestor, execute } = await armedEmbedder(at)
  for (let call = 0; call < calls; call++) execute(NONCE)
  const { callbacks } = await attestor.settle(new AbortController().signal)
  assert.deepEqual([attestor.snapshot().callbackCount, callbacks.length], [calls, kept])
  const witness = witnessStandIn({
    omitted: () => 0,
    messageLog: () => ({ kind: 'complete', messages: [] }),
  })
  const session = pageSessionStandIn({
    attestation: { kind: 'armed', attestor },
    drain: async () => drained,
    wireLog: losslessWire([]),
    witnesses: rootWitness(witness),
  })
  const state = {
    browserExecNonces: [{ nonce: NONCE }],
    signal: new AbortController().signal,
    deferred: [],
  } as unknown as RoundState
  recordCrossSitePage(state, {
    ...{ origin: ORIGIN, targetOrigin: TARGET, dial: CANONICAL_DIAL, session, actions: () => [] },
    twinReplay: { routes: new Map(), replay: async () => assert.fail('no message to replay') },
  })
  return state
}

const causal = { ledgerOf: () => [] }
const ceiling = HOST_EXECUTION_ATTESTATION_BUDGETS.maxCallbackTuples

test('callbacks counted past the attestor tuple ceiling fail closed as a lossy ledger', async () => {
  const built = await buildCrossSiteMessageDelivery(await roundWith(ceiling + 1, ceiling), causal)
  assert.deepEqual(built, { kind: 'unarmed', reason: 'browser_exec_message_ledger_lossy' })
})

test('a complete callback list (count == tuples) is not reported lossy', async () => {
  const built = await buildCrossSiteMessageDelivery(await roundWith(ceiling, ceiling), causal)
  assert.notDeepEqual(built, { kind: 'unarmed', reason: 'browser_exec_message_ledger_lossy' })
})

test('a probe page with a frame still attaching is a lossy ledger; a slow request alone is not', async () => {
  const after = async (pending: 'attach' | 'wire') =>
    buildCrossSiteMessageDelivery(
      await roundWith(1, 1, { kind: 'deadline', pending: [pending] }),
      causal,
    )
  const lossy = { kind: 'unarmed', reason: 'browser_exec_message_ledger_lossy' }
  assert.deepEqual(await after('attach'), lossy)
  assert.notDeepEqual(await after('wire'), lossy)
})
