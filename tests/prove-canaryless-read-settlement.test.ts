/**
 * Canary-less read settlement producer misses (<1s, $0): an unarmed host read names its miss in the failed stage
 * (`causal_disclosure_unarmed.<reason>`, as the disclosure route does) and carries typed `causal_read_unarmed` facts
 * (1-based host steps of the probe, the plants and the viewer baseline; never a mint value).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import { settleCanarylessCausalRead } from '../src/server/verify/coding-prove/prove-canaryless-read-settlement.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'

const ORIGIN = 'https://app-a.example'
const SECRET = '4b8e0c2f6a1d93e7c5b0a8f2d4e6c1a9'
const MINT: HostDeltaMint = {
  kind: 'string',
  mintId: 'h-secret',
  alphabet: '0123456789abcdef',
  length: SECRET.length,
  value: SECRET,
}

function exchange(
  seq: number,
  who: string,
  method: string,
  path: string,
  body: string | undefined,
  response: unknown,
): RecordedProveExchange {
  return {
    exchangeId: `x${seq}`,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: body,
    requestHeaders: {},
    requestBody: body,
    requestJson: body === undefined ? undefined : JSON.parse(body),
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(response),
    responseJson: response,
    actorPersona: who,
    actorTenant: `t-${who}`,
    actorRole: null,
    credentialFingerprint: `fp-${who}`,
    usedHandles: [],
  } as unknown as RecordedProveExchange
}

describe('settleCanarylessCausalRead unarmed producer miss', () => {
  test('a plant with no viewer baseline names its stage and carries causal_read_unarmed steps', async () => {
    const plant = exchange(1, 'b', 'POST', '/api/notes', JSON.stringify({ memo: SECRET }), {})
    const probe = exchange(2, 'a', 'GET', '/api/notes/n-1', undefined, { memo: SECRET })
    const state = { exchanges: [plant, probe], ...newRoundExecLedgers() } as unknown as RoundState
    state.deltaMints.set(MINT.mintId, MINT)
    const core = { onCounter: () => {} } as unknown as ProveHostCore
    const out = await settleCanarylessCausalRead(
      core,
      state,
      { oracle: 'cross_tenant_read' },
      probe,
      '/api/notes/:id',
    )
    assert.equal(out.kind, 'settled')
    if (out.kind !== 'settled') return
    const { result } = out
    assert.ok(!result.confirmed)
    assert.equal(result.reasonCode, 'causal_disclosure_unarmed')
    assert.equal(result.failedStage, 'causal_disclosure_unarmed.viewer_baseline_missing')
    assert.deepEqual(result.facts, {
      kind: 'causal_read_unarmed',
      reason: 'viewer_baseline_missing',
      probeStep: 2,
      plantSteps: [1],
      viewerBaselineStep: null,
    })
    assert.ok(!JSON.stringify(result.facts).includes(SECRET))
  })
})
