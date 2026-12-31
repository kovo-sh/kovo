import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { legacyBrowserPinRequest } from './helpers/browser-exec-legacy-pin.ts'
import { liveRound } from './helpers/live-witness-round.ts'

const origin = 'https://app.example.test'
const url = `${origin}/docs/42`
const nonce = 'browser-control-test-nonce'
const runId = 'browser-control-test'
const kernel = createKernel()

// Replay inert host records. No fixture runs page code or sends a write.
function recordedNavigation(
  navigationId: string,
  startedAtMs: number,
  calls: boolean,
  status: number,
) {
  return {
    navigationId,
    persona: 'viewer',
    browserContextId: 'viewer-context',
    origin,
    pathTemplate: '/docs/:id',
    startedAtMs,
    endedAtMs: startedAtMs + 10,
    bindingInstalled: true,
    bindingInvoked: calls,
    carriesNonce: false,
    committedUrls: [url],
    witnesses: calls
      ? [
          {
            nonce,
            origin,
            bindingInvoked: true,
            context: 'isolated_binding',
            navigationId,
            observedAtMs: startedAtMs + 5,
          },
        ]
      : [],
    executingContexts: {
      tuples: calls ? [{ frameUrl: url, runtimeOrigin: origin }] : [],
      omitted: 0,
    },
    documentLoad: { finalUrl: url, status },
  }
}

function assertStoredRejection({
  probeCalled = true,
  twinCalled = false,
  twinStatus = 200,
  twinBody = {},
  reason,
}: {
  probeCalled?: boolean
  twinCalled?: boolean
  twinStatus?: number
  twinBody?: Pick<RawFactExchangeInput, 'responseBody' | 'responseBinary'>
  reason?: string
}) {
  const arming = legacyBrowserPinRequest({
    vulnClass: 'xss_stored',
    runId,
    targetOrigin: origin,
    sinkNonce: { runId, nonce, mintedByHost: true },
    cleanTwin: recordedNavigation('twin', 100, twinCalled, twinStatus),
    probe: recordedNavigation('probe', 300, probeCalled, 200),
    write: {
      exchangeId: 'write',
      browserContextId: 'writer-context',
      persona: 'writer',
      completedAtMs: 200,
      writerPrivilege: 'low',
    },
  })
  assert.equal(arming.kind, 'armed')
  const { request } = arming
  const ledger = request.ledger.map(row =>
    row.exchangeId === 'twin-load' ? { ...row, ...twinBody } : row,
  )
  const verdict = kernel.evaluateCausalProof({ ...request, ledger })
  assert.equal(verdict.ok, false)
  if (reason !== undefined)
    assert.equal('cause' in verdict.unsat ? verdict.unsat.code : verdict.unsat.reason, reason)
}

test('a silent probe cannot confirm a stored finding', () => {
  assertStoredRejection({ probeCalled: false, reason: 'binding_not_invoked' })
})

test('a fired 404 exact control cannot corroborate a stored finding', () => {
  assertStoredRejection({ twinCalled: true, twinStatus: 404 })
})

test('a fired stand-in cannot be masked by a silent manual control', async () => {
  const { out } = await liveRound('bob', 1, undefined, {
    twin: 'fired',
    twinAt: { doc: '/feed?item=1' },
    manualTwin: { persona: 'bob', when: 'before_write' },
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'clean_twin_fired')
})

test('an empty 200 control is unserved', () => {
  assertStoredRejection({ twinBody: { responseBody: '' }, reason: 'clean_twin_unserved' })
})

test('a truncated 200 control is unserved', () => {
  assertStoredRejection({
    twinBody: {
      responseBinary: { bodyBase64: Buffer.from('partial').toString('base64'), truncated: true },
    },
    reason: 'clean_twin_unserved',
  })
})

test('a live probe whose hydration was never observed refuses to confirm', async () => {
  const { out } = await liveRound('bob', 0, undefined, {
    viewerArm: 'probe',
    settleSweep: 'unavailable',
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.reasonCode, 'browser_exec_probe_hydration_unsettled')
})
