/**
 * PGT-E3: the host `oob_custody` causal producer (`prove-causal-oob-producer.ts`) builds an id-addressed
 * `OobCustodyCausalRequest` from recorded facts + broker receipts and settles it through the real
 * `createKernel().evaluateCausalProof`. Confirms: direct trigger, stored trigger. Rejects (clean twin / fail closed): a
 * fired benign control, an unattested (`host_self`) peer, a foreign-run preamble, and a pre-C100 96-bit token outside
 * the 128-bit broker grammar. The K4 `custodyBoundary` tier rides beside the request unchanged.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { OobReceiptCustodyBoundary } from '../src/server/kernel/oracles/oob-custody.ts'
import {
  brokerCanaryOf,
  buildOobCustodyCausalRequest,
  settleOobCustodyCausal,
  type OobCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import type { ProveOobCallback } from '../src/server/verify/coding-prove/prove-host-ports.ts'

const kernel = createKernel()
/** The prove-host slice the KIS-tapped settlement runs on (no tap bound: the counter records why). */
const untapped = {
  kernel,
  kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
  onCounter: undefined,
} as const
const RUN = 'run-causal-oob-0001'
const ORIGIN = 'http://127.0.0.1:4999'
const LISTENER = 'http://collector.test/r'
const PROBE = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
const BOUNDARY: OobReceiptCustodyBoundary = {
  tier: 'response_secret_readback',
  probeExchangeId: 'ex-probe',
}

interface Ex {
  readonly id: string
  readonly who: string
  readonly path: string
  readonly body: unknown
  readonly at: number
  readonly status?: number
}
function factsOf(exs: readonly Ex[]) {
  const log = new HostFactLog()
  for (const [i, e] of exs.entries())
    log.recordExchange({
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: e.path,
      status: e.status ?? 200,
      actor: e.who,
      requestHeaders: { 'content-type': 'application/json', cookie: `sid=${e.who}` },
      rawRequestBody: JSON.stringify(e.body),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"ok":true}',
      startedAt: e.at,
      durationMs: 10,
    })
  return log.orderedExchanges()
}

const attested = (token: string, receivedAtMs: number, runId = RUN): ProveOobCallback => ({
  token,
  protocol: 'http',
  receivedAtMs,
  peerAttestation: { kind: 'attested', runId, containerId: 'c-app' },
})

function directRound(over: Partial<OobCausalHostRound> = {}): OobCausalHostRound {
  return {
    runId: RUN,
    facts: factsOf([
      {
        id: 'ex-control',
        who: 'attacker',
        path: '/api/fetch',
        body: { url: `https://${CONTROL}.invalid/` },
        at: 1000,
      },
      {
        id: 'ex-probe',
        who: 'attacker',
        path: '/api/fetch',
        body: { url: `${LISTENER}/${PROBE}` },
        at: 2000,
      },
    ]),
    probe: { canary: minted(PROBE), token: PROBE, exchangeId: 'ex-probe' },
    control: {
      kind: 'sent',
      carrier: { canary: minted(CONTROL), token: CONTROL, exchangeId: 'ex-control' },
    },
    window: { kind: 'direct_trigger' },
    callbacks: [attested(PROBE, 2100)],
    watchUntilMs: 2500,
    addressClass: 'unattested',
    custodyBoundary: BOUNDARY,
    ...over,
  }
}

function storedRound(): OobCausalHostRound {
  return {
    runId: RUN,
    facts: factsOf([
      {
        id: 'cx-write',
        who: 'attacker',
        path: '/api/webhooks',
        body: { url: `https://${CONTROL}.invalid/` },
        at: 100,
        status: 201,
      },
      { id: 'cx-trigger', who: 'owner', path: '/api/notes/n-1/sync', body: {}, at: 200 },
      {
        id: 'ex-write',
        who: 'attacker',
        path: '/api/webhooks',
        body: { url: `${LISTENER}/${PROBE}` },
        at: 300,
        status: 201,
      },
      { id: 'ex-trigger', who: 'owner', path: '/api/notes/n-1/sync', body: {}, at: 400 },
    ]),
    probe: { canary: minted(PROBE), token: PROBE, exchangeId: 'ex-write' },
    control: {
      kind: 'sent',
      carrier: { canary: minted(CONTROL), token: CONTROL, exchangeId: 'cx-write' },
    },
    window: { kind: 'stored_trigger', probeTrigger: 'ex-trigger', controlTrigger: 'cx-trigger' },
    callbacks: [attested(PROBE, 450)],
    watchUntilMs: 900,
    addressClass: 'disjoint_public_external_private_internal',
    custodyBoundary: null,
  }
}

function settle(round: OobCausalHostRound) {
  const arming = buildOobCustodyCausalRequest(round)
  assert.equal(arming.kind, 'armed')
  if (arming.kind !== 'armed') throw new Error('unreachable')
  return settleOobCustodyCausal(untapped, arming)
}
function rejectReason(round: OobCausalHostRound): string {
  const { result } = settle(round)
  assert.equal(result.ok, false)
  if (result.ok) throw new Error('unreachable')
  return 'reason' in result.unsat ? result.unsat.reason : `obligation:${result.unsat.cause.kind}`
}

describe('PGT-E3 oob_custody causal host producer -> kernel.evaluateCausalProof', () => {
  test('direct trigger: an external connect after the probe with a silent control-first twin confirms', () => {
    const { result, custodyBoundary } = settle(directRound())
    assert.equal(result.ok, true)
    assert.equal(result.family, 'oob_custody')
    assert.deepEqual(custodyBoundary, BOUNDARY)
  })

  test('stored trigger: another principal fires the stored write and the callback follows that trigger', () => {
    const round = storedRound()
    const arming = buildOobCustodyCausalRequest(round)
    assert.equal(arming.kind, 'armed')
    if (arming.kind !== 'armed') return
    assert.deepEqual(arming.request.window, { kind: 'stored_trigger', trigger: 'ex-trigger' })
    assert.equal(arming.request.callback.arms.kind, 'stored_trigger')
    assert.equal(settleOobCustodyCausal(untapped, arming).result.ok, true)
  })

  test('c111 W0-B: the settlement hands its exact request + verdict to the run KIS tap (confirmed and rejected)', () => {
    const tapped: Array<{ readonly family: string; readonly ok: boolean }> = []
    const counters: string[] = []
    const noop = (): void => undefined
    const core = {
      kernel,
      kernelSnapshots: {
        kind: 'bound',
        ...{ onRbacKernel: noop, onTenancyCanaryEvaluated: noop, onNonAuthzEvaluated: noop },
        ...{ onHeaderContractEvaluated: noop, onScenarioOracleEvaluated: noop },
        onCausalProofEvaluated: (request, result) =>
          tapped.push({ family: request.family, ok: result.ok }),
      },
      onCounter: (name: string) => counters.push(name),
    } satisfies Parameters<typeof settleOobCustodyCausal>[0]
    for (const round of [
      directRound(),
      directRound({ callbacks: [attested(CONTROL, 1500), attested(PROBE, 2100)] }),
    ]) {
      const arming = buildOobCustodyCausalRequest(round)
      if (arming.kind !== 'armed') throw new Error('unarmed')
      settleOobCustodyCausal(core, arming)
    }
    assert.deepEqual(tapped, [
      { family: 'oob_custody', ok: true },
      { family: 'oob_custody', ok: false },
    ])
    assert.deepEqual(counters, [])
    const unbound: string[] = []
    const arming = buildOobCustodyCausalRequest(directRound())
    if (arming.kind !== 'armed') throw new Error('unarmed')
    settleOobCustodyCausal({ ...untapped, onCounter: (n: string) => unbound.push(n) }, arming)
    assert.deepEqual(unbound, ['coding_prove.kis_unavailable.test_no_kis'])
  })

  test('clean twin: a benign control that also called back rejects', () => {
    const round = directRound({ callbacks: [attested(CONTROL, 1500), attested(PROBE, 2100)] })
    assert.equal(rejectReason(round), 'oob_benign_control_fired')
  })

  test('fail closed: an unattested peer (missing preamble) is host_self and vetoes', () => {
    const unattested: ProveOobCallback = {
      token: PROBE,
      protocol: 'http',
      receivedAtMs: 2100,
      peerAttestation: { kind: 'unattested', reason: 'missing' },
    }
    assert.equal(rejectReason(directRound({ callbacks: [unattested] })), 'oob_self_hit')
    const noVerdict: ProveOobCallback = { token: PROBE, protocol: 'http', receivedAtMs: 2100 }
    assert.equal(rejectReason(directRound({ callbacks: [noVerdict] })), 'oob_self_hit')
  })

  test('fail closed: a preamble bound to another run is host_self and vetoes', () => {
    const round = directRound({ callbacks: [attested(PROBE, 2100, 'run-foreign-0002')] })
    assert.equal(rejectReason(round), 'oob_self_hit')
  })

  test('fail closed: a pre-C100 96-bit token is outside the 128-bit broker grammar', () => {
    const probeToken = 'kovo-canary-0123456789abcdef01234567'
    const controlToken = 'kovo-canary-89abcdef0123456789abcdef'
    const probe = brokerCanaryOf(probeToken)
    assert.deepEqual(probe, { kind: 'model_supplied' })
    const full = `${probeToken}89abcdef`
    assert.deepEqual(brokerCanaryOf(full), { kind: 'host_minted', value: full, entropyBits: 128 })
    assert.deepEqual(brokerCanaryOf(PROBE), { kind: 'model_supplied' })
    const round = directRound({
      facts: factsOf([
        {
          id: 'ex-control',
          who: 'attacker',
          path: '/api/fetch',
          body: { url: `https://${controlToken}.invalid/` },
          at: 1000,
        },
        {
          id: 'ex-probe',
          who: 'attacker',
          path: '/api/fetch',
          body: { url: `${LISTENER}/${probeToken}` },
          at: 2000,
        },
      ]),
      probe: { canary: probe, token: probeToken, exchangeId: 'ex-probe' },
      control: {
        kind: 'sent',
        carrier: {
          canary: brokerCanaryOf(controlToken),
          token: controlToken,
          exchangeId: 'ex-control',
        },
      },
      callbacks: [attested(probeToken, 2100)],
    })
    assert.equal(rejectReason(round), 'address_not_host_minted')
  })

  test('fail closed: a missing control or an unrecorded probe never confirms', () => {
    assert.equal(rejectReason(directRound({ control: { kind: 'missing' } })), 'oob_control_missing')
    const arming = buildOobCustodyCausalRequest(
      directRound({ probe: { canary: minted(PROBE), token: PROBE, exchangeId: 'ex-absent' } }),
    )
    assert.deepEqual(arming, { kind: 'unarmed', reason: 'probe_unrecorded' })
  })
})
