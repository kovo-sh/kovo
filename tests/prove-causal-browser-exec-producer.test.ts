/**
 * Rung-1 (<5s, no network, no Chromium): the causal `browser_exec` producer (`prove-causal-browser-exec-producer.ts`)
 * arms the host's sealed request from host custody only, and the causal kernel judges it.
 *   - reflected / DOM: the probe's and the clean twin's sealed WireTap document loads, the host-minted sink nonce and
 *     the attested binding custody are forwarded verbatim; a DOM execution confirms;
 *   - a missing twin, an unsealed probe / twin load, or a stored class with no (or an unrecorded) planting write never
 *     arms (named producer misses, never a kernel call);
 *   - a forged (rejected) binding call, a firing twin and a reflection that never executed all reject (0 FP).
 * The ledger is a labelled synthetic fill of what the run fact log seals (never a recorded run).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { BrowserExecutionAttestation } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  browserExecVulnClassOf,
  buildBrowserExecCausalRequest,
  type BrowserExecCausalHostRound,
  type CausalAttestedNavigation,
} from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import { testWireAuthCustody } from './helpers/browser-exec-causal-host.ts'

const ORIGIN = 'https://app.example.test'
const NONCE = 'Kx7_q2Lm9Pz-R4tW8vYb3Nc'
const kernel = createKernel()

const attestation = (calls: number, rejected = 0): BrowserExecutionAttestation => ({
  nonce: NONCE,
  bindingName: '__kovoAttestExecution',
  verified: calls > 0,
  callbackCount: calls,
  rejectedAttempts: rejected,
  shortAlias: { status: 'unattached' },
  priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
  attestedSinks: calls > 0 ? ['eval'] : [],
  sinkTagsOmitted: 0,
  frameOrigin: calls > 0 ? ORIGIN : null,
  attestedAt: calls > 0 ? 5_050 : null,
  callbacks: Array.from({ length: calls }, () => ({
    frameUrl: `${ORIGIN}/search`,
    runtimeOrigin: ORIGIN,
    attestedAt: 5_050,
    channel: 'isolated_binding',
  })),
})

const nav = (
  id: string,
  at: number,
  a: BrowserExecutionAttestation,
  frameLoad: string | null = `load-${id}`,
): CausalAttestedNavigation => ({
  navigationId: id,
  startedAtMs: at,
  endedAtMs: at + 100,
  bindingInstalled: true,
  carriesNonce: false,
  attestation: a,
  frameLoad,
})

/** One sealed served GET of `/search` by alice (the twin's, then the probe's document load). */
const load = (id: string, seq: number) => ({
  exchangeId: `load-${id}`,
  seq,
  sentOrder: 2 * seq - 1,
  doneOrder: 2 * seq,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/search',
  actorPersona: 'alice',
  requestHeaders: { cookie: 'sid=fp-alice', accept: 'text/html' },
  wireAuthCustody: testWireAuthCustody('fp-alice', 'alice'),
  status: 200,
  responseHeaders: { 'content-type': 'text/html' },
  responseBody: '<html><body><main>results</main></body></html>',
})

const round = (over: Partial<BrowserExecCausalHostRound> = {}): BrowserExecCausalHostRound => ({
  vulnClass: 'xss_dom',
  nonce: NONCE,
  probe: nav('probe', 5_000, attestation(1)),
  twin: nav('twin', 4_000, attestation(0)),
  write: null,
  ledger: [load('twin', 1), load('probe', 2)],
  ...over,
})

/** The producer's arming, then (when armed) the kernel's typed verdict reason. */
function judge(r: BrowserExecCausalHostRound): string {
  const arming = buildBrowserExecCausalRequest(r)
  if (arming.kind === 'unarmed') return `unarmed:${arming.reason}`
  const v = kernel.evaluateCausalProof(arming.request)
  return v.ok ? 'confirmed' : 'cause' in v.unsat ? v.unsat.code : v.unsat.reason
}

describe('causal browser_exec producer', () => {
  it('forwards the host-minted sink nonce, attested binding and sealed loads; a DOM execution confirms', () => {
    const arming = buildBrowserExecCausalRequest(round())
    assert.equal(arming.kind, 'armed')
    if (arming.kind !== 'armed') return
    const { request } = arming
    assert.equal(request.family, 'browser_exec')
    assert.equal(request.delivery, 'direct_navigation')
    assert.deepEqual(request.sinkCustody.mint, { nonce: NONCE, mintedByHost: true })
    assert.deepEqual(request.sinkCustody.execution, { kind: 'dom' })
    assert.equal(request.sinkCustody.probe.frameLoad, 'load-probe')
    assert.equal(request.sinkCustody.twin.frameLoad, 'load-twin')
    assert.equal(request.sinkCustody.probe.witnesses[0]?.context, 'isolated_binding')
    assert.equal(judge(round()), 'confirmed')
  })

  it('never arms a missing twin, an unsealed load or a stored class without its recorded write', () => {
    assert.equal(judge(round({ twin: null })), 'unarmed:clean_twin_missing')
    const unsealed = nav('probe', 5_000, attestation(1), null)
    assert.equal(judge(round({ probe: unsealed })), 'unarmed:probe_load_unsealed')
    assert.equal(judge(round({ ledger: [load('probe', 2)] })), 'unarmed:twin_load_unsealed')
    assert.equal(judge(round({ vulnClass: 'xss_stored' })), 'unarmed:stored_write_missing')
    const write = { exchangeId: 'ex-write', writer: 'low' } as const
    assert.equal(
      judge(round({ vulnClass: 'xss_stored', write })),
      'unarmed:stored_write_unrecorded',
    )
  })

  it('rejects a forged binding call, a firing twin and a reflection that never executed (0 FP)', () => {
    assert.equal(
      judge(round({ probe: nav('probe', 5_000, attestation(0, 2)) })),
      'binding_not_invoked',
    )
    assert.equal(
      judge(round({ probe: nav('probe', 5_000, attestation(0)) })),
      'binding_not_invoked',
    )
    assert.equal(judge(round({ twin: nav('twin', 4_000, attestation(1)) })), 'clean_twin_fired')
  })

  it('settles only the registered browser_exec classes', () => {
    for (const c of ['xss_stored', 'xss_reflected', 'xss_dom'])
      assert.equal(browserExecVulnClassOf(c), c)
    for (const c of ['browser_exec', 'xss', 'sqli', ''])
      assert.equal(browserExecVulnClassOf(c), null)
  })
})
