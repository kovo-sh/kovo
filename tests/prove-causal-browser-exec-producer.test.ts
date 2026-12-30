/**
 * Rung-1 (<5s, no network, no Chromium): the causal `browser_exec` producer (`prove-causal-browser-exec-producer.ts`)
 * arms the host's sealed request from host custody only, and the causal kernel judges it.
 *   - the probe's and the clean twin's sealed WireTap document loads, the host-minted sink nonce and the attested
 *     binding custody are forwarded verbatim; a DOM / reflected execution confirms;
 *   - every verified callback reaches the kernel on the channel that admits the sink nonce: the run alias is
 *     `isolated_short_binding` for a compact nonce and `isolated_binding` for a full-entropy (production) one;
 *   - a missing twin, an unsealed probe / twin load, or a stored class with no (or an unrecorded) planting write never
 *     arms (named producer misses, never a kernel call);
 *   - a forged (rejected) binding call, a firing twin (custody alone: a concurrently breached twin stays "fired") and a
 *     reflection that never executed all reject (0 FP).
 * The ledger is a labelled synthetic fill of what the run fact log seals (never a recorded run).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { KOVO_SHORT_EXECUTION_ATTESTATION_BINDING } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import type { BrowserExecutionAttestation } from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { RuntimeBrowserPriorNonceCalls } from '../src/server/core/ports/kovo-scan-runtime.ts'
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
const LONG_NONCE = 'Zq3xK9vB2mN7pL4wR8tY1uE5aC6dF0gH'
const COMPACT_NONCE = 'Zq3xK9vB2mN7pL4w'
const NONE: RuntimeBrowserPriorNonceCalls = { settled: 0, unsettled: 0, latestSettledAtMs: null }
type Channel = 'isolated_binding' | 'isolated_short_binding'
const kernel = createKernel()

const attestation = (
  channels: readonly Channel[],
  o: { rejected?: number; nonce?: string; prior?: RuntimeBrowserPriorNonceCalls } = {},
): BrowserExecutionAttestation => ({
  nonce: o.nonce ?? NONCE,
  bindingName: '__kovoAttestExecution',
  verified: channels.length > 0,
  callbackCount: channels.length,
  rejectedAttempts: o.rejected ?? 0,
  armedNonceRefused: 0,
  shortAlias: { status: 'intact' },
  binding: { kind: 'attached' },
  priorNonceCalls: o.prior ?? NONE,
  attestedSinks: [],
  sinkTagsOmitted: 0,
  frameOrigin: channels.length > 0 ? ORIGIN : null,
  attestedAt: channels.length > 0 ? 5_050 : null,
  callbacks: channels.map(channel => ({
    frameUrl: `${ORIGIN}/search`,
    runtimeOrigin: ORIGIN,
    attestedAt: 5_050,
    channel,
  })),
})
const FIRES: readonly Channel[] = ['isolated_binding']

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
  carriesNonce: id === 'probe' && a.nonce !== NONCE,
  committedUrls: [`${ORIGIN}/search`],
  attestation: a,
  frameLoad,
})

/** One sealed served GET of `path` by alice (the twin's, then the probe's document load). */
const load = (id: string, seq: number, path = '/search') => ({
  exchangeId: `load-${id}`,
  seq,
  sentOrder: 2 * seq - 1,
  doneOrder: 2 * seq,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: path,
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
  probe: nav('probe', 5_000, attestation(FIRES)),
  twin: nav('twin', 4_000, attestation([])),
  write: null,
  ledger: [load('twin', 1), load('probe', 2)],
  ...over,
})

/** A reflected round: the probe's sealed load carries `nonce` in its query, the twin's does not. */
const reflected = (
  channels: readonly Channel[],
  nonce: string,
  twin = attestation([], { nonce }),
) =>
  round({
    vulnClass: 'xss_reflected',
    nonce,
    probe: nav('probe', 5_000, attestation(channels, { nonce })),
    twin: nav('twin', 4_000, twin),
    ledger: [load('twin', 1, '/search?q=plain'), load('probe', 2, `/search?q=${nonce}`)],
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
    const unsealed = nav('probe', 5_000, attestation(FIRES), null)
    assert.equal(judge(round({ probe: unsealed })), 'unarmed:probe_load_unsealed')
    assert.equal(judge(round({ ledger: [load('probe', 2)] })), 'unarmed:twin_load_unsealed')
    assert.equal(judge(round({ vulnClass: 'xss_stored' })), 'unarmed:stored_write_missing')
    const write = { exchangeId: 'ex-write', writer: 'low' } as const
    const stored = round({ vulnClass: 'xss_stored', write })
    assert.equal(judge(stored), 'unarmed:stored_write_unrecorded')
  })

  it('rejects a forged binding call, a firing twin and a reflection that never executed (0 FP)', () => {
    const forged = nav('probe', 5_000, attestation([], { rejected: 2 }))
    assert.equal(judge(round({ probe: forged })), 'binding_not_invoked')
    assert.equal(
      judge(round({ probe: nav('probe', 5_000, attestation([])) })),
      'binding_not_invoked',
    )
    assert.equal(judge(round({ twin: nav('twin', 4_000, attestation(FIRES)) })), 'clean_twin_fired')
    // Custody alone (no settlement quiesce pre-check) keeps a concurrently breached twin invoked.
    const breached = attestation(FIRES, { nonce: LONG_NONCE, prior: { ...NONE, unsettled: 1 } })
    const r = reflected(FIRES, LONG_NONCE, breached)
    const arming = buildBrowserExecCausalRequest(r)
    assert.equal(arming.kind === 'armed' && arming.request.sinkCustody.twin.bindingInvoked, true)
    assert.equal(judge(r), 'clean_twin_fired')
  })

  it('relays every committed URL: a viewer page opened on the encoded nonce never proves the stored write', () => {
    const write = {
      ...load('write', 2, '/comments'),
      method: 'POST',
      actorPersona: 'bob',
      requestHeaders: { cookie: 'sid=fp-bob', 'content-type': 'application/json' },
      wireAuthCustody: testWireAuthCustody('fp-bob', 'bob'),
      requestBody: JSON.stringify({ body: NONCE }),
      status: 201,
      responseBody: '{"id":"c-1"}',
    }
    const viewedAt = (...committedUrls: readonly [string, ...string[]]) =>
      judge(
        round({
          vulnClass: 'xss_stored',
          probe: { ...nav('probe', 5_000, attestation(FIRES)), carriesNonce: false, committedUrls },
          write: { exchangeId: 'load-write', writer: 'low' },
          ledger: [load('twin', 1), write, load('probe', 3)],
        }),
      )
    const encoded = NONCE.replace('K', '%4b')
    assert.equal(viewedAt(`${ORIGIN}/search`), 'confirmed')
    assert.equal(
      viewedAt(`${ORIGIN}/search#${encoded}`, `${ORIGIN}/search`),
      'stored_render_carries_payload',
    )
  })

  it('settles only the registered browser_exec classes', () => {
    for (const c of ['xss_stored', 'xss_reflected', 'xss_dom'])
      assert.equal(browserExecVulnClassOf(c), c)
    for (const c of ['browser_exec', 'xss', 'sqli', ''])
      assert.equal(browserExecVulnClassOf(c), null)
  })
})

describe('channel-faithful witnesses: isolated_short_binding is live', () => {
  it('each verified callback reaches the kernel on the channel that admits the sink nonce', () => {
    const channels: readonly Channel[] = ['isolated_binding', 'isolated_short_binding']
    const contexts = (nonce: string) => {
      const arming = buildBrowserExecCausalRequest(reflected(channels, nonce))
      assert.equal(arming.kind, 'armed')
      return arming.kind === 'armed'
        ? arming.request.sinkCustody.probe.witnesses.map(w => w.context)
        : []
    }
    assert.deepEqual(contexts(COMPACT_NONCE), ['isolated_binding', 'isolated_short_binding'])
    assert.deepEqual(contexts(LONG_NONCE), ['isolated_binding', 'isolated_binding'])
  })

  it('a full-entropy nonce executed only through the run alias confirms', () => {
    assert.equal(judge(reflected(['isolated_short_binding'], LONG_NONCE)), 'confirmed')
  })

  it('a compact host-minted nonce confirms through the run alias channel only', () => {
    assert.equal(judge(reflected(['isolated_short_binding'], COMPACT_NONCE)), 'confirmed')
    assert.equal(judge(reflected(FIRES, COMPACT_NONCE)), 'witness_not_isolated_binding')
  })

  it('a default nonce keeps the long-binding channel (the kernel floor is unchanged)', () => {
    assert.equal(judge(reflected(FIRES, LONG_NONCE)), 'confirmed')
    assert.equal(KOVO_SHORT_EXECUTION_ATTESTATION_BINDING.length, 2)
  })
})
