/**
 * Rung-1 (<5s, $0) real-process loopback for the Council c82 W2-B `async_pivot_binding/browser_trace` chain edge
 * (`chainBrowserPivotOf` in `prove-chain-ledger.ts`, settled by `prove-chain-settlement.ts`). A real 127.0.0.1 target
 * stores notes (`POST /notes`) and renders them (`GET /notes/:id`) raw, HTML-escaped, or raw behind a blocking CSP.
 * Every hop rides the real prove host (`runProofScript`) and a recording transport into one run
 * `HostFactLog`; the browser port fetches the page over the wire as the viewer persona and attests like the C-8
 * binding (only live markup calling the binding with the armed nonce, never under a blocking CSP). The untouched
 * kernel judges the host-built composite; the oracle's single-hop path rejects.
 *
 *   - vulnerable: root's armed pre-plant clean twin of the note page stays silent, member alice stores the payload
 *     (one `kovo.hop`), distinct admin root's armed visit executes it ->
 *     the host builds the `xss_stored` composite (browser terminal hop, nonce-digest edge, digest-stamped plant). The
 *     plant is an accepted write, so the host's scoped log taints it `cleanSession: false` and the live kernel rejects
 *     at `replay_mode` (fail closed: no host fact attests a clean planting session); the round verdict stays the
 *     single-hop one. The kernel's edge judgment is pinned by re-evaluating the captured receipt with only that write
 *     taint lifted: it confirms with one verified `async_pivot_binding` edge;
 *   - clean twins (0 FP): (a) a self-browser visit (alice views her own note) is refused before the kernel; (b) an
 *     armed visit under a different host-minted nonce leaves the planted nonce unbound; (c) escaped markup and a
 *     CSP-blocked page project `sinks: []` and the kernel rejects the edge (same taint-lifted re-evaluation; the live
 *     verdict stays the `replay_mode` rejection); plus a visit that carried the nonce in its
 *     own URL and a visit that began before the plant completed.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  CONTROL_VISIT,
  PAYLOAD,
  PROBE_VISIT,
  composites,
  count,
  hintOf,
  runPivot,
  untaintedPlantVerdict,
} from './helpers/chain-browser-pivot-harness.ts'

const NOTE_URL = "'/notes/' + (await w.json()).id"
const PLANT = `
  const w = await kovo.user('alice').fetch('/notes', { method: 'POST', json: { text: ${PAYLOAD('n')} } })
  kovo.hop(w)`

/**
 * `viewer` first opens the (still empty) note page as the pre-plant clean twin (`kovo.control`, auto-armed with `n`);
 * alice then plants the armed payload as the chain's one hop and `viewer` opens the stored note as the probe.
 */
const pivotScript = (viewer: string, url = NOTE_URL) => `
  kovo.chain()
  const n = kovo.mint('browserExecNonce')
  ${CONTROL_VISIT(viewer, "'/notes/100'")}
  ${PLANT}
  ${PROBE_VISIT(viewer, url)}
`

/** The same, but the viewer's probe page first navigated before `n` was minted: it is armed with `other` alone. */
const OTHER_NONCE_SCRIPT = `
  kovo.chain()
  const other = kovo.mint('browserExecNonce')
  const page = await kovo.user('root').newPage()
  await page.goto('/notes/100')
  const n = kovo.mint('browserExecNonce')
  ${CONTROL_VISIT('root', "'/notes/100'")}
  ${PLANT}
  await kovo.probe(async () => { await page.goto(${NOTE_URL}) })
`

/** The armed visit runs BEFORE the plant (its page renders an earlier round's note, if any). */
const VISIT_BEFORE_PLANT_SCRIPT = `
  kovo.chain()
  const n = kovo.mint('browserExecNonce')
  const page = await kovo.user('root').newPage()
  await page.goto('/notes/100')
  ${PLANT}
`

describe('c82 W2-B async_pivot_binding/browser_trace chain edge over a real loopback target', () => {
  it('vulnerable: low store -> distinct admin browser_exec: the edge verifies; the write taint fails closed', async () => {
    const { out, counters, kernelCalls, armedNonces } = await runPivot('raw', pivotScript('root'))
    // The composite never settles the named oracle; the tainted plant write rejects it at replay_mode (fail closed).
    assert.equal(out.confirmed, false)
    assert.ok(hintOf(out).includes('chain receipt rejected at replay_mode'), hintOf(out))
    const digests = armedNonces.map(n => `sha256:${createHash('sha256').update(n).digest('hex')}`)
    assert.equal(count(counters, 'coding_prove.chain_receipt_settled.confirmed'), 0)
    // The rejected round 1 ends the proof: one composite kernel call.
    assert.equal(count(counters, 'coding_prove.chain_receipt_settled.rejected.replay_mode'), 1)
    const calls = composites(kernelCalls)
    assert.equal(calls.length, 1)
    for (const call of calls) {
      const { receipt, log } = call
      assert.equal(receipt.terminalVulnClass, 'xss_stored')
      const plantEntry = log
        .toHostSignedTranscript()
        .entries?.find(e => e.exchangeId === receipt.hops[0]?.exchangeIds[0])
      assert.equal(plantEntry?.cleanSession, false, 'the accepted plant write is host-tainted')
      const verdict = untaintedPlantVerdict(call)
      assert.equal(verdict.confirmed, true, verdict.reason)
      assert.deepEqual(
        (verdict.composite?.verifiedEdges ?? []).filter(e => e.verified).map(e => e.kind),
        ['async_pivot_binding'],
      )
      const [store, browser] = receipt.hops
      assert.equal(browser?.surface, 'browser')
      assert.equal(receipt.terminalImpact.terminalHopId, browser?.hopId)
      const edge = receipt.causalEdges[0]
      assert.ok(edge?.kind === 'async_pivot_binding' && edge.channel === 'browser_trace')
      assert.ok(digests.includes(edge.correlationId), 'correlation = digest of the armed nonce')
      for (const n of armedNonces) assert.equal(JSON.stringify(receipt).includes(n), false)
      // The planting hop carries the digest host-side; the browser trace carries it from projection.
      const entry = log
        .toHostSignedTranscript()
        .entries?.find(e => e.exchangeId === store?.exchangeIds[0])
      assert.ok(entry?.correlationIds?.includes(edge.correlationId))
      const trace = log.getBrowserTrace(browser?.browserTraceIds[0] ?? '')
      assert.equal(trace?.actorPersona, 'root')
      assert.deepEqual(trace?.sinks, ['browser_exec'])
      assert.ok(trace?.correlationIds?.includes(edge.correlationId))
    }
  })

  it('(a) clean twin: a self-browser visit of the planter is refused before the kernel', async () => {
    const { out, counters, kernelCalls } = await runPivot('raw', pivotScript('alice'))
    assert.equal(out.confirmed, false)
    assert.ok(
      count(counters, 'coding_prove.chain_receipt_refused.chain_async_pivot_self_viewer') >= 1,
    )
    assert.equal(composites(kernelCalls).length, 0)
  })

  it('(b) clean twin: a visit armed with a different host-minted nonce leaves the plant unbound', async () => {
    const { out, counters, kernelCalls } = await runPivot('raw', OTHER_NONCE_SCRIPT)
    assert.equal(out.confirmed, false)
    assert.ok(count(counters, 'coding_prove.chain_receipt_refused.chain_async_pivot_unbound') >= 1)
    assert.equal(composites(kernelCalls).length, 0)
  })

  for (const mode of ['escaped', 'csp'] as const) {
    it(`(c) clean twin: ${mode} markup projects sinks [] and the kernel rejects the edge`, async () => {
      const { out, counters, kernelCalls } = await runPivot(mode, pivotScript('root'))
      assert.equal(out.confirmed, false)
      assert.equal(count(counters, 'coding_prove.chain_receipt_settled.confirmed'), 0)
      const calls = composites(kernelCalls)
      assert.ok(calls.length >= 1)
      for (const call of calls) {
        const ids = call.receipt.hops.flatMap(h => h.browserTraceIds)
        assert.ok(ids.length > 0)
        for (const id of ids) assert.deepEqual(call.log.getBrowserTrace(id)?.sinks, [])
        // Even with the plant's write taint lifted, the kernel rejects the unexecuted edge.
        const verdict = untaintedPlantVerdict(call)
        assert.equal(verdict.confirmed, false)
        assert.equal(verdict.composite?.failedStage, 'edge_binding', verdict.reason)
      }
    })
  }

  it('clean twin: a visit whose own URL delivered the nonce is refused (reflected, not stored)', async () => {
    const url = "'/notes/' + (await w.json()).id + '?q=' + encodeURIComponent(" + PAYLOAD('n') + ')'
    const { out, counters } = await runPivot('raw', pivotScript('root', url))
    assert.equal(out.confirmed, false)
    assert.ok(
      count(counters, 'coding_prove.chain_receipt_refused.chain_async_pivot_self_delivered') >= 1,
    )
  })

  it('clean twin: a visit that began before the plant completed is refused in host order', async () => {
    const { out, counters } = await runPivot('raw', VISIT_BEFORE_PLANT_SCRIPT)
    assert.equal(out.confirmed, false)
    assert.ok(
      count(counters, 'coding_prove.chain_receipt_refused.chain_async_pivot_out_of_order') >= 1,
    )
  })
})
