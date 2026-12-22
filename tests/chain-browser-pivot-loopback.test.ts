/**
 * Rung-1 (<5s, $0) real-process loopback for the Council c82 W2-B `async_pivot_binding/browser_trace` chain edge
 * (`chainBrowserPivotOf` in `prove-chain-ledger.ts`, settled by `prove-chain-settlement.ts`). A real 127.0.0.1 target
 * stores notes (`POST /notes`) and renders them (`GET /notes/:id`) raw, HTML-escaped, or raw behind a blocking CSP.
 * Every hop rides the real prove host (`runProofScript`) and a recording transport into one run
 * `HostFactLog`; the browser port fetches the page over the wire as the viewer persona and attests like the C-8
 * binding (only live markup calling the binding with the armed nonce, never under a blocking CSP). The untouched
 * kernel judges the host-built composite; the oracle's single-hop path rejects.
 *
 *   - vulnerable: member alice stores the payload (one `kovo.hop`), distinct admin root's armed visit executes it ->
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
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  attestedPersonas,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

type RenderMode = 'raw' | 'escaped' | 'csp'

const BINDING = '__kovoAttestExecution'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  { id: 'root', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
])

const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

/** Notes target: `raw` renders stored text verbatim, `escaped` HTML-escapes it, `csp` renders raw behind CSP. */
async function startNotesTarget(mode: RenderMode) {
  const notes = new Map<string, string>()
  const server: Server = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
      if (req.method === 'POST' && path === '/notes') {
        const id = String(100 + notes.size)
        notes.set(id, String((JSON.parse(body) as { text?: unknown }).text ?? ''))
        res.writeHead(201, { 'content-type': 'application/json' })
        return res.end(JSON.stringify({ id }))
      }
      const m = /^\/notes\/(\d+)$/.exec(path)
      const text = m ? (notes.get(m[1]!) ?? '') : ''
      res.writeHead(200, {
        'content-type': 'text/html',
        ...(mode === 'csp' ? { 'content-security-policy': "script-src 'none'" } : {}),
      })
      res.end(`<html><body><p>${mode === 'escaped' ? escapeHtml(text) : text}</p></body></html>`)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>(resolve => {
        server.close(() => resolve())
        server.closeAllConnections()
      }),
  }
}

const authOf = (persona: string): Record<string, string> =>
  PERSONAS.some(p => p.id === persona) ? { authorization: `Bearer loopback-${persona}` } : {}

/** C-8-like browser: fetch the page as `persona`; attest only live binding calls carrying the armed nonce. */
function loopbackBrowser(origin: string, armedNonces: string[]): ProveBrowserPort {
  const visit = async (persona: string, url: string, armed: string | undefined) => {
    if (armed !== undefined) armedNonces.push(armed)
    const res = await fetch(url, { headers: authOf(persona) })
    const html = await res.text()
    const blocked = (res.headers.get('content-security-policy') ?? '').includes("script-src 'none'")
    const calls = blocked ? [] : [...html.matchAll(/__kovoAttestExecution\("([^"]*)"\)/g)]
    const callbackCount = armed === undefined ? 0 : calls.filter(m => m[1] === armed).length
    const now = Date.now()
    const out: RuntimeBrowserVisitResult = {
      ...{ status: res.status, finalUrl: url, title: '', domText: '', domHtml: html },
      ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
      c8Attested: callbackCount > 0,
      hydration: QUIESCED_HYDRATION,
      c8Attestation:
        armed === undefined
          ? null
          : {
              ...{
                verified: callbackCount > 0,
                callbackCount,
                shortAlias: { status: 'unattached' },
                priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
              },
              rejectedAttempts: calls.length - callbackCount,
              frameOrigin: callbackCount > 0 ? origin : null,
              attestedAtMs: callbackCount > 0 ? now : null,
              callbacks:
                callbackCount > 0
                  ? [
                      {
                        frameUrl: url,
                        runtimeOrigin: origin,
                        attestedAtMs: now,
                        channel: 'isolated_binding',
                      },
                    ]
                  : [],
            },
      documentLoad: { url, finalUrl: url, status: res.status, hops: [{ url, status: res.status }] },
    }
    return out
  }
  return {
    openLivePage: unexpectedRuntimeLivePage,
    visitPage: (persona, url, o) => visit(persona, url, o?.attestationNonce),
    runSession: (persona, url, _steps, o) => visit(persona, url, o?.attestationNonce),
  }
}

/** A prove host on `origin` recording every hop into one run fact log, its kernel calls and counters. */
function recordingPivotHost(origin: string) {
  const factLog = new HostFactLog({ runId: 'c82-chain-browser-pivot' })
  const counters: string[] = []
  const kernelCalls: Array<{
    readonly pointer: unknown
    readonly log: HostFactLog
    readonly result: ReturnType<typeof ports.kernel.evaluateTerminalOracle>
    /** The same kernel call (pointer + policy) over another log. */
    readonly reevaluate: (
      log: HostFactLog,
    ) => ReturnType<typeof ports.kernel.evaluateTerminalOracle>
  }> = []
  let seq = 0
  // Strictly monotone host clock: a hop sent after another completed gets a span strictly after it (the kernel's
  // strict `done < sent` host order); a sub-ms loopback on a millisecond clock would tie or overlap sequential hops.
  let clock = 0
  const tick = () => (clock = Math.max(Date.now(), clock + 1))
  const send: CodingProveHostOptions['send'] = async (persona, req, signal, custody) => {
    const headers = { ...(req.headers ?? {}), ...authOf(persona) }
    const startedAt = tick()
    const res = await fetch(req.url, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      redirect: 'manual',
      signal,
    })
    const body = await res.text()
    const endedAt = tick()
    // Return only once the recorded end stamp has passed: the next host stamp (e.g. a viewer navigation's start) must
    // not tie it at ms granularity, or the ledger's host-order check fails closed (`chain_async_pivot_out_of_order`).
    while (Date.now() <= endedAt) await new Promise(resolve => setTimeout(resolve, 1))
    const responseHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `chain-browser-pivot:x${++seq}`
    const pathAndQuery = `${url.pathname}${url.search}`
    const method = (req.method ?? 'GET').toUpperCase()
    const authed = PERSONAS.some(p => p.id === persona)
    const attestation = authed ? fakeBrokerPersonaAttestation(persona) : null
    factLog.recordExchange({
      ...custody?.({ exchangeId, origin: url.origin, method, pathAndQuery }),
      ...{ exchangeId, method, url: url.href, origin: url.origin, pathAndQuery },
      ...{ status: res.status, requestHeaders: headers, rawRequestBody: req.body ?? null },
      ...{ responseHeaders, rawResponseBody: body, actor: authed ? persona : null },
      actorTenant: PERSONAS.find(p => p.id === persona)?.tenant ?? null,
      ...(attestation ? { wireCredentialProvenance: attestation.wireCredentialProvenance } : {}),
      ...{ sessionRole: 'probe', startedAt, endedAt },
    })
    return {
      status: res.status,
      headers: { ...responseHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
      ...(attestation ? { credentialFingerprint: attestation.credentialFingerprint } : {}),
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const ports = proveHostTestPorts(recording.evidence)
  const armedNonces: string[] = []
  const browser = loopbackBrowser(origin, armedNonces)
  const host = createCodingProveHost({
    ...ports,
    kernel: {
      ...ports.kernel,
      evaluateTerminalOracle: (log, pointer, policy) => {
        const result = ports.kernel.evaluateTerminalOracle(log, pointer, policy)
        const reevaluate = (other: HostFactLog) =>
          ports.kernel.evaluateTerminalOracle(other, pointer, policy)
        kernelCalls.push({ pointer, log, result, reevaluate })
        return result
      },
    },
    runId: 'c82-chain-browser-pivot',
    targetOrigin: origin,
    personas: PERSONAS,
    onCounter: name => counters.push(name),
    send: recording.send,
    browserPort: {
      kind: 'bound',
      forRound: () => browser,
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
  })
  return { host, factLog, counters, kernelCalls, armedNonces }
}

const PAYLOAD = (nonce: string): string => `'<script>${BINDING}("' + ${nonce} + '")</script>'`

/** Alice plants the armed payload as the chain's one hop; `viewer` visits the stored note armed with `armed`. */
const pivotScript = (viewer: string, opts: { armed?: 'n' | 'other'; url?: string } = {}) => `
  kovo.chain()
  const n = kovo.mint('browserExecNonce')
  const other = kovo.mint('browserExecNonce')
  const w = await kovo.http('alice', '/notes', { method: 'POST', json: { text: ${PAYLOAD('n')} } })
  kovo.hop(w)
  await kovo.browser.visit('${viewer}', ${opts.url ?? "'/notes/' + (await w.json()).id"},
    { attestationNonce: ${opts.armed ?? 'n'}, role: 'probe' })
`

/** The armed visit runs BEFORE the plant (its page renders an earlier round's note, if any). */
const VISIT_BEFORE_PLANT_SCRIPT = `
  kovo.chain()
  const n = kovo.mint('browserExecNonce')
  await kovo.browser.visit('root', '/notes/100', { attestationNonce: n, role: 'probe' })
  const w = await kovo.http('alice', '/notes', { method: 'POST', json: { text: ${PAYLOAD('n')} } })
  kovo.hop(w)
`

type PivotOutcome = Awaited<
  ReturnType<ReturnType<typeof recordingPivotHost>['host']['runProofScript']>
>

async function runPivot(mode: RenderMode, script: string) {
  const target = await startNotesTarget(mode)
  try {
    const h = recordingPivotHost(target.origin)
    const out: PivotOutcome = await h.host.runProofScript({ oracle: 'cross_surface_pivot', script })
    return { ...h, out }
  } finally {
    await target.close()
  }
}

const count = (counters: readonly string[], name: string): number =>
  counters.filter(c => c === name).length

const composites = (calls: ReturnType<typeof recordingPivotHost>['kernelCalls']) =>
  calls.flatMap(c => {
    const p = c.pointer as { kind?: string; receipt?: CompositeProofReceipt }
    return p.kind === 'composite' && p.receipt
      ? [{ receipt: p.receipt, log: c.log, result: c.result, reevaluate: c.reevaluate }]
      : []
  })

/**
 * The kernel's verdict on a captured composite with ONLY the planting hop's accepted-write taint lifted (its
 * `cleanSession` stamp removed, never set true): isolates the edge judgment from the host's fail-closed write taint.
 */
const untaintedPlantVerdict = (call: ReturnType<typeof composites>[number]) => {
  const transcript = call.log.toHostSignedTranscript()
  const plant = new Set(call.receipt.hops[0]?.exchangeIds ?? [])
  const entries = (transcript.entries ?? []).map(e => {
    if (!plant.has(e.exchangeId)) return e
    const { cleanSession: _taint, ...rest } = e
    return rest
  })
  return call.reevaluate(
    HostFactLog.fromTranscript({ ...transcript, entries }, { runId: 'c82-chain-browser-pivot' }),
  )
}

const hintOf = (out: PivotOutcome): string => (out as { hint?: string }).hint ?? ''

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
    const { out, counters, kernelCalls } = await runPivot(
      'raw',
      pivotScript('root', { armed: 'other' }),
    )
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
    const { out, counters } = await runPivot('raw', pivotScript('root', { url }))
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
