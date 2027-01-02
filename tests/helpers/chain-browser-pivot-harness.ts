/**
 * Rung-1 real-process loopback harness of the composite chain browser pivot (`chainBrowserPivotOf` in
 * `prove-chain-browser-pivot.ts`, settled by `prove-chain-settlement.ts`): a real 127.0.0.1 notes target storing notes
 * (`POST /notes`) and rendering them (`GET /notes/:id`) raw, HTML-escaped, or raw behind a blocking CSP; a C-8-like
 * browser port whose `user.newPage()` pages load over the run's recorded send as the viewer persona; and a prove host recording every hop into one
 * run `HostFactLog`, its composite kernel calls and counters. Shared by the pivot loopback and FP-seal suites.
 */
import type { CompositeProofReceipt } from '../../src/server/composite-receipt.ts'
import type {
  RuntimeBrowserBindingAttachment,
  RuntimeBrowserVisitResult,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import type { ProveBrowserPort } from '../../src/server/verify/coding-prove/prove-browser.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import {
  attestedPersonas,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
} from './prove-host-test-ports.ts'
import { QUIESCED_HYDRATION } from './browser-visit-outcome.ts'
import { withRenderedLivePages } from './rendered-live-page.ts'

export type RenderMode = 'raw' | 'escaped' | 'csp'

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

const ATTACHED: RuntimeBrowserBindingAttachment = { kind: 'attached' }

/** C-8-like browser: fetch the page as `persona`; attest only live binding calls carrying the armed nonce. */
function loopbackBrowser(
  origin: string,
  send: CodingProveHostOptions['send'],
  armedNonces: string[],
  firstBinding: RuntimeBrowserBindingAttachment,
): ProveBrowserPort {
  const bindingOf = (visits: number) => (visits === 1 ? firstBinding : ATTACHED)
  const visit = async (persona: string, url: string, armed: string | undefined) => {
    if (armed !== undefined) armedNonces.push(armed)
    const binding = bindingOf(armedNonces.length)
    const res = await send(
      persona,
      {
        ...{ hopCustody: 'isolated_prove', url, method: 'GET', headers: { accept: 'text/html' } },
        round: { kind: 'no_round', reason: 'test' },
      },
      new AbortController().signal,
    )
    const html = typeof res.body === 'string' ? res.body : ''
    const exchangeId = res.headers['x-kovo-exchange-id']!
    const csp = String(res.headers['content-security-policy'] ?? '')
    const blocked = csp.includes("script-src 'none'")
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
                binding,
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
      documentLoad: {
        url,
        finalUrl: url,
        status: res.status,
        hops: [{ url, status: res.status, exchangeId }],
      },
    }
    return out
  }
  return withRenderedLivePages(
    {
      visitPage: (persona, url, o) => visit(persona, url, o?.attestationNonce),
      runSession: (persona, url, _steps, o) => visit(persona, url, o?.attestationNonce),
    },
    bindingOf,
  )
}

/** A prove host on `origin` recording every hop into one run fact log, its kernel calls and counters. */
export function recordingPivotHost(
  origin: string,
  firstBinding: RuntimeBrowserBindingAttachment = ATTACHED,
) {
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
    /** The same kernel policy over another log and pointer (a mutated receipt). */
    readonly evaluate: (
      log: HostFactLog,
      pointer: unknown,
    ) => ReturnType<typeof ports.kernel.evaluateTerminalOracle>
  }> = []
  let seq = 0
  // Strictly monotone host clock: a hop sent after another completed gets a span strictly after it (the kernel's
  // strict `done < sent` host order); a sub-ms loopback on a millisecond clock would tie or overlap sequential hops.
  let clock = 0
  const tick = () => (clock = Math.max(Date.now(), clock + 1))
  const send: CodingProveHostOptions['send'] = async (persona, req, signal, custody) => {
    const headers = { ...(req.headers ?? {}), ...authOf(persona) }
    // Start strictly after any host stamp already taken (a clean-twin visit's end must precede the plant's send).
    const floor = Date.now()
    while (Date.now() <= floor) await new Promise(resolve => setTimeout(resolve, 1))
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
  const browser = loopbackBrowser(origin, recording.send, armedNonces, firstBinding)
  const host = createCodingProveHost({
    ...ports,
    kernel: {
      ...ports.kernel,
      evaluateTerminalOracle: (log, pointer, policy) => {
        const result = ports.kernel.evaluateTerminalOracle(log, pointer, policy)
        const reevaluate = (other: HostFactLog) =>
          ports.kernel.evaluateTerminalOracle(other, pointer, policy)
        const evaluate = (other: HostFactLog, next: unknown) =>
          ports.kernel.evaluateTerminalOracle(
            other,
            next as Parameters<typeof ports.kernel.evaluateTerminalOracle>[1],
            policy,
          )
        kernelCalls.push({ pointer, log, result, reevaluate, evaluate })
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

export const PAYLOAD = (nonce: string): string =>
  `'<script>${BINDING}("' + ${nonce} + '")</script>'`

export type PivotOutcome = Awaited<
  ReturnType<ReturnType<typeof recordingPivotHost>['host']['runProofScript']>
>

const pageLoad = (persona: string, url: string): string =>
  `async () => { const page = await kovo.user('${persona}').newPage(); await page.goto(${url}) }`
/** `persona` opens a fresh page (auto-armed with every nonce minted so far) at `url` (a script expression): the clean twin. */
export const CONTROL_VISIT = (persona: string, url: string): string =>
  `await kovo.control(${pageLoad(persona, url)})`
/** The same as the judged viewer visit. */
export const PROBE_VISIT = (persona: string, url: string): string =>
  `await kovo.probe(${pageLoad(persona, url)})`

/** `firstBinding`: the install receipt of the first armed visit (the script's pre-plant clean twin). */
export async function runPivot(
  mode: RenderMode,
  script: string,
  firstBinding?: RuntimeBrowserBindingAttachment,
) {
  const target = await startNotesTarget(mode)
  try {
    const h = recordingPivotHost(target.origin, firstBinding)
    const out: PivotOutcome = await h.host.runProofScript({ oracle: 'cross_surface_pivot', script })
    return { ...h, out }
  } finally {
    await target.close()
  }
}

export const count = (counters: readonly string[], name: string): number =>
  counters.filter(c => c === name).length

export const composites = (calls: ReturnType<typeof recordingPivotHost>['kernelCalls']) =>
  calls.flatMap(c => {
    const p = c.pointer as { kind?: string; receipt?: CompositeProofReceipt }
    return p.kind === 'composite' && p.receipt
      ? [
          {
            pointer: c.pointer,
            receipt: p.receipt,
            log: c.log,
            result: c.result,
            reevaluate: c.reevaluate,
            evaluate: c.evaluate,
          },
        ]
      : []
  })

/**
 * The kernel's verdict on a captured composite with ONLY the planting hop's accepted-write taint lifted (its
 * `cleanSession` stamp removed, never set true): isolates the edge judgment from the host's fail-closed write taint.
 */
export const untaintedPlantVerdict = (call: ReturnType<typeof composites>[number]) => {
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

export const hintOf = (out: PivotOutcome): string => (out as { hint?: string }).hint ?? ''
