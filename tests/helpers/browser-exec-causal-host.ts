/**
 * The one canonical `BrowserExecHost` test factory (P2-2B-3) for settlement unit tests that judge hand-built rounds
 * without a run fact log. `causal.ledgerOf` SYNTHESIZES the sealed ledger the prove host's fact log would hold
 * (labelled: test fill, never a recorded run): every round exchange, then each judged navigation's sealed WireTap
 * document load (the fixture's last `documentLoad` hop `exchangeId`; a hop without one stays unsealed), each actor's
 * broker wire-auth custody bound to its credential identity (`credentialOf`; `null` = a credential-free anonymous hop),
 * in host order (a navigation sits after the `priorExchangeCount` exchanges that completed before it started).
 * `evaluate` is a fresh `createKernel().evaluateCausalProof` (no KIS store). `settleBrowserExecRound` and its render-sweep
 * sibling settle what the production host seals, exactly as the `browser_exec` builder does with no stored-sink re-arm.
 */
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../../src/server/core/ports/kernel-host-ports.ts'
import { bindRecordedExchangeId } from '../../src/server/boundary/browser/browser-session-hydration.ts'
import type { BrokerExchangeResult } from '../../src/server/boundary/transport/broker.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type BrowserExecCausalRequest,
  type CausalProofFacadeResult,
} from '../../src/server/kernel/index.ts'
import type { ProofScriptInput } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import {
  sealBrowserExecRound,
  sealBrowserExecRoundWithRenderSweep,
  type BrowserExecHost,
  type BrowserExecRenderSweep,
  type StoredWriterPrivilegeOf,
} from '../../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import {
  sealedDocumentLoadOf,
  settleSealedBrowserExec,
} from '../../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import { ANONYMOUS_PERSONA } from '../../src/server/verify/coding-prove/persona-aliases.ts'
import type { CodingProveHostOptions } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import type {
  BrowserAttestationRecord,
  RoundExecutionResult,
  RoundState,
} from '../../src/server/verify/coding-prove/prove-round-state.ts'
import { createHostFactLog } from '../../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import {
  brokerCustodyOf,
  testWireAuthCustody,
} from '../../scripts/lib/legacy-browser-exec-causal.ts'

export { testWireAuthCustody }

type Row = Omit<RawFactExchangeInput, 'seq'>

function loadRow(rec: BrowserAttestationRecord, id: string, credential: string | null): Row | null {
  const hop = rec.documentLoad?.hops.at(-1)
  if (hop === undefined || !URL.canParse(hop.url)) return null
  const url = new URL(hop.url)
  return {
    exchangeId: id,
    origin: url.origin,
    method: 'GET',
    pathAndQuery: `${url.pathname}${url.search}`,
    actorPersona: rec.persona,
    requestHeaders: {
      ...(credential === null ? {} : { cookie: `sid=${credential}` }),
      accept: 'text/html',
    },
    wireAuthCustody: testWireAuthCustody(credential, rec.persona),
    status: hop.status,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: '<!doctype html><html><body><main>page</main></body></html>',
  }
}

export interface BrowserExecTestHost extends BrowserExecHost {
  readonly evaluate: (request: BrowserExecCausalRequest) => CausalProofFacadeResult
}

export function settleBrowserExecRound(
  state: RoundState,
  input: ProofScriptInput,
  host: BrowserExecTestHost,
  writerPrivilegeOf?: StoredWriterPrivilegeOf,
): RoundExecutionResult {
  return settleSealedBrowserExec(
    sealBrowserExecRound(state, input, host, writerPrivilegeOf),
    host.evaluate,
  )
}

export async function settleBrowserExecRoundWithRenderSweep(
  state: RoundState,
  input: ProofScriptInput,
  host: BrowserExecTestHost,
  sweep: BrowserExecRenderSweep,
  writerPrivilegeOf: StoredWriterPrivilegeOf,
): Promise<RoundExecutionResult> {
  const { held } = await sealBrowserExecRoundWithRenderSweep(
    ...([state, input, host, sweep, writerPrivilegeOf] as const),
  )
  held.release()
  return held.value
}

export function browserExecTestHost(
  credentialOf: (persona: string) => string | null,
): BrowserExecTestHost {
  const kernel = createKernel()
  const evaluate = (request: BrowserExecCausalRequest) => kernel.evaluateCausalProof(request)
  return {
    credentialOf,
    evaluate,
    // No KIS store behind this host: an evaluation has no effect to release.
    hold: sealed => ({
      value: settleSealedBrowserExec(sealed, evaluate),
      release: () => undefined,
    }),
    emitCounter: () => undefined,
    causal: {
      ledgerOf: (state, navigations) => {
        const keyed: { readonly key: number; readonly row: Row }[] = state.exchanges.map(
          (x, i) => ({
            key: 2 * i + 1,
            row: {
              exchangeId: x.exchangeId,
              origin: x.origin,
              method: x.method,
              pathAndQuery: x.pathAndQuery,
              actorPersona: x.actorPersona,
              requestHeaders: { ...x.requestHeaders },
              wireAuthCustody: testWireAuthCustody(x.credentialFingerprint, x.actorPersona),
              requestBody: x.requestBody ?? x.rawRequestBody ?? null,
              status: x.status,
              responseHeaders: { ...x.responseHeaders },
              responseBody: x.responseBody,
            },
          }),
        )
        const own = new Set(keyed.map(k => k.row.exchangeId))
        const ordered = [...navigations].sort((a, b) => a.startedAtMs - b.startedAtMs)
        for (const rec of ordered) {
          const id = sealedDocumentLoadOf(rec)
          if (id === null || own.has(id)) continue
          const row = loadRow(rec, id, credentialOf(rec.persona))
          if (row === null) continue
          own.add(id)
          keyed.push({ key: 2 * rec.priorExchangeCount, row })
        }
        // Stable: navigations keep their start order among themselves.
        return keyed
          .map((k, i) => ({ ...k, i }))
          .sort((a, b) => a.key - b.key || a.i - b.i)
          .map(({ row }, i) => ({ ...row, seq: i + 1, sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }))
      },
    },
  }
}

/** A navigation's sealed WireTap document load (test fill): one served hop under its fact-log exchange id. */
export function sealedLoad(url: string, exchangeId: string, status = 200) {
  return { url, finalUrl: url, status, hops: [{ url, status, exchangeId }] } as const
}

type ProveSend = CodingProveHostOptions['send']

/**
 * A real prove host's sealed run fact log (test fill of the broker WireTap): every `user.fetch` hop the wrapped `send`
 * makes and every browser top-level document load `sealDocument` is handed is recorded with its actor's projected
 * wire-auth custody (`credentialOf`) under a strictly increasing host-ms window, and the document's exchange id is bound
 * so `documentLoadOf` seals its hop. Spread `evidence` into `proveHostTestPorts` and pass `send` to the host.
 */
export function sealedProveRun(
  inner: ProveSend,
  credentialOf: (persona: string) => string | null = p => `fp-${p}`,
) {
  const factLog = createHostFactLog()
  let n = 0
  let clock = 0
  const record = (
    persona: string | null,
    hop: {
      readonly method: string
      readonly url: URL
      readonly status: number
      readonly requestHeaders: Readonly<Record<string, string>>
      readonly body: string | null
      readonly responseHeaders: Readonly<Record<string, string>>
      readonly responseBody: string
    },
  ): string => {
    const exchangeId = `wire:${++n}`
    const startedAt = (clock = Math.max(Date.now(), clock + 1))
    const endedAt = (clock = startedAt + 1)
    const credential = persona === null ? null : credentialOf(persona)
    factLog.recordExchange({
      exchangeId,
      method: hop.method.toUpperCase(),
      url: hop.url.href,
      origin: hop.url.origin,
      pathAndQuery: `${hop.url.pathname}${hop.url.search}`,
      status: hop.status,
      requestHeaders: { ...hop.requestHeaders },
      rawRequestBody: hop.body,
      responseHeaders: { ...hop.responseHeaders },
      rawResponseBody: hop.responseBody,
      // As live egress records it: a hop that rode no persona names no actor.
      actor: persona === ANONYMOUS_PERSONA ? null : persona,
      wireAuthCustody: brokerCustodyOf(credential, persona),
      startedAt,
      endedAt,
    })
    return exchangeId
  }
  const send: ProveSend = async (persona, req, signal, custody) => {
    const res = await inner(persona, req, signal, custody)
    const body = typeof res.body === 'string' ? res.body : ''
    const id = record(persona, {
      method: req.method,
      url: new URL(req.url),
      status: res.status,
      requestHeaders: req.headers ?? {},
      body: typeof req.body === 'string' ? req.body : null,
      responseHeaders: res.headers,
      responseBody: body,
    })
    return { ...res, headers: { ...res.headers, 'x-kovo-exchange-id': id } }
  }
  const recording = bindRecordedEvidence(factLog, send)
  /** Seal one browser top-level document GET of `url` by `persona` (its served HTML); returns its exchange id. */
  const sealLoad = (persona: string | null, url: string, status: number, html: string): string =>
    record(persona, {
      method: 'GET',
      url: new URL(url),
      status,
      requestHeaders: { accept: 'text/html' },
      body: null,
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
      responseBody: html,
    })
  return {
    factLog,
    evidence: recording.evidence,
    send: recording.send,
    sealLoad,
    /** Seal one browser hop of any method with the request body the target received; returns its exchange id. */
    sealHop: record,
    /** Seal one browser top-level document GET the persona's visit made (its served HTML body). */
    sealDocument: (exchange: BrokerExchangeResult, persona: string | null, html: string): void => {
      const url = `${exchange.origin}${exchange.pathAndQuery}`
      bindRecordedExchangeId(exchange, sealLoad(persona, url, exchange.status, html))
    },
  }
}
