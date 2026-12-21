/**
 * The one canonical `BrowserSinkCustody` test factory (P2-2B-Pre-3k): a host Playwright probe navigation whose
 * isolated binding fired once with the default-tier host sink nonce from `origin`, executing in one top-level frame of
 * `framePath`, and a silent clean twin. Defaults to a stored execution by a declared `low` writer.
 */
import type {
  BrowserExecution,
  BrowserNavigation,
  BrowserSinkCustody,
} from '../../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import type { CausalProofRequest } from '../../src/server/kernel/index.ts'

/** 24-char base64url, 22 distinct (default tier). */
export const SINK_NONCE = 'p3kSinkN0nce_7fQ2xLmZ9aB'

export function browserNavigation(
  navigationId: string,
  origin: string,
  framePath: string,
  nonce: string = SINK_NONCE,
): BrowserNavigation {
  return {
    navigationId,
    startedAtMs: 1_000,
    endedAtMs: 2_000,
    bindingInstalled: true,
    bindingInvoked: true,
    carriesNonce: false,
    witnesses: [{ context: 'isolated_binding', nonce, origin, navigationId, observedAtMs: 1_500 }],
    executingContexts: {
      tuples: [{ frameUrl: `${origin}${framePath}`, runtimeOrigin: origin }],
      omitted: 0,
    },
  }
}

export function browserSinkCustody(
  origin: string,
  framePath: string,
  execution: BrowserExecution = { kind: 'stored', writer: 'low' },
): BrowserSinkCustody {
  const probe = browserNavigation('nav-probe', origin, framePath)
  return {
    mint: { nonce: SINK_NONCE, mintedByHost: true },
    execution,
    probe: execution.kind === 'reflected' ? { ...probe, carriesNonce: true } : probe,
    twin: {
      ...browserNavigation('nav-twin', origin, framePath),
      bindingInvoked: false,
      witnesses: [],
    },
  }
}

/**
 * A corpus `causalSealerPins` browser_exec request recorded before P2-2B-Pre-3k judges principal-echo custody, not the
 * Playwright witness model: attach the canonical attested sink custody (`low` writer, silent clean twin) of its cited
 * executing frame load's page. Every other request (and a non-app-origin frame) passes through unchanged.
 */
export function withSinkCustody(req: CausalProofRequest): CausalProofRequest {
  if (req.family !== 'browser_exec' || req.frame.kind !== 'app_origin_frame') return req
  // A pin recorded after P2-2B-Pre-3k carries its own custody: never overwrite it.
  if ((req as { readonly sinkCustody?: unknown }).sinkCustody !== undefined) return req
  const id = req.frame.frameLoad
  const row = req.ledger.find(x => x.exchangeId === id)
  if (typeof row?.origin !== 'string') throw new TypeError(`frame load ${id} is not a ledger row`)
  const path = new URL(row.pathAndQuery ?? '/', row.origin).pathname
  return { ...req, sinkCustody: browserSinkCustody(row.origin, path) }
}
