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
  frameLoad: string,
  nonce: string = SINK_NONCE,
): BrowserNavigation {
  return {
    navigationId,
    frameLoad,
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

/** The sealed exchange ids of the probe's executing frame load and the clean twin's document load. */
export interface SinkLoads {
  readonly frameLoad: string
  readonly twinLoad: string
}

export function browserSinkCustody(
  origin: string,
  framePath: string,
  loads: SinkLoads,
  execution: BrowserExecution = { kind: 'stored', writer: 'low' },
): BrowserSinkCustody {
  const probe = browserNavigation('nav-probe', origin, framePath, loads.frameLoad)
  return {
    mint: { nonce: SINK_NONCE, mintedByHost: true },
    execution,
    probe: execution.kind === 'reflected' ? { ...probe, carriesNonce: true } : probe,
    twin: {
      ...browserNavigation('nav-twin', origin, framePath, loads.twinLoad),
      bindingInvoked: false,
      witnesses: [],
    },
  }
}

type Stored = Extract<CausalProofRequest, { readonly delivery: 'stored_write' }>

/** Header the re-armed probe write plants the sink nonce in (a pre-3k pin's write never carried one). */
const SINK_NONCE_HEADER = 'x-sink-nonce'

/**
 * A corpus `causalSealerPins` browser_exec request recorded before P2-2B-Pre-3k2 carries no `delivery` tag: it is a
 * `stored_write`. One recorded before P2-2B-Pre-3k judges principal-echo custody, not the
 * Playwright witness model: attach the canonical attested sink custody (`low` writer, silent clean twin) of its cited
 * executing frame load's page, bound to its cited frame and clean-twin loads, and (c60-79499b0bb3) plant the custody's
 * sink nonce in the cited probe write so the witnessed nonce is one the sealed write carried. Every other request (and a
 * non-app-origin frame) passes through unchanged.
 */
export function withSinkCustody(input: CausalProofRequest): CausalProofRequest {
  if (input.family !== 'browser_exec') return input
  // P2-2B-Pre-3k2: a pin recorded before the `delivery` tag is a stored write (the only pre-3k2 delivery).
  const tagged: { readonly delivery?: unknown } = input
  const req: CausalProofRequest =
    tagged.delivery === undefined ? { ...(input as Stored), delivery: 'stored_write' } : input
  if (req.family !== 'browser_exec' || req.delivery !== 'stored_write') return req
  if (req.frame.kind !== 'app_origin_frame') return req
  // A pin recorded after P2-2B-Pre-3k carries its own custody: never overwrite it.
  if ((req as { readonly sinkCustody?: unknown }).sinkCustody !== undefined) return req
  const id = req.frame.frameLoad
  const row = req.ledger.find(x => x.exchangeId === id)
  if (typeof row?.origin !== 'string') throw new TypeError(`frame load ${id} is not a ledger row`)
  const path = new URL(row.pathAndQuery ?? '/', row.origin).pathname
  const twin = req.nonce.kind === 'settled_prior' ? req.nonce.cleanTwin : undefined
  const twinLoad = twin?.kind === 'silent' ? twin.frameLoad : `${id}-twin-unsealed`
  const probe = req.ledger.find(x => x.exchangeId === req.boundary.probe)
  if (probe === undefined) throw new TypeError(`probe ${req.boundary.probe} is not a ledger row`)
  // Every replay of the probe write (its negative control included) plants the same nonce: no request-plane drift.
  const replays = (x: (typeof req.ledger)[number]) =>
    x.method === probe.method &&
    x.pathAndQuery === probe.pathAndQuery &&
    x.requestBody === probe.requestBody
  const ledger = req.ledger.map(x =>
    replays(x)
      ? { ...x, requestHeaders: { ...x.requestHeaders, [SINK_NONCE_HEADER]: SINK_NONCE } }
      : x,
  )
  const sinkCustody = browserSinkCustody(row.origin, path, { frameLoad: id, twinLoad })
  return { ...req, ledger, sinkCustody }
}
