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
