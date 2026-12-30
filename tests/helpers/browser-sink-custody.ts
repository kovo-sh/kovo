/**
 * The one canonical `BrowserSinkCustody` test factory (P2-2B-Pre-3k): a host Playwright probe navigation whose
 * isolated binding fired once with the default-tier host sink nonce from `origin`, executing in one top-level frame of
 * `framePath`, and a silent clean twin. Defaults to a stored execution by a declared `low` writer.
 */
import assert from 'node:assert/strict'
import type { WireBindingHmac } from '../../src/server/core/ports/kernel-host-ports.ts'
import type {
  BrowserExecution,
  BrowserNavigation,
  BrowserSinkCustody,
} from '../../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'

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
    // The corpus pins persist custody sealed before the host relayed committed URLs.
    committedUrls: undefined,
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

/**
 * `row` with the broker custody of its one `sid=<persona>` cookie: a stored execution confirms only between two
 * broker-attested personas (`writer_viewer_persona_unattested`).
 */
export function withSidPersona<R extends Pick<RawFactExchangeInput, 'requestHeaders'>>(row: R) {
  const sid = (row.requestHeaders?.['cookie'] ?? '').replace('sid=', '')
  assert.ok(sid !== '', 'the row carries no sid cookie')
  const valueHmac = `hmac-${sid}` as WireBindingHmac
  const custody = {
    wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'persona', personaHandle: sid, atomHmacs: [valueHmac] },
  } as const
  return { ...row, wireAuthCustody: { kind: 'projected', custody } as const }
}
