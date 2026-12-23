/**
 * The one canonical DJ-CBR-1a cross-origin message `browser_exec` request factory: a Mode-2 canary page posted the
 * host sink nonce to a target-origin frame `F-1` (isolated-world, trusted receipt), the frame executed it (one witness
 * strictly after the receipt), and the host's replay twin (its own fresh canary origin) delivered the inert token to
 * the same page without the nonce firing. `M1`..`M6` and the other FP pins mutate exactly one fact of {@link messageRequest}.
 */
import type {
  BrowserNavigation,
  BrowserSinkCustody,
} from '../../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import type {
  MessageReceipt,
  SealedMessageDelivery,
} from '../../src/server/kernel/causal/adapters/browser-message-parity.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import type { CausalProofRequest } from '../../src/server/kernel/index.ts'
import { browserNavigation, SINK_NONCE } from './browser-sink-custody.ts'

export const MESSAGE_TARGET = 'https://app.example.test'
export const MESSAGE_CANARY = 'http://kovo-xs-0a1b2c3d.invalid'
export const MESSAGE_TWIN_CANARY = 'http://kovo-xs-4e5f6a7b.invalid'
export const MESSAGE_FRAME = 'F-1'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
export const messagePage = (pathAndQuery: string, extra: Partial<Raw> = {}): Raw => ({
  origin: MESSAGE_TARGET,
  method: 'GET',
  pathAndQuery,
  requestHeaders: { accept: 'text/html', referer: `${MESSAGE_CANARY}/` },
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>widget</main></body></html>',
  ...extra,
})

const receipt = (
  navigationId: string,
  at: number,
  data: MessageReceipt['data'],
  senderOrigin: string,
): MessageReceipt => ({
  world: 'isolated',
  isTrusted: true,
  senderOrigin,
  receiverOrigin: MESSAGE_TARGET,
  navigationId,
  frameId: MESSAGE_FRAME,
  receiverUrl: `${MESSAGE_TARGET}/widget`,
  windowName: '',
  data,
  hostSpan: { sent: at, done: at },
})

/** The confirming message delivery's sealed receipts (probe receipt at 1200, twin receipt at 1300). */
export function sealedMessage(): SealedMessageDelivery {
  return {
    senderOrigin: MESSAGE_CANARY,
    twinSenderOrigin: MESSAGE_TWIN_CANARY,
    probeNavigationStart: { sent: 1_000.5, done: 1_000.5 },
    executingFrameId: MESSAGE_FRAME,
    probeReceipt: receipt('nav-probe', 1_200, { kind: 'nonce' }, MESSAGE_CANARY),
    twinReceipt: receipt('nav-twin', 1_300, { kind: 'twin_token' }, MESSAGE_TWIN_CANARY),
  }
}

export function messageCustody(): BrowserSinkCustody {
  const probe = browserNavigation('nav-probe', MESSAGE_TARGET, '/widget', 'probe-load')
  const twin: BrowserNavigation = {
    ...browserNavigation('nav-twin', MESSAGE_TARGET, '/widget', 'twin-load'),
    bindingInvoked: false,
    witnesses: [],
  }
  return {
    mint: { nonce: SINK_NONCE, mintedByHost: true },
    execution: { kind: 'cross_origin_message', message: sealedMessage() },
    probe,
    twin,
  }
}

export interface MessageOpts {
  readonly custody?: (c: BrowserSinkCustody) => BrowserSinkCustody
  readonly message?: (m: SealedMessageDelivery) => SealedMessageDelivery
  readonly probeLoad?: Raw
  readonly twinLoad?: Raw
  /** Extra sealed exchanges sealed before the probe load (an alternate planting path). */
  readonly before?: readonly Raw[]
}

/** The confirming `direct_navigation` request whose custody records a cross-origin message execution. */
export function messageRequest(o: MessageOpts = {}): CausalProofRequest {
  const rows: (readonly [string, Raw])[] = [
    [
      'embedder',
      { ...messagePage('/'), origin: MESSAGE_CANARY, requestHeaders: { accept: 'text/html' } },
    ],
    ...(o.before ?? []).map((r, i) => [`before-${i}`, r] as const),
    ['probe-load', o.probeLoad ?? messagePage('/widget')],
    ['twin-load', o.twinLoad ?? messagePage('/widget')],
  ]
  const ledger = rows.map(([exchangeId, raw], i) => ({ ...raw, exchangeId, seq: i + 1 }))
  const base = messageCustody()
  const withMessage: BrowserSinkCustody =
    o.message === undefined || base.execution.kind !== 'cross_origin_message'
      ? base
      : { ...base, execution: { ...base.execution, message: o.message(base.execution.message) } }
  return {
    family: 'browser_exec',
    delivery: 'direct_navigation',
    ledger,
    probe: 'probe-load',
    controlTwin: 'twin-load',
    sinkCustody: (o.custody ?? (c => c))(withMessage),
    premises: [],
  }
}

export const probeReceiptWith =
  (r: Partial<MessageReceipt>) =>
  (m: SealedMessageDelivery): SealedMessageDelivery => ({
    ...m,
    probeReceipt: { ...m.probeReceipt, ...r },
  })
