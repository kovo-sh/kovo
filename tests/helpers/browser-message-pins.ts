/**
 * DJ-CBR-1a message-delivery parity pins: the TP and one rejecting one-fact twin per red-team case (M1-M6) plus the
 * order / control / wire-plane twins, persisted verbatim in `tests/parity/corpus/r305-pm-exec-message-delivery-fp.json`
 * (`causalSealerPins`, replayed by `tests/kernel-browser-exec-direct-delivery.test.ts` and the projector corpus parity).
 */
import type { CausalProofRequest, CausalRejectCode } from '../../src/server/kernel/index.ts'
import { SINK_NONCE } from './browser-sink-custody.ts'
import {
  MESSAGE_CANARY,
  MESSAGE_TARGET,
  messagePage,
  messageRequest,
  probeReceiptWith,
} from './browser-message-custody.ts'

export const MESSAGE_CORPUS = 'r305-pm-exec-message-delivery-fp'

export interface MessagePin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected:
    | { readonly confirmed: true }
    | { readonly confirmed: false; readonly rejectCode: CausalRejectCode; readonly reason: string }
}

const fp = (
  id: string,
  request: CausalProofRequest,
  rejectCode: CausalRejectCode,
  reason: string,
): MessagePin => ({ id, side: 'fp', request, expected: { confirmed: false, rejectCode, reason } })
const unwitnessed = (id: string, request: CausalProofRequest, reason: string) =>
  fp(id, request, 'causal_effect_unwitnessed', reason)

export const MESSAGE_PINS: readonly MessagePin[] = [
  {
    id: 'message-delivery-tp',
    side: 'tp',
    request: messageRequest(),
    expected: { confirmed: true },
  },
  unwitnessed(
    'm1-fragment-carries-nonce-fp',
    messageRequest({
      message: probeReceiptWith({ receiverUrl: `${MESSAGE_TARGET}/widget#${SINK_NONCE}` }),
    }),
    'sink_nonce_delivered_off_probe',
  ),
  unwitnessed(
    'm1-window-name-carries-nonce-fp',
    messageRequest({ message: probeReceiptWith({ windowName: SINK_NONCE }) }),
    'sink_nonce_delivered_off_probe',
  ),
  unwitnessed(
    'm2-canary-page-self-attests-fp',
    messageRequest({
      custody: c => ({
        ...c,
        probe: {
          ...c.probe,
          witnesses: c.probe.witnesses.map(w => ({ ...w, origin: MESSAGE_CANARY })),
        },
      }),
    }),
    'witness_origin_mismatch',
  ),
  unwitnessed(
    'm3-opaque-sandboxed-receiver-fp',
    messageRequest({ message: probeReceiptWith({ receiverOrigin: 'null' }) }),
    'message_receiver_origin_mismatch',
  ),
  unwitnessed(
    'm4-port-delivery-unwitnessed-fp',
    messageRequest({ message: probeReceiptWith({ data: { kind: 'neither' } }) }),
    'message_lacks_sink_nonce',
  ),
  unwitnessed(
    'm4-receipt-in-another-frame-fp',
    messageRequest({ message: probeReceiptWith({ frameId: 'F-2' }) }),
    'message_receipt_frame_unbound',
  ),
  unwitnessed(
    'm5-main-world-receipt-fp',
    messageRequest({ message: probeReceiptWith({ world: 'main' }) }),
    'message_untrusted',
  ),
  unwitnessed(
    'm5-synthetic-message-event-fp',
    messageRequest({ message: probeReceiptWith({ isTrusted: false }) }),
    'message_untrusted',
  ),
  fp(
    'm5-vacuous-twin-receipt-fp',
    messageRequest({
      message: m => ({ ...m, twinReceipt: { ...m.twinReceipt, data: { kind: 'neither' } } }),
    }),
    'causal_boundary_uncontrolled',
    'message_twin_vacuous',
  ),
  fp(
    'm5-twin-receipt-on-probe-navigation-fp',
    messageRequest({
      message: m => ({ ...m, twinReceipt: { ...m.twinReceipt, navigationId: 'nav-probe' } }),
    }),
    'causal_boundary_uncontrolled',
    'message_twin_vacuous',
  ),
  unwitnessed(
    'witness-before-receipt-fp',
    messageRequest({ message: probeReceiptWith({ hostSpan: { sent: 1_600, done: 1_600 } }) }),
    'message_host_order_broken',
  ),
  unwitnessed(
    'same-site-sender-fp',
    messageRequest({
      message: m => ({
        ...m,
        senderOrigin: 'https://evil.example.test',
        probeReceipt: { ...m.probeReceipt, senderOrigin: 'https://evil.example.test' },
      }),
    }),
    'message_sender_not_cross_site',
  ),
  unwitnessed(
    'referer-carries-nonce-fp',
    messageRequest({
      probeLoad: messagePage('/widget', {
        requestHeaders: { accept: 'text/html', referer: `${MESSAGE_CANARY}/?n=${SINK_NONCE}` },
      }),
    }),
    'message_probe_load_carries_nonce',
  ),
  unwitnessed(
    'probe-navigation-carries-nonce-fp',
    messageRequest({ custody: c => ({ ...c, probe: { ...c.probe, carriesNonce: true } }) }),
    'message_probe_carries_nonce',
  ),
  fp(
    'twin-presented-the-nonce-fp',
    messageRequest({
      custody: c => ({
        ...c,
        twin: {
          ...c.twin,
          bindingInvoked: true,
          witnesses: c.probe.witnesses.map(w => ({ ...w, navigationId: 'nav-twin' })),
        },
      }),
    }),
    'causal_boundary_uncontrolled',
    'clean_twin_fired',
  ),
  fp(
    'twin-load-not-2xx-fp',
    messageRequest({ twinLoad: messagePage('/widget', { status: 500 }) }),
    'causal_boundary_uncontrolled',
    'clean_twin_unserved',
  ),
  unwitnessed(
    'prior-write-planted-nonce-fp',
    messageRequest({
      before: [
        messagePage('/api/notes', {
          method: 'POST',
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: JSON.stringify({ body: SINK_NONCE }),
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: '{"ok":true}',
        }),
      ],
    }),
    'sink_nonce_delivered_off_probe',
  ),
]
